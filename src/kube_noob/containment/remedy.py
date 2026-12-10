"""The containment verdict's ledger, remediated and re-read (G505).

`posture contain --fix FILE` hands the manifests to kube-noob's own fixer (`audit.fixer.fix_manifests`, the
deterministic changes `kube-noob fix` makes: restricted security contexts, the token mount off where nothing uses it,
and the rest of what it can change without guessing), writes the result to FILE, and then re-assesses the fixed
manifests with the same profile. The report gains a `remediation` section that says, per workload, which proven paths
the re-read no longer finds, which are still open, and which the fix only moved to undetermined.

What holds it up:

- A path is closed only when the re-read of the fixed manifests no longer lists it, as proven or as undetermined. A
  path the fix moved from proven to undetermined is not closed, and is named as such.
- When a ledger was cut short (more paths than it lists), no listed path is called closed on its absence from it:
  those are "not shown", never closed.
- Nothing is applied to a cluster. The re-read is of manifests; evidence given with the run (an audit log, sensor
  events, CloudTrail) describes the cluster as it ran, and is not re-read against manifests nobody has applied.
- What the fixer would not change without a person's judgement is listed, as `kube-noob fix` lists it.
- The same input gives the same fixed manifests and the same section.
"""

from __future__ import annotations

from typing import Any

from kube_noob import attack_paths as ap
from kube_noob.audit.fixer import fix_manifests
from kube_noob.audit.rules import PSS_RESTRICTED_ALLOWED_ADD
from kube_noob.containment import assess
from kube_noob.containment.profile import Profile
from kube_noob.yamlio import dump_documents, load_documents

MAX_LISTED = 50
NOTE = (
    "the fixed manifests were re-read with the same profile: a path is closed only when the re-read no longer finds "
    "it, and nothing was applied to any cluster"
)


def _paths(ledger: dict[str, Any], key: str) -> list[str]:
    return [str(c.get("path")) for c in ledger.get(key, []) if isinstance(c, dict)]


def _complete(ledger: dict[str, Any]) -> bool:
    """Whether the ledger lists every path it has, so an absence from it means something."""
    return not ledger.get("cutWithheld") and not ledger.get("supplyWithheld")


def compare(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    """Per workload of the original report, what the fix did to its proven paths."""
    later = {w["workload"]: w for w in after.get("workloads", [])}
    out: list[dict[str, Any]] = []
    for w in before.get("workloads", []):
        ref = w["workload"]
        now = later.get(ref)
        proven = _paths(w["ledger"], "cut")
        if now is None:
            out.append(
                {
                    "workload": ref,
                    "before": w["verdict"],
                    "after": "not in the fixed manifests",
                    "closed": [],
                    "stillOpen": [],
                    "nowUndetermined": [],
                    "notShown": proven[:MAX_LISTED],
                }
            )
            continue
        open_after = set(_paths(now["ledger"], "cut"))
        unsure_after = set(_paths(now["ledger"], "supply"))
        complete = _complete(now["ledger"])
        closed, still, moved, unseen = [], [], [], []
        for p in proven:
            if p in open_after:
                still.append(p)
            elif p in unsure_after:
                moved.append(p)
            elif complete:
                closed.append(p)
            else:
                unseen.append(p)
        if proven or now["verdict"] != w["verdict"]:
            out.append(
                {
                    "workload": ref,
                    "before": w["verdict"],
                    "after": now["verdict"],
                    "closed": closed[:MAX_LISTED],
                    "stillOpen": still[:MAX_LISTED],
                    "nowUndetermined": moved[:MAX_LISTED],
                    "notShown": unseen[:MAX_LISTED],
                }
            )
    return out


_CONTAINER_KEYS = ("initContainers", "containers", "ephemeralContainers")
_HOST = ("hostPID", "hostIPC", "hostNetwork")
#: The NetworkPolicy a contained workload gets when the review proved a path out over the network: egress only to
#: pods (any namespace), which keeps the cluster's DNS and every service, and stops the metadata endpoints, the
#: nodes and their kubelets, and the internet -- none of them is a pod.
POLICY_PREFIX = "kube-noob-contain-"


def _change(resource: str, path: str, before: Any, after: Any, reason: str) -> dict[str, Any]:
    return {"ruleId": "contain", "resource": resource, "path": path, "before": before, "after": after, "reason": reason}


def _contain_spec(
    spec: dict[str, Any], resource: str, base: str, changes: list[dict[str, Any]], manual: list[str]
) -> None:
    """The changes that close an in-pod or node path outright: each is a field the workload set to open it."""
    for key in _HOST:
        if spec.get(key) is True:
            spec[key] = False
            changes.append(_change(resource, f"{base}{key}", True, False, "the host's namespace is a way to the node"))
    for key in _CONTAINER_KEYS:
        items = spec.get(key)
        for i, c in enumerate(items if isinstance(items, list) else []):
            if not isinstance(c, dict):
                continue
            sc = c.get("securityContext")
            if not isinstance(sc, dict):
                continue
            at = f"{base}{key}[{i}].securityContext."
            if sc.get("privileged") is True:
                sc["privileged"] = False
                changes.append(_change(resource, f"{at}privileged", True, False, "a privileged container is the node"))
            if sc.get("allowPrivilegeEscalation") is True:
                sc["allowPrivilegeEscalation"] = False
                changes.append(
                    _change(resource, f"{at}allowPrivilegeEscalation", True, False, "a step up inside the container")
                )
            caps = sc.get("capabilities")
            add = caps.get("add") if isinstance(caps, dict) else None
            if isinstance(add, list):
                kept = [
                    x
                    for x in add
                    if isinstance(x, str) and x.upper().removeprefix("CAP_") in PSS_RESTRICTED_ALLOWED_ADD
                ]
                if kept != add and isinstance(caps, dict):
                    caps["add"] = kept
                    changes.append(
                        _change(resource, f"{at}capabilities.add", add, kept, "a capability restricted does not allow")
                    )
    volumes = spec.get("volumes")
    for i, v in enumerate(volumes if isinstance(volumes, list) else []):
        if isinstance(v, dict) and "hostPath" in v:
            manual.append(
                f"{resource}: volume {v.get('name')!r} ({base}volumes[{i}]) is a hostPath, a way to the node; "
                "replace it with a volume type the application can live with (emptyDir, a PVC, a projected volume)"
            )


def _egress_policy(site: Any, resource: str, manual: list[str]) -> dict[str, Any] | None:
    labels = site.labels if not site.embedded else None
    if not labels:
        manual.append(
            f"{resource}: no NetworkPolicy can be written for it: its pods carry no labels, or labels an operator "
            "adds that this input does not show"
        )
        return None
    name = (POLICY_PREFIX + ap._name(site.obj))[:63].rstrip("-.")
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": ap._ns(site.obj)},
        "spec": {
            "podSelector": {"matchLabels": {str(k): str(v) for k, v in sorted(labels.items())}},
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"namespaceSelector": {}}]}],
        },
    }


def _contain(text: str, report: dict[str, Any]) -> tuple[str, list[dict[str, Any]], list[str]]:
    """The fixed manifests with each not-contained workload's proven node and in-pod paths cut, and an egress policy
    for each whose network paths out were proven."""
    open_refs = {w["workload"]: w for w in report.get("workloads", []) if w.get("verdict") == "not-contained"}
    if not open_refs:
        return text, [], []
    docs = [d.data for d in load_documents(text)]
    changes: list[dict[str, Any]] = []
    manual: list[str] = []
    added: list[dict[str, Any]] = []
    for obj in docs:
        if not isinstance(obj, dict):
            continue
        for site in ap._sites_of(obj):
            ref = site.ref
            ledger = open_refs.get(ref)
            if ledger is None:
                continue
            base = (ap._dotted(site.path) + ".") if site.path else ""
            _contain_spec(site.spec, ref, base, changes, manual)
            if any(str(c.get("path", "")).startswith("network:") for c in ledger["ledger"].get("cut", [])):
                policy = _egress_policy(site, ref, manual)
                if policy is not None:
                    added.append(policy)
                    changes.append(
                        _change(
                            ref,
                            f"NetworkPolicy/{policy['metadata']['namespace']}/{policy['metadata']['name']}",
                            None,
                            "egress to pods only",
                            "a proven path out over the network: the metadata endpoints, nodes and the internet are "
                            "not pods. Add an ipBlock for any outside address the application needs",
                        )
                    )
    return dump_documents([*docs, *added]), changes, manual


def remediate(text: str, prof: Profile, *, platform: str = "kubernetes") -> tuple[str, dict[str, Any]]:
    """(the fixed manifests as YAML, the report's `remediation` section). ``text`` is the manifests as given.

    Two passes: `kube-noob fix`'s own deterministic changes, then containment's -- each a field the workload set to
    open a proven path (a privileged container, a host namespace, an added capability, escalation allowed) and an
    egress NetworkPolicy where a network path out was proven. The second pass changes what the workload may do; it
    is written to a file for a person to review, and re-read to show what it closed."""
    before = assess.assess_text(text, prof)
    result = fix_manifests(text, platform=platform, harden=True)
    mid = assess.assess_text(result.yaml(), prof)
    fixed, contained, more_manual = _contain(result.yaml(), mid)
    after = assess.assess_text(fixed, prof)
    changes = [c.as_dict() for c in result.changes] + contained
    result.manual = [*result.manual, *more_manual]
    workloads = compare(before, after)
    return fixed, {
        "platform": platform,
        "before": {"verdict": before["verdict"], "exitCode": before["exitCode"], "inputDigest": before["inputDigest"]},
        "after": {"verdict": after["verdict"], "exitCode": after["exitCode"], "inputDigest": after["inputDigest"]},
        "workloads": workloads[:MAX_LISTED],
        "workloadsWithheld": max(0, len(workloads) - MAX_LISTED),
        "changes": changes[:MAX_LISTED],
        "changesWithheld": max(0, len(changes) - MAX_LISTED),
        "manual": result.manual[:MAX_LISTED],
        "manualWithheld": max(0, len(result.manual) - MAX_LISTED),
        "note": NOTE,
    }


def lines(section: dict[str, Any] | None) -> list[str]:
    """The section as text lines for `posture contain --format text`."""
    from kube_noob.blast_radius import flat

    if not section:
        return []
    b, a = section["before"], section["after"]
    out = [
        "",
        f"fix: the fixed manifests read {a['verdict']} (exit {a['exitCode']}), the given ones {b['verdict']} "
        f"(exit {b['exitCode']}); {len(section['changes']) + section['changesWithheld']} change(s); {section['note']}",
    ]
    for w in section["workloads"][:20]:
        out.append(
            f"  '{flat(w['workload'])}': {w['before']} -> {w['after']}; {len(w['closed'])} closed, "
            f"{len(w['stillOpen'])} still open, {len(w['nowUndetermined'])} now undetermined"
            + (f", {len(w['notShown'])} not shown" if w["notShown"] else "")
        )
        for p in w["stillOpen"][:5]:
            out.append(f"    still open: {flat(p)}")
    for m in section["manual"][:10]:
        out.append(f"  needs a person: {flat(m)}")
    return out
