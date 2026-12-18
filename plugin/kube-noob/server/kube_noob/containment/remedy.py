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


def _readings(w: dict[str, Any], accepted: frozenset[str]) -> dict[str, str]:
    """path -> how the re-read reads it: holds, undetermined, absent only if an assumption nobody accepted is true
    ("assumed"), or absent. A path several edges read is as open as its most open reading."""
    rank = {"holds": 0, "undetermined": 1, "assumed": 2, "absent": 3}
    out: dict[str, str] = {}
    for e in w.get("edges", []):
        state = str(e.get("state"))
        if state == "absent" and set(e.get("assumptions") or []) - accepted:
            state = "assumed"
        path = str(e.get("to"))
        if path not in out or rank.get(state, 0) < rank.get(out[path], 0):
            out[path] = state
    return out


def compare(
    before: dict[str, Any], after: dict[str, Any], accepted: frozenset[str] = frozenset()
) -> list[dict[str, Any]]:
    """Per workload of the original report, what the fix did to its proven paths, read from every edge of both
    reports (`keep_edges`), never from the ledger alone: a path the re-read finds absent only under an assumption
    nobody accepted is not closed (rt16 F1), and a path the fix newly opened is named (rt16 F4)."""
    later = {w["workload"]: w for w in after.get("workloads", [])}
    out: list[dict[str, Any]] = []
    for w in before.get("workloads", []):
        ref = w["workload"]
        was = _readings(w, accepted)
        proven = sorted(p for p, st in was.items() if st == "holds")
        now = later.get(ref)
        if now is None:
            row = {"workload": ref, "before": w["verdict"], "after": "not in the fixed manifests"}
            out.append(
                {**row, "closed": [], "stillOpen": [], "nowUndetermined": [], "newlyOpen": [], "notShown": proven}
            )
            continue
        is_ = _readings(now, accepted)
        closed, still, unsure = [], [], []
        for p in proven:
            st = is_.get(p, "gone")
            if st == "holds":
                still.append(p)
            elif st in {"undetermined", "assumed"}:
                unsure.append(p)
            else:
                closed.append(p)
        newly = sorted(p for p, st in is_.items() if st == "holds" and was.get(p) != "holds")
        if proven or newly or now["verdict"] != w["verdict"]:
            out.append(
                {
                    "workload": ref,
                    "before": w["verdict"],
                    "after": now["verdict"],
                    "closed": closed[:MAX_LISTED],
                    "closedWithheld": max(0, len(closed) - MAX_LISTED),
                    "stillOpen": still[:MAX_LISTED],
                    "stillOpenWithheld": max(0, len(still) - MAX_LISTED),
                    "nowUndetermined": unsure[:MAX_LISTED],
                    "nowUndeterminedWithheld": max(0, len(unsure) - MAX_LISTED),
                    "newlyOpen": newly[:MAX_LISTED],
                    "newlyOpenWithheld": max(0, len(newly) - MAX_LISTED),
                    "notShown": [],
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
                    x.upper().removeprefix("CAP_")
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


def policy_name(ref: str) -> str:
    """One name per workload, kind and component included, never two workloads' (rt16 F2): the readable part, cut to
    fit, and a digest of the whole reference."""
    import hashlib

    kind, _, rest = ref.partition("/")
    name = rest.partition("/")[2]
    tag = hashlib.sha256(ref.encode()).hexdigest()[:8]
    readable = "".join(ch if ch.isalnum() or ch == "-" else "-" for ch in f"{kind.lower()}-{name}".lower())
    return f"{POLICY_PREFIX}{readable[: 63 - len(POLICY_PREFIX) - 9]}".rstrip("-") + f"-{tag}"


def _egress_policy(site: Any, resource: str, manual: list[str]) -> dict[str, Any] | None:
    labels = site.labels if not site.embedded else None
    if not labels:
        manual.append(
            f"{resource}: no NetworkPolicy can be written for it: its pods carry no labels, or labels an operator "
            "adds that this input does not show"
        )
        return None
    name = policy_name(site.ref)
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
    taken = {
        (ap._ns(d), ap._name(d))
        for d in docs
        if isinstance(d, dict) and d.get("kind") == "NetworkPolicy" and isinstance(d.get("metadata"), dict)
    }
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
                key = (ap._ns(site.obj), policy_name(ref))
                if key in taken:
                    continue  # written in an earlier round, or the input already holds one of this name
                policy = _egress_policy(site, ref, manual)
                if policy is not None:
                    taken.add(key)
                    added.append(policy)
                    manual.append(
                        f"{ref}: NetworkPolicy {policy['metadata']['name']} selects every pod carrying "
                        f"{policy['spec']['podSelector']['matchLabels']}, including any not in this input; check "
                        "none needs egress outside the cluster, and that DNS does not go through NodeLocal DNSCache"
                    )
                    changes.append(
                        _change(
                            ref,
                            f"NetworkPolicy/{policy['metadata']['namespace']}/{policy['metadata']['name']}",
                            None,
                            "egress to pods only",
                            "a proven path out over the network: the metadata endpoints, nodes and the internet are "
                            "not pods. So are a NodeLocal DNSCache (169.254.20.10), the API server and a cloud's "
                            "workload-identity endpoint: add an ipBlock or a port rule for each the application needs",
                        )
                    )
    return dump_documents([*docs, *added]), changes, manual


def remediate(text: str, prof: Profile, *, platform: str = "kubernetes") -> tuple[str, dict[str, Any]]:
    """(the fixed manifests as YAML, the report's `remediation` section). ``text`` is the manifests as given.

    Two passes: `kube-noob fix`'s own deterministic changes, then containment's -- each a field the workload set to
    open a proven path (a privileged container, a host namespace, an added capability, escalation allowed) and an
    egress NetworkPolicy where a network path out was proven. The second pass changes what the workload may do; it
    is written to a file for a person to review, and re-read to show what it closed."""
    before = assess.assess_text(text, prof, keep_edges=True)
    result = fix_manifests(text, platform=platform, harden=True)
    fixed, contained, more_manual = result.yaml(), [], []
    # Again until nothing changes: turning host networking off brings the pod's own network paths into view, and
    # they need the egress policy the first read had no reason to write (rt16 F4). Three rounds cover every chain.
    for _ in range(3):
        current = assess.assess_text(fixed, prof)
        fixed, made, asked = _contain(fixed, current)
        contained += made
        more_manual += [m for m in asked if m not in more_manual]
        if not made:
            break
    after = assess.assess_text(fixed, prof, keep_edges=True)
    changes = [c.as_dict() for c in result.changes] + contained
    result.manual = [*result.manual, *more_manual]
    workloads = compare(before, after, prof.closes)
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
        # From the manifests alone on both sides: no audit log, sensor file or CloudTrail is read here, so "exit 0"
        # on this line is not the report's exit code beside evidence that took the verdict away (rt37 L2).
        f"fix: from the manifests alone, without the runtime evidence, the fixed manifests read {a['verdict']} "
        f"(exit {a['exitCode']}), the given ones {b['verdict']} (exit {b['exitCode']}); "
        f"{len(section['changes']) + section['changesWithheld']} change(s); {section['note']}",
    ]
    for w in section["workloads"][:20]:
        out.append(
            f"  '{flat(w['workload'])}': {w['before']} -> {w['after']}; {len(w['closed'])} closed, "
            f"{len(w['stillOpen'])} still open, {len(w['nowUndetermined'])} now undetermined"
            + (f", {len(w['notShown'])} not shown" if w["notShown"] else "")
            + (f", {len(w['newlyOpen'])} newly open" if w.get("newlyOpen") else "")
        )
        for p in w.get("newlyOpen", [])[:5]:
            out.append(f"    newly open: {flat(p)}")
        for p in w["stillOpen"][:5]:
            out.append(f"    still open: {flat(p)}")
    for m in section["manual"][:10]:
        out.append(f"  needs a person: {flat(m)}")
    return out
