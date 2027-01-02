"""What an edited object does to what is running, for `kube-noob plan` (G626).

`plan` reads `kubectl apply -f`, `kubectl patch` and `kubectl set image` as a change from one object to another
(kube_noob.change) and asks what the controllers do about the difference: a new pod template is a rollout, another
number of replicas a scale, a Service with other labels sends its traffic elsewhere, and an autoscaler with a lower
maximum takes pods away. What it does not judge is said, and is no allow.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Any

from kube_noob import change, contradicts, impact, podsecurity, rights, starts, webhooks
from kube_noob.audit.quantity import parse_quantity
from kube_noob.impact import _count, _name, _ns, _strings, _sub

if TYPE_CHECKING:
    from kube_noob.impact import _Model

Obj = dict[str, Any]

_SCALED = ("Deployment", "StatefulSet", "ReplicaSet")
_ROLLED = ("Deployment", "StatefulSet", "DaemonSet")
#: The versions of each kind this judges. A Knative Service is no Service, and an old version may not be served.
_VERSIONS = {
    **dict.fromkeys((*_ROLLED, "ReplicaSet"), ("apps/v1",)), "Service": ("v1",), "ResourceQuota": ("v1",),
    "HorizontalPodAutoscaler": ("autoscaling/v1", "autoscaling/v2"), "Ingress": ("networking.k8s.io/v1",),
    "Job": ("batch/v1",), "CronJob": ("batch/v1",), "PersistentVolumeClaim": ("v1",), "ConfigMap": ("v1",),
    "NetworkPolicy": ("networking.k8s.io/v1",),
    **dict.fromkeys(("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"), ("rbac.authorization.k8s.io/v1",)),
    **dict.fromkeys(impact._HOOKS, ("admissionregistration.k8s.io/v1",)),
}  # fmt: skip
_MOUNTED = "pods that mount it see the new content, and what they do with it is not judged"
#: Kinds that stop no pod, take no endpoint and delete no volume by being applied.
_QUIET = {
    ("v1", "Secret"): f"{_MOUNTED}. Secrets are not read, so whether it is immutable and refused is not known",
    ("v1", "ServiceAccount"): "", ("v1", "Namespace"): "",
    ("policy/v1", "PodDisruptionBudget"): "",
}  # fmt: skip
#: What of a Service can change without anything that answers now going away.
_HARMLESS = {"sessionAffinity", "sessionAffinityConfig", "clusterIP", "clusterIPs", "ports", "selector", "type",
             "publishNotReadyAddresses", "allocateLoadBalancerNodePorts", "healthCheckNodePort"}  # fmt: skip
#: What of a Job can still change.
_JOB = {"parallelism", "suspend", "activeDeadlineSeconds", "backoffLimit", "ttlSecondsAfterFinished"}
_CLUSTER_WIDE = impact._CLUSTER_WIDE
#: What decides together with a NetworkPolicy who may connect to whom.
_DECIDES = {*_ROLLED, "ReplicaSet", "Service", "CronJob", "Job"}
#: What may be changed in the spec of a StatefulSet; the API server refuses the rest.
_STATEFUL = {"replicas", "ordinals", "template", "updateStrategy", "revisionHistoryLimit", "minReadySeconds",
             "persistentVolumeClaimRetentionPolicy"}  # fmt: skip


def _plural(kind: str) -> str:
    return next(p for p, k in impact._KIND_OF.items() if k == kind)


# -- the three commands ---------------------------------------------------------------------------------------------


def apply(m: _Model, documents: list[Obj]) -> None:
    """`kubectl apply -f`: each object of the files, against the one that is there."""
    if not documents:
        raise impact._NotRead("its files hold no Kubernetes object")
    if m.args.flags.get("--overwrite", "true").lower() in impact._FALSE:
        raise impact._NotRead("with --overwrite=false kubectl stops where somebody else changed a field")
    seen = set()
    pairs = []
    for o in documents:
        kind, version, meta = str(o.get("kind")), str(o.get("apiVersion")), o.get("metadata")
        if not isinstance(meta, dict) or not isinstance(meta.get("name"), str) or change.odd_key(o):
            raise impact._NotRead(f"a {kind[:40]} in its files has no name, or a key that is no text")
        ns = "" if kind in _CLUSTER_WIDE else str(meta.get("namespace") or m.ns)
        who = f"{kind} {f'{ns}/' if ns else ''}{meta['name']}"
        if (kind, ns, meta["name"]) in seen:
            raise impact._NotRead(f"its files hold {who} twice")
        seen.add((kind, ns, meta["name"]))
        given = m.args.flags.get("--namespace")
        if given and ns and ns != given:
            m.out.blocks.append(f"{who} names another namespace than -n {given}, so kubectl refuses it")
            continue
        pairs.append((who, kind, version, ns, o))
    _spaces(m, {ns for *_, ns, _ in pairs if ns} - {n for k, _, n in seen if k == "Namespace"})
    there = m.items("namespaces")
    made = {n for k, _, n in seen if k == "Namespace"} - {_name(n) for n in there} if there is not None else set()
    m.new_spaces = made
    m.made = {(kind, ns, _name(o)): o for _, kind, _, ns, o in pairs}
    judged: list[tuple[str, str, Obj | None, Obj]] = []
    access: list[rights.Edit] = []
    budgets: list[tuple[str, Obj | None, Obj]] = []
    hooks: list[webhooks.Edit] = []
    for who, kind, version, ns, wanted in pairs:
        if (version, kind) in _QUIET or kind == "ConfigMap":
            m.unkept.append(f"{who} is applied too, and what was in it before is not kept")
        if (version, kind) in _QUIET:
            if why := _QUIET[(version, kind)]:
                m.out.notes.append(f"{who} is applied: {why}")
            if kind == "PodDisruptionBudget":
                held = [] if ns in made else m.need("poddisruptionbudgets", ns,
                                                    f"what {who} takes back is not known")  # fmt: skip
                budget = next((x for x in held if _name(x) == _name(wanted)), None)
                then = {**wanted, "metadata": {**wanted["metadata"], "namespace": ns}}
                if budget is not None:
                    _takes_back(m, who, kind, budget, wanted)
                    then = _merged(who, functools.partial(change.applied, budget, then))
                budgets.append((who, budget, then))
            if kind == "ServiceAccount":
                starts.account_closes(m, wanted, ns)
            if kind == "Namespace":
                _relabel(m, who, wanted)
        elif version not in _VERSIONS.get(kind, ()):
            m.miss(f"{who} is applied as {version[:60]}, and what that does is not modelled")
        elif kind == "ConfigMap":
            _config(m, who, wanted, ns)
        else:
            plural = _plural(kind)
            if ns not in made:  # nothing is in a namespace that these files make
                m.need(plural, ns or None, f"whether {who} is there already is not known")
            found = [] if ns in made else m.items(plural, ns or None)
            if found is None:
                continue
            live = next((x for x in found if _name(x) == _name(wanted)), None)
            o = {**wanted, "metadata": {**wanted["metadata"], **({"namespace": ns} if ns else {})}}
            if live is None and any(who in x for x in m.out.missing):
                continue  # it is there and could not be read
            live = _collected(live, o) if kind == "ClusterRole" else _typed(kind, live)
            after = o if live is None else _merged(who, functools.partial(change.applied, live, o))
            if live is not None:
                _takes_back(m, who, kind, live, o)
            if kind in rights.KINDS:
                _access(m, access, who, kind, live, after)
            elif kind in impact._HOOKS:
                _hooks(m, hooks, who, kind, live, after)
            else:
                judged.append((who, kind, live, after))
    rights.judge(m, access)
    webhooks.judge(m, hooks)
    _judge(m, judged, by_list=False)
    _next_pods(m)
    for who, budget, then in budgets:
        starts.budget(m, who, budget, then)
    asks = "helm upgrade" if m.args.verb == "upgrade" else "kubectl apply"
    m.out.notes.append(f"only some of what the API server refuses is seen here: `{asks} --dry-run=server` asks it")


def _collected(live: Obj | None, wanted: Obj) -> Obj | None:
    """A ClusterRole that collects the rules of others, without those a controller wrote into it."""
    if live is None or not (live.get("aggregationRule") and wanted.get("aggregationRule")):
        return live
    return {**live, "rules": wanted.get("rules")}


def _access(m: _Model, into: list[rights.Edit], who: str, kind: str, live: Obj | None, after: Obj) -> None:
    if why := rights.refused(who, live, after):
        m.out.blocks.append(why)
    elif live is not None and all(
        live.get(k) == after.get(k) for k in ("rules", "subjects", "roleRef", "aggregationRule")
    ) and _labels_of(live) == _labels_of(after):  # fmt: skip
        m.out.notes.append(f"{who} already is as this leaves it")
    else:
        into.append((kind, live, after))
        m.changes.append((kind, live, after))


def _hooks(m: _Model, into: list[webhooks.Edit], who: str, kind: str, live: Obj | None, after: Obj) -> None:
    if bad := impact._malformed(after, kind):
        raise impact._NotRead(f"{who} would have a {bad} that is missing or not of its type")
    if live is not None and change.plain(live.get("webhooks")) == change.plain(after.get("webhooks")):
        m.out.notes.append(f"{who} already is as this leaves it, or only its labels or annotations change")
        return
    into.append((kind, live, after))
    m.changes.append((kind, live, after))


def _takes_back(m: _Model, who: str, kind: str, live: Obj, wanted: Obj) -> None:
    """An apply of a file nobody edited still undoes what was changed in the cluster since."""
    from kube_noob.debug.cluster import redact_text

    try:
        found = change.undone(live, wanted)
        over = change.overwritten(live, wanted) if found is None else []
    except change.NotMerged as exc:
        raise impact._NotRead(f"what it takes back of {who} is not known: {exc}") from None
    sized = kind in _SCALED and any(
        _sub(h, "spec", "scaleTargetRef", "kind") == kind and _sub(h, "spec", "scaleTargetRef", "name") == _name(live)
        for h in m.items("horizontalpodautoscalers", _ns(live)) or [])  # fmt: skip
    # The autoscaler sets the number of pods again (`autoscaled`).
    if found is None:
        _overwrites(m, who, live, [x for x in over if not (sized and x.path == ("spec", "replicas"))])
        return
    back, out = found
    # Containers are named where the rollout is judged, and the number of pods where it is scaled.
    out = [
        p for p in out if p != ("spec", "replicas") and (len(p) < 2 or p[-2] not in {"containers", "initContainers"})
    ]
    if out:
        m.out.notes.append(f"{who}: the file no longer names {_paths(out)}, which apply takes out")
    setters, strange, left = change.Setters(live), [], []
    for x in back:
        if sized and x.path == ("spec", "replicas"):
            continue
        by, at = redact_text(setters.of(x.path)), change.shown(x.path)
        by = f" (set by {by})" if by else ""
        now, wants = _plainly(x.path, x.now), _plainly(x.path, x.wants)
        if x.now is None and not change.keeps(wanted, x.path):
            strange.append(x.path)
        elif x.meant:
            m.out.notes.append(f"{who}: {at} is not what the last apply set{by}, and the file changes it as well")
        elif x.wants is None and not (setters.of(x.path) if setters.managers else change.known_default(x.path)):
            left.append(x.path)
        elif x.now is None:
            m.out.undoes.append(f"{who}: {at} was taken out after the last apply, and comes back")
        elif x.wants is not None and setters.came_with_apply(x.path):
            m.out.notes.append(f"{who}: {at} is not what the file says, and nobody has set it since: something changes "
                               "it while it is applied, such as a webhook")  # fmt: skip
        else:
            m.out.undoes.append(f"{who}: {at} goes back{f' from {now} to {wants}' if now and wants else ''}{by}")
    if left and not setters.managers:
        m.miss(f"{who}: the file leaves {_paths(left)} to the server, and whether the value there is the server's or "
               "somebody's is not known")  # fmt: skip
    if strange:
        m.out.notes.append(f"{who}: the API has no field {_paths(strange)}, and does not keep it")


def _overwrites(m: _Model, who: str, live: Obj, found: list[change.Undone]) -> None:
    """An object that names no last apply. Whoever made it set its fields, and what another set since is overwritten."""
    from kube_noob.debug.cluster import redact_text

    setters = change.Setters(live)
    maker, open_ = setters.maker(), []
    for x in found:
        by = setters.of(x.path)
        if x.now is None or (maker and (setters.set_by(x.path, maker) or not setters.anybody(x.path))):
            continue  # the file adds it, its maker set it, or the server filled it in
        if not maker or not by:
            open_.append(x.path)
            continue
        now, wants = _plainly(x.path, x.now), _plainly(x.path, x.wants)
        values = f", {now} by {wants}" if now and wants else ""
        m.out.undoes.append(f"{who}: {change.shown(x.path)} is overwritten{values} (set by "
                            f"{redact_text(by)}, after {redact_text(maker['manager'])} made it)")  # fmt: skip
    if open_:
        m.miss(f"{who} does not say what was applied last, so whether somebody set what this overwrites is not known: "
               f"{_paths(open_)}")  # fmt: skip


def _paths(paths: list[change.Path]) -> str:
    return ", ".join(map(change.shown, paths[:8])) + (f" and {len(paths) - 8} more" if len(paths) > 8 else "")


#: Maps and lists of a person's own words. What stands in them could be a password.
_CLOSED = {"env", "annotations", "labels", "nodeSelector", "matchLabels", "volumeAttributes", "options", "args",
           "command", "parameters"}  # fmt: skip


def _plainly(path: change.Path, value: Any) -> str:
    """A value as it may be shown, or "": numbers, on and off, images, amounts and the few words of a type."""
    if _CLOSED & {str(p) for p in path}:
        return ""
    if isinstance(value, bool | int):
        return str(value).lower() if isinstance(value, bool) else str(value)[:40]
    above = (None, None, *path)
    open_ = (
        (path[-1] == "image" and above[-3] in {"containers", "initContainers"})
        or (path[-1] == "type" and above[-2] in {"strategy", "updateStrategy"})
        or path == ("spec", "type")
        or (above[-2] in {"limits", "requests"} and above[-3] == "resources")
        or above[-3:-1] == ("spec", "hard")
    )
    return str(value)[:120] if open_ and isinstance(value, str) else ""


def _typed(kind: str, live: Obj | None) -> Obj | None:
    """A policy as the API server holds it: it writes down the directions when nobody named them, and an apply that
    says nothing of them leaves them as they are."""
    from kube_noob.debug.netpol import policy_types

    spec = (live or {}).get("spec")
    if kind != "NetworkPolicy" or live is None or not isinstance(spec, dict) or spec.get("policyTypes"):
        return live
    return {**live, "spec": {**spec, "policyTypes": sorted(policy_types(spec), reverse=True)}}


def _relabel(m: _Model, who: str, wanted: Obj) -> None:
    """The labels of a namespace decide at once which policies hold its pods and whom they let in."""
    live = next((n for n in m.items("namespaces") or [] if _name(n) == _name(wanted)), None)
    if live is None:
        m.levels[_name(wanted)], wrong = podsecurity.policy(_labels_of(wanted))
        if wrong:
            m.out.blocks.append(f"the API server refuses the labels of {who}: {wrong[0]}")
        return
    after = _merged(who, functools.partial(change.applied, live, wanted))
    _new_labels(m, who, live, _labels_of(after))


def label(m: _Model) -> None:
    """`kubectl label namespace`. The labels of anything else can decide too much to say what they do."""
    given = [w for w in m.args.flags.get("--labels", "").split("\n") if w]
    if not given:
        raise impact._NotRead("it sets no label")
    sets, takes = {w.partition("=")[0] for w in given if "=" in w}, {w[:-1] for w in given if "=" not in w}
    if [w for w in given if w.count("=") > 1] or sets & takes:
        m.out.blocks.append("kubectl refuses it: a label has one value, and is set or removed, not both")
        return
    for plural, kind, name in impact._targets(m.args):
        if kind != "Namespace":
            raise impact._NotRead(f"labelling a {kind} is not modelled")
        for live in m.find(plural, kind, name):
            who, now = f"namespace {_name(live)}", _labels_of(live)
            after = {k: v for k, v in now.items() if k not in takes}
            for word in given:
                key, eq, value = word.partition("=")
                if not eq:
                    continue
                if now.get(key, value) != value and not impact._on(m.args, "--overwrite"):
                    m.out.blocks.append(f"{who} has a label {key[:80]} with another value, and without --overwrite "
                                        "kubectl refuses to change it")  # fmt: skip
                    break  # and goes on with the next namespace
                after[key] = value
            else:
                _new_labels(m, who, live, after)
                m.changes.append((kind, live, {**live, "metadata": {**live["metadata"], "labels": after}}))
    _next_pods(m)


def _new_labels(m: _Model, who: str, live: Obj, after: dict[str, str]) -> None:
    now, ns = _labels_of(live), _name(live)
    changed = {k for k in {*now, *after} if now.get(k) != after.get(k)}
    if not changed:
        m.out.notes.append(f"{who} has these labels already")
        return
    if [k for k in changed if not k.startswith(podsecurity.PREFIX)]:
        m.miss(f"{who} gets other labels, which decide which policies hold its pods and which connections they allow: "
               "that is not judged")  # fmt: skip
    (old, was_wrong), (new, wrong) = podsecurity.policy(now), podsecurity.policy(after)
    if wrong and wrong != was_wrong:
        m.out.blocks.append(f"the API server refuses the labels of {who}: {wrong[0]}")
        return
    if new == old:
        if any(k.startswith(podsecurity.PREFIX) for k in changed):
            m.out.notes.append(f"{who} enforces {new} as before; what it audits and warns of refuses no pod")
        return
    m.levels[ns] = new
    if podsecurity.ENFORCE not in after:
        m.out.notes.append(f"{who} names no level any more, and the default in the API server's configuration, "
                           "privileged unless somebody set another, is not read")  # fmt: skip
    m.out.notes.append("pods that run are left alone, and an exemption in the API server's configuration is not seen")
    if new.level == "privileged":
        m.out.opens.append(f"{who} enforces no Pod Security level any more: it lets privileged pods in")
        return
    m.before_that[ns] = old


def _next_pods(m: _Model) -> None:
    """The pods that are made later, and not by this command: those of every workload in a namespace that gets another
    level, and those of each workload that gets another template. What needs new pods at once is asked there."""
    # A scale-up does not ask about a template that waits, behind a partition or in a paused Deployment.
    asked = {(a.kind, _ns(a.workload), _name(a.workload)) for a in m.asks
             if a.how != "more" or not _waits(a.workload)}  # fmt: skip
    starts.later(m, asked)
    for ns in sorted({*m.before_that, *(k[1] for k in m.edited)}):
        own = {k: v for k, v in m.edited.items() if k[1] == ns}
        new = m._enforced(ns)
        if new is None and own.keys() - asked:
            m._labels_not_read(ns)
        if new is None or new.level == "privileged":
            continue
        old = m.before_that.get(ns, new)
        found: dict[tuple[str, str, str], tuple[Obj | None, Obj, list[Obj]]] = {}
        if ns in m.before_that:
            for kind, owner, _, pods in [*m._makers(ns), *_jobs(m, ns)]:
                found[(kind, ns, _name(owner))] = (owner, owner, pods)
            for plural, kind in (("deployments", "Deployment"), ("statefulsets", "StatefulSet"),
                                 ("daemonsets", "DaemonSet"), ("replicasets", "ReplicaSet")):  # fmt: skip
                why = "whether one that runs no pod now could start one is not known"
                for owner in m.need(plural, ns, why):
                    if impact._controller(owner) is None:
                        found.setdefault((kind, ns, _name(owner)), (owner, owner, []))
        for key, (before, after) in own.items():
            if key in found or before is None or impact.template_of(before) != impact.template_of(after):
                found[key] = (before, after, m._running(ns, m._top).get((key[0], key[2]), []))
        for key, (before, after, pods) in found.items():
            kept = _kept(before, after, pods)
            if before is not None and kept:
                _next_pod(m, old, new, key[0], before, before, kept)
            if key not in asked and (
                before is None or not kept or impact.template_of(before) != impact.template_of(after)
            ):
                _next_pod(m, old, new, key[0], before, after, pods)


def _waits(o: Obj) -> bool:
    return _sub(o, "spec", "paused") is True or bool(
        _sub(o, "spec", "updateStrategy", "rollingUpdate", "partition"))  # fmt: skip


def _kept(before: Obj | None, after: Obj, pods: list[Obj]) -> list[Obj]:
    """The pods that are made again from the template before, whatever the new one says."""
    if before is None:
        return []
    if impact.template_of(before) == impact.template_of(after) or _sub(after, "spec", "paused") is True:
        return pods
    from kube_noob import ordered

    held = _sub(after, "spec", "updateStrategy", "rollingUpdate", "partition") or 0
    return [p for p in pods if held and impact._ordinal(p) < ordered.first_ordinal(after) + held]


def _jobs(m: _Model, ns: str) -> Iterable[tuple[str, Obj, Any, list[Obj]]]:
    for o in m.need("jobs", ns, "whether a Job that is not done can still make its pods is not known"):
        if impact._still_wanted(o) != 0 and (impact._controller(o) or {}).get("kind") != "CronJob":
            yield "Job", o, impact.template_of(o), m._running(ns, m._top).get(("Job", _name(o)), [])


def _next_pod(
    m: _Model, old: podsecurity.Policy, new: podsecurity.Policy, kind: str, before: Obj | None, after: Obj,
    pods: list[Obj],
) -> None:  # fmt: skip
    whose = f"{kind} {_ns(after)}/{_name(after)}"
    had, has = impact.template_of(before or {}), impact.template_of(after)
    same = before is not None and had == has
    state, why = m.made_again(new, kind, after, pods) if same else m.lets_in(
        new, kind, after, has, pods, had if before is not None else None)  # fmt: skip
    waits = False
    if state == "fine" and same and kind == "Deployment":
        # Its own template may be newer than those of its ReplicaSets, when it is paused or half way.
        state, why = m.lets_in(new, kind, after, has, pods)
        waits = state != "fine"
    if state == "fine":
        return
    says = "a pod that is lost is not made again"
    if kind == "CronJob":
        says = "its next run is refused"
    elif before is None:
        says = "it is new, and none of its pods is let in"
    elif not pods or waits or (not same and _waits(after)):
        says = "no pod of its template is let in"
    if state == "unknown":
        m.miss(f"whether Pod Security {new} lets the next pod of {whose} in is not known: {why}")
    elif before is not None and "refused" in {
        m.made_again(old, kind, before, pods)[0], m.lets_in(old, kind, before, had, pods)[0] if waits else ""
    }:  # fmt: skip
        m.out.notes.append(f"{whose}: {says}, before this change as well")
    elif before is None and kind == "DaemonSet":
        m.out.refuses.append(f"{whose}: {says}: Pod Security {new} does not allow it: {why}")
    else:
        m.out.later.append(f"{whose}: {says}: Pod Security {new} does not allow it: {why}")


def _notes_of(o: Obj) -> tuple[Any, Obj]:
    """The labels and annotations, without the two that kubectl and the Deployment controller write on every change."""
    notes = _sub(o, "metadata", "annotations") or {}
    return _labels_of(o), {k: v for k, v in notes.items() if k not in change.THEIR_NOTES}


def _labels_of(o: Obj) -> dict[str, str]:
    return _strings(_sub(o, "metadata", "labels"))


def _spaces(m: _Model, wanted: set[str]) -> None:
    there = m.items("namespaces")
    if there is None:
        m.miss("the namespaces could not be read, so whether the ones it applies to are there is not known")
        return
    for ns in sorted(wanted - {_name(n) for n in there}):
        m.out.blocks.append(f"there is no namespace {ns}, so what is applied to it is refused")


def _config(m: _Model, who: str, wanted: Obj, ns: str) -> None:
    """A ConfigMap is not read: its content is nobody's business here. Only whether it is frozen is."""
    m.out.notes.append(f"{who} is applied: {_MOUNTED}")
    if wanted.get("immutable") is True:
        m.miss(f"{who} is immutable, and if its content is another one the API server refuses it")


def patch(m: _Model) -> None:
    how = m.args.flags.get("--type", "strategic")
    if how not in {"strategic", "merge"}:
        raise impact._NotRead(f"a patch of type {how[:20]} is not modelled")
    body = m.mask(_body(m.args.flags.get("--patch")))
    judged = []
    access: list[rights.Edit] = []
    hooks: list[webhooks.Edit] = []
    for plural, kind, name in impact._targets(m.args):
        if kind not in _VERSIONS or not name:
            raise impact._NotRead(f"patching a {kind} is not modelled, or it is not named in full")
        for found in m.find(plural, kind, name):
            live = _typed(kind, found) or found
            who = f"{kind} {name}" if kind in _CLUSTER_WIDE else f"{kind} {_ns(live)}/{name}"
            after = _merged(who, functools.partial(change.patched, live, body, how))
            if kind in rights.KINDS:
                _access(m, access, who, kind, live, after)
            elif kind in impact._HOOKS:
                _hooks(m, hooks, who, kind, live, after)
            else:
                judged.append((who, kind, live, after))
    rights.judge(m, access)
    webhooks.judge(m, hooks)
    _judge(m, judged, by_list=how == "merge")
    _next_pods(m)


def set_image(m: _Model) -> None:
    images = dict(p.partition("=")[::2] for p in m.args.positional if "=" in p)
    m.args.positional = [p for p in m.args.positional if "=" not in p]
    if not images or not all(images.values()) or not all(re.match(r"(\*|[a-z0-9-]{1,63})\Z", n) for n in images):
        raise impact._NotRead("it does not say which container gets which image")
    judged = []
    for plural, kind, name in impact._targets(m.args):
        if kind not in _ROLLED or not name:
            raise impact._NotRead(f"setting the image of a {kind} is not modelled, or it is not named in full")
        for live in m.find(plural, kind, name):
            spec = _sub(live, "spec", "template", "spec") or {}
            boxes = {k: [dict(c) for c in spec.get(k) or [] if isinstance(c, dict)]
                     for k in ("containers", "initContainers") if spec.get(k)}  # fmt: skip
            names = {str(c.get("name")) for held in boxes.values() for c in held}
            if lost := sorted(set(images) - names - {"*"}):
                m.out.blocks.append(
                    f"{kind} {_ns(live)}/{name} has no container named {lost[0]}, so kubectl refuses it"
                )
                continue
            for c in (c for held in boxes.values() for c in held):
                c["image"] = images.get(str(c.get("name")), images.get("*", c.get("image")))
            template = {**live["spec"]["template"], "spec": {**spec, **boxes}}
            judged.append((f"{kind} {_ns(live)}/{name}", kind, live,
                           {**live, "spec": {**live["spec"], "template": template}}))  # fmt: skip
    _judge(m, judged, by_list=False)
    _next_pods(m)


def _body(text: str | None) -> Any:
    from kube_noob.errors import KubeNoobError
    from kube_noob.yamlio import load_documents

    try:
        docs = load_documents(text or "")
    except KubeNoobError:
        raise impact._NotRead("its patch cannot be read") from None
    if len(docs) != 1 or not isinstance(docs[0].data, dict) or change.odd_key(docs[0].data):
        raise impact._NotRead("its patch is not one object")
    return docs[0].data


def _merged(who: str, merge: Any) -> Obj:
    try:
        return dict(merge())
    except change.NotMerged as exc:
        raise impact._NotRead(f"what it makes of {who} is not known: {exc}") from None


# -- one object -----------------------------------------------------------------------------------------------------


def _judge(m: _Model, judged: Sequence[tuple[str, str, Obj | None, Obj]], by_list: bool) -> None:
    changing = []
    for who, kind, before, after in judged:
        if bad := impact._malformed(after, kind):
            raise impact._NotRead(f"{who} would have a {bad} that is missing or not of its type")
        if kind in {*_ROLLED, "ReplicaSet"} and not _sub(after, "spec", "template", "spec", "containers"):
            m.out.blocks.append(f"{who} would have no container, so the API server refuses it")
            continue
        if kind in {*_ROLLED, "ReplicaSet", "Job", "CronJob"}:
            claims = [_name(t) for t in _sub(after, "spec", "volumeClaimTemplates") or []]
            if why := contradicts.refused(_sub(impact.template_of(after), "spec"), claims):
                m.out.blocks += [f"{who}: {w}, so the API server refuses it" for w in why]
                continue
        found = (
            None
            if before is None
            else dict(change.differences(before.get("spec"), after.get("spec"), within="workload"))
        )
        if found == {}:
            if before is None or _notes_of(before) == _notes_of(after):
                m.out.notes.append(f"{who} already is as this leaves it")
                continue
            m.changes.append((kind, before, after))
            m.out.notes.append(f"{who}: only its labels or annotations change. No pod restarts for that, and what a "
                               "controller reads from them is not judged")  # fmt: skip
            continue
        if kind in {*_ROLLED, "ReplicaSet", "Job", "CronJob"}:
            m.edited[(kind, _ns(after), _name(after))] = (before, after)
        changing.append((who, kind, before, after, {str(p[0]) for p in found or () if p}))
        m.changes.append((kind, before, after))
        m.touched.add(_ns(after))
        if before is not None:
            m.effects.append(("applied", _plural(kind), before, _wanted(found or {})))
    # What one object of the files does goes by the others as they will be. A quota is there first, whatever the order.
    m.coming = {(_ns(o), _name(o)): o for _, kind, _, o, _ in changing if kind == "Service"}
    for who, kind, before, after, _ in changing:
        if kind == "ResourceQuota":
            _quota(m, who, before, after)
    for _, kind, _, after, _ in changing:
        if kind == "HorizontalPodAutoscaler":
            m.replaced_by[("horizontalpodautoscalers", _ns(after), _name(after))] = after
    sized = {(kind, _ns(o), _name(o)): _replicas(o) for _, kind, _, o, _ in changing if kind in _SCALED}
    for who, kind, before, after, changed in changing:
        if kind in {*_ROLLED, "ReplicaSet"}:
            _workload(m, who, kind, before, after, changed, by_list)
        elif kind == "Service":
            _service(m, who, before, after, changed)
        elif kind == "HorizontalPodAutoscaler":
            _autoscaler(m, who, after, sized)
        elif kind == "Ingress":
            _ingress(m, who, before, after)
        elif kind == "Job":
            _job(m, who, before, after, changed)
        elif kind == "PersistentVolumeClaim":
            _claim(m, who, before, after)
        elif kind == "CronJob":
            starts.unshown(m, who, impact.template_of(before) if before else None, impact.template_of(after))
            m.out.notes.append(f"{who} is applied: what its next run does is not judged, only whether it is let in")
    policies = [(who, before, after) for who, kind, before, after, _ in changing if kind == "NetworkPolicy"]
    if policies:
        from kube_noob import paths

        paths.judge(m, policies)
        others = sorted({kind for _, kind, before, _, _ in changing if before is not None and kind in _DECIDES})
        if others:
            m.miss(f"the connections are judged by what runs now, and this changes a {' and a '.join(others)} as well")


def _wanted(found: dict[change.Path, Any]) -> list[list[Any]]:
    """The fields a change sets, for `prove` to look for. Without a number of replicas the API server sets one."""
    return [[list(p), 1 if p == ("replicas",) and v is None else v] for p, v in found.items()]


def _quota(m: _Model, who: str, before: Obj | None, after: Obj) -> None:
    if before is not None and _scopes(before) != _scopes(after):
        m.out.blocks.append(f"{who}: its scopes cannot be changed, so the API server refuses it")
        return
    then = m._edit_quota(before or {**after, "status": {}}, _sub(after, "spec", "hard") or {}, there=before is not None)
    if then is not None:
        m.replaced_by[("resourcequotas", _ns(after), _name(after))] = then


def _job(m: _Model, who: str, before: Obj | None, after: Obj, changed: set[str]) -> None:
    if before is None:
        at_once = _sub(after, "spec", "parallelism")
        if at_once is not None and (not isinstance(at_once, int) or isinstance(at_once, bool)):
            raise impact._NotRead(f"{who} has a parallelism that is no count")
        if _sub(after, "spec", "suspend") is not True:
            m._ask("Job", after, "more", [], 1 if at_once is None else at_once)
        m.out.notes.append(f"{who} is new; what it does is not judged")
    elif fixed := sorted(changed - _JOB):
        m.out.blocks.append(f"{who}: {fixed[0]} of a Job cannot be changed, so the API server refuses it")
    else:
        m.miss(f"{who} is changed while it may be running, and which of its pods stop is not modelled")


def _claim(m: _Model, who: str, before: Obj | None, after: Obj) -> None:
    if before is None:
        starts.claim(m, who, after.get("spec"), _ns(after))
        m.out.notes.append(f"{who} is new; whether a quota lets it in is not judged")
        return
    found = dict(change.differences(before.get("spec"), after.get("spec")))
    size = found.pop(("resources", "requests", "storage"), None)
    if found:
        what = ".".join(map(str, next(iter(found))))
        m.out.blocks.append(f"{who}: {what} of a claim cannot be changed, so the API server refuses it")
        return
    try:
        old = parse_quantity(_sub(before, "spec", "resources", "requests", "storage"))
        smaller = size is None or parse_quantity(size) < old
    except (ValueError, TypeError, ArithmeticError):
        raise impact._NotRead(f"{who} has a size that is no amount") from None
    if smaller:
        m.out.blocks.append(f"{who}: a claim cannot be made smaller, so the API server refuses it")
    else:
        m.out.notes.append(f"{who} grows; whether its storage class allows that is not judged")


def _scopes(quota: Obj) -> Any:
    return change.plain([_sub(quota, "spec", "scopes"), _sub(quota, "spec", "scopeSelector")])


def _replicas(o: Obj) -> int:
    n = _sub(o, "spec", "replicas")
    return 1 if n is None else int(n)


def _labels(o: Obj) -> dict[str, str]:
    return _strings(_sub(o, "spec", "template", "metadata", "labels"))


def _workload(m: _Model, who: str, kind: str, before: Obj | None, after: Obj, changed: set[str], by_list: bool) -> None:
    if impact.selects(_sub(after, "spec", "selector"), _labels(after)) is False:
        m.out.blocks.append(f"{who}: its selector does not match the labels of its pods, so the API server refuses it")
        return
    if before is None:
        if kind == "DaemonSet":
            if m.need("resourcequotas", _ns(after), "whether a quota refuses the new pods is not known"):
                m.miss(f"{who} is new, and how many pods it wants from the quota there is not worked out")
        elif n := _replicas(after):
            m.started.append(impact._from_template(after))
            m._ask(kind, after, "more", [], n)
            m.autoscaled(kind, after, n, n)
            for t in _sub(after, "spec", "volumeClaimTemplates") or []:
                starts.claim(m, f"claim {_name(t)} of {who}", t.get("spec"), _ns(after))
        _not_root(m, who, after, [])
        starts.unshown(m, who, None, _sub(after, "spec", "template"))
        m.out.notes.append(f"{who} is new; whether its pods become ready is not judged")
        return
    if "selector" in changed:
        m.out.blocks.append(f"{who}: its selector cannot be changed, so the API server refuses it")
        return
    if kind == "StatefulSet" and (fixed := sorted(changed - _STATEFUL)):
        m.out.blocks.append(f"{who}: {fixed[0]} of a StatefulSet cannot be changed, so the API server refuses it")
        return
    m.managed(before, who)
    have, want = (_replicas(before), _replicas(after)) if kind in _SCALED else (0, 0)
    base = after if kind == "DaemonSet" else {**after, "spec": {**after["spec"], "replicas": have}}
    if want != have:
        if _sub(after, "spec", "replicas") is None:
            m.out.notes.append(f"{who}: what is applied no longer names replicas, and without it the API server sets 1")
        m._scale_one(kind, base, want)
    if want == 0 and kind in _SCALED:
        return
    if "template" not in changed:
        if changed & {"paused", "strategy", "updateStrategy"} and (why := _pending(m, kind, before)):
            m.miss(
                f"{who} {why}, and this can set it going: which pods it replaces, and how many at once, is not known"
            )
        return
    old, new = _sub(before, "spec", "template"), _sub(after, "spec", "template")
    _not_root(m, who, after, [p for p in m.pods_of(kind, before) if impact._active(p)], old)
    if kind == "ReplicaSet":
        m.out.notes.append(f"{who}: its pods keep running as they are, and only new ones follow the template")
        return
    _taken_out(m, who, old, new, by_list)
    if kind == "Deployment" and _sub(after, "spec", "paused") is True:
        m.out.notes.append(f"{who} is paused, so its pods stay as they are until it is resumed")
        return
    if kind == "DaemonSet" and not _still_wanted_there(m, who, after, old, new):
        return
    m.changed[(kind, _ns(after), _name(after))] = before
    starts.token(m, who, before, after, [p for p in m.pods_of(kind, after) if impact._active(p)])
    m._restart_one(kind, base)
    m.relabelled.append((kind, base))
    starts.unshown(m, who, old, new)
    m.out.notes.append(
        f"whether the new pods of {who} start and become ready (image, command, config, admission) is not judged"
    )


def _not_root(m: _Model, who: str, after: Obj, pods: list[Obj], old: Any = None) -> None:
    """New pods that ask not to be root, and nothing says whether they are. `starts.lacks` has those that are."""
    spec = _sub(impact.template_of(after), "spec")
    # A container that asked for it before has started with it, and another image of it is said in `unshown`.
    was = contradicts.not_root(_sub(old, "spec"), [])[1] if old is not None else {}
    for name, w in contradicts.not_root(spec, pods)[1].items():
        if old is None:  # nothing ran before it, and whether a new one becomes ready is never judged
            m.out.notes.append(f"{who}: {w}")
        elif name not in was:
            m.miss(f"{who}: {w}")


def _pending(m: _Model, kind: str, before: Obj) -> str:
    """Why its pods are not all made from the template it has now, or "" when its status or ReplicaSet says they are."""
    held = _sub(before, "status")
    status = held if isinstance(held, dict) else {}
    if kind == "StatefulSet":
        now, then = status.get("currentRevision"), status.get("updateRevision")
        return "" if now and now == then else "has an update that waits, or does not say that it has none"
    if kind == "DaemonSet":
        done, all_of_them = status.get("updatedNumberScheduled"), status.get("desiredNumberScheduled")
        return "" if done is not None and done == all_of_them else "has pods of an older template, or does not say"
    wants = change.plain(_sub(before, "spec", "template"))
    for r in m.items("replicasets", _ns(before)) or []:
        if impact._owned_by(r, "Deployment", before) and _replicas(r):
            made = change.plain(_sub(r, "spec", "template") or {})
            if isinstance(labels := _sub(made, "metadata", "labels"), dict):
                labels.pop("pod-template-hash", None)
            if made != wants:
                return "has pods of an older template"
    return ""


def _still_wanted_there(m: _Model, who: str, after: Obj, old: Any, new: Any) -> bool:
    """A DaemonSet takes its pod off every node its template does not go to any more, all at once."""
    from kube_noob import room

    where = ("nodeSelector", "affinity", "tolerations", "nodeName", "hostNetwork")
    if all(
        change.plain({k: _sub(t, "spec", k)}) == change.plain({k: _sub(new, "spec", k)}) for t in (old,) for k in where
    ):
        return True
    if change.plain(_sub(old, "spec", "tolerations")) != change.plain(_sub(new, "spec", "tolerations")):
        m.miss(f"{who} tolerates other taints then, and from which nodes that takes its pods is not worked out")
        return False
    nodes = {_name(n): n for n in m.need("nodes", None, f"which nodes {who} still goes to is not known")}
    here = [p for p in m.pods_of("DaemonSet", after) if impact._active(p)]
    lost = []
    for p in here:
        node = nodes.get(str(_sub(p, "spec", "nodeName")))
        try:
            if node is None or not room._wants_node({"spec": _sub(new, "spec")}, node):
                lost.append(p)
        except room.Unknown as exc:
            m.miss(f"which nodes {who} still goes to is not known: {exc}")
            return False
    if lost and nodes:
        m.stop(lost)
        m.out.ends.append(
            f"{who} no longer goes to the nodes of {_count(len(lost), 'pod')}, and they are deleted at once"
        )
    m.miss(f"{who} goes to other nodes then, and how its other pods are replaced is not worked out")
    return False


def _taken_out(m: _Model, who: str, old: Any, new: Any, by_list: bool) -> None:
    for part in ("containers", "initContainers"):
        had, has = (
            {str(c.get("name")) for c in _sub(t, "spec", part) or [] if isinstance(c, dict)} for t in (old, new)
        )
        if not (gone := sorted(had - has)):
            continue
        what = f"{who} loses its {'init ' if part[0] == 'i' else ''}container {', '.join(gone)}"
        if by_list:
            m.out.ends.append(f"{what}: a merge patch puts its list in place of the whole list that was there")
        else:
            m.out.notes.append(what)


def ports(template: Any) -> set[str]:
    """The names of the ports of a pod's containers, those of init containers that keep running included."""
    spec = _sub(template, "spec") or {}
    boxes = [c for c in spec.get("containers") or [] if isinstance(c, dict)]
    boxes += [c for c in spec.get("initContainers") or [] if isinstance(c, dict) and c.get("restartPolicy") == "Always"]
    found = [p for c in boxes for p in c.get("ports") or [] if isinstance(p, dict) and p.get("name")]
    return {f"{p['name']}/{p.get('protocol') or 'TCP'}" for p in found}


def _named(service: Obj) -> list[str]:
    """The container ports a Service asks for by name, as `ports` gives them."""
    held = [p for p in _sub(service, "spec", "ports") or [] if isinstance(p, dict)]
    return [f"{p['targetPort']}/{p.get('protocol') or 'TCP'}" for p in held if isinstance(p.get("targetPort"), str)]


def reaches(service: Obj, labels: dict[str, str], names: set[str]) -> bool:
    """Whether a Service sends anything to such a pod: its selector matches, and one of its ports leads somewhere."""
    selector = _strings(_sub(service, "spec", "selector"))
    if not selector or not selector.items() <= labels.items():
        return False
    held = _sub(service, "spec", "ports") or []
    return not held or len(_named(service)) < len(held) or bool(set(_named(service)) & names)


def _lost_ports(service: Obj, names: set[str]) -> list[str]:
    return sorted({n.partition("/")[0] for n in _named(service) if n not in names})


def reroute(m: _Model) -> None:
    """Which running pods each Service has now and has no more afterwards, and the other way round. A Service changes at
    once and pods one after another, so what matters too is whom the new Service finds among the old pods."""
    after_of: dict[tuple[str, str], tuple[dict[str, str], set[str], str]] = {}
    spaces = {ns for ns, _ in m.coming}
    for kind, o in m.relabelled:
        whose = f"{kind} {_ns(o)}/{_name(o)}"
        if (_ns(o), kind, _name(o)) in m.short:
            m.miss(f"the rollout of {whose} stops half way, so which Services keep its old pods is not known")
            continue
        spaces.add(_ns(o))
        for p in m.pods_of(kind, o):
            names = ports(_sub(o, "spec", "template")) | _injected(m, kind, o, p)
            after_of[(_ns(p), _name(p))] = (_labels(o), names, whose)
    for ns in sorted(spaces):
        # Pods that look the same to every Service are asked about once.
        alike: dict[Any, list[tuple[str, str]]] = {}
        for p in m.pods(ns):
            if impact._active(p):
                key = (ns, _name(p))
                now = (_strings(impact._meta(p).get("labels")), ports(p), "")
                looks = (*now, *after_of.get(key, now), impact._ready(p))
                same = tuple(tuple(sorted(x.items() if isinstance(x, dict) else x)) if isinstance(x, dict | set) else x
                             for x in looks)  # fmt: skip
                alike.setdefault(same, []).append(key)
        for s in m.need("services", ns, "whether a Service loses its pods is not known"):
            _follow(m, s, m.coming.get((ns, _name(s)), s), alike)


def _follow(m: _Model, old: Obj, new: Obj, alike: dict[Any, list[tuple[str, str]]]) -> None:
    at = (_ns(old), _name(old))
    who = f"Service {at[0]}/{at[1]}"
    had_any = found_at_once = kept = False
    for looks, keys in alike.items():
        labels, names, _, labels2, names2, whose, ready = looks
        now, then = (dict(labels), set(names)), (dict(labels2), set(names2))
        had = reaches(old, *now) and _counts(old, ready)
        has = reaches(new, *then) and _counts(new, ready)
        had_any |= had
        kept |= had and has
        found_at_once |= reaches(new, *now) and _counts(new, ready)
        if had and not has:
            m.leaves.setdefault(at, set()).update(keys)
            if whose:
                bare = {**new, "spec": {**new["spec"], "ports": []}}
                why = (f"no longer has a port named {', '.join(_lost_ports(new, then[1]))}" if reaches(bare, *then)
                       else f"no longer has the labels {who} selects")  # fmt: skip
                m.out.notes.append(f"{who}: a new pod of {whose} {why}")
        elif has and not had:
            m.joins.setdefault(at, set()).update(keys)
        elif has and (lost := set(_lost_ports(new, then[1])) - set(_lost_ports(old, now[1]))):
            port = ", ".join(sorted(lost))
            m.out.breaks.append(f"{who} sends to the port named {port}, which the pods behind it no longer have")
    if had_any and at in m.joins and not kept:
        m.miss(f"{who} sends to other pods than before, and whether those answer the same is not known")
    if had_any and not found_at_once:
        m.gaps.add(at)


def _counts(service: Obj, ready: bool | None) -> bool:
    return ready is not False or _sub(service, "spec", "publishNotReadyAddresses") is True


def _injected(m: _Model, kind: str, o: Obj, pod: Obj) -> set[str]:
    """The names of ports of containers that something puts into the pods and that are in no template."""
    before = m.changed.get((kind, _ns(o), _name(o)))
    own = {c.get("name") for part in ("containers", "initContainers")
           for c in _sub(before, "spec", "template", "spec", part) or [] if isinstance(c, dict)}  # fmt: skip
    spec = _sub(pod, "spec") or {}
    rest = {k: [c for c in spec.get(k) or [] if isinstance(c, dict) and c.get("name") not in own]
            for k in ("containers", "initContainers")}  # fmt: skip
    return ports({"spec": rest})


def _service(m: _Model, who: str, before: Obj | None, after: Obj, changed: set[str]) -> None:
    if before is None:
        m.out.notes.append(f"{who} is new; whether a pod answers behind it is not judged")
        return
    a, b = _sub(before, "spec", "clusterIP"), _sub(after, "spec", "clusterIP")
    if a and b and b != a and _sub(after, "spec", "type") != "ExternalName":
        m.out.blocks.append(f"{who}: its clusterIP cannot be changed, so the API server refuses it")
        return
    kinds = [_sub(o, "spec", "type") or "ClusterIP" for o in (before, after)]
    if "ExternalName" in kinds:
        m.miss(f"{who} is an ExternalName before or after, and what answers then is not known")
    if kinds[0] == "LoadBalancer" != kinds[1]:
        m.out.breaks.append(f"{who} is no LoadBalancer any more, so its outside address goes away")
    if kinds[0] == "NodePort" and kinds[1] == "ClusterIP":
        m.out.breaks.append(f"{who} is no NodePort any more, so nothing outside reaches it through a node")
    if other := sorted(changed - _HARMLESS):
        m.miss(f"{who} changes its {', '.join(other)}, and who that cuts off is not known")
    olds, news = _by_port(before), _by_port(after)
    for port in sorted(set(olds) & set(news)):
        if moved := [k for k in ("targetPort", "nodePort") if _to(olds[port], k) != _to(news[port], k)]:
            if moved == ["targetPort"] and isinstance(news[port].get("targetPort"), str):
                continue  # followed by its name
            m.miss(f"{who} moves port {port} ({', '.join(moved)}), and whether something listens there is not known")
    had, has = _service_ports(before), _service_ports(after)
    if not (gone := had - has) and not (set(olds) - set(news)):
        return
    used = False
    for resource, kind, _, _ in impact._FRONTS:
        for f in m.items(resource, _ns(before)) or []:
            if named := sorted(gone & set(_front_ports(f, _name(before)))):
                used = True
                m.out.breaks.append(f"{kind} {_ns(f)}/{_name(f)} sends to port {named[0]} of {who}, which goes away")
    if not used and (lost := sorted(set(olds) - set(news))):
        m.out.breaks.append(f"{who} no longer has port {', '.join(lost)}, and who uses it is not seen")


def _by_port(o: Obj) -> dict[str, Obj]:
    held = [p for p in _sub(o, "spec", "ports") or [] if isinstance(p, dict)]
    return {f"{p.get('port')}/{p.get('protocol') or 'TCP'}": p for p in held}


def _to(port: Obj, field: str) -> Any:
    """A Service that names no target sends to the port of the same number, and gets a node port when it needs one."""
    return port.get(field) if port.get(field) is not None else port.get("port") if field == "targetPort" else None


def _service_ports(o: Obj) -> set[str]:
    held = [p for p in _sub(o, "spec", "ports") or [] if isinstance(p, dict)]
    return {str(p[k]) for p in held for k in ("port", "name") if p.get(k)}


def _front_ports(front: Obj, service: str) -> Iterable[str]:
    """The ports of a Service an Ingress or HTTPRoute names."""

    def walk(v: Any) -> Iterable[str]:
        if isinstance(v, dict):
            inner = v.get("service")
            if isinstance(inner, dict) and inner.get("name") == service and isinstance(inner.get("port"), dict):
                yield from (str(x) for x in inner["port"].values())
            if v.get("name") == service and isinstance(v.get("port"), int):
                yield str(v["port"])
            for x in v.values():
                yield from walk(x)
        elif isinstance(v, list):
            for x in v:
                yield from walk(x)

    return walk(front.get("spec"))


def _ingress(m: _Model, who: str, before: Obj | None, after: Obj) -> None:
    ns = _ns(after)
    there = {_name(s): s for s in m.need("services", ns, f"whether {who} sends to Services that exist is not known")}
    there |= {n: o for (space, n), o in m.coming.items() if space == ns}
    if m.items("services", ns) is not None:
        for name in sorted(impact._ingress_backends(after)):
            if name not in there:
                m.out.breaks.append(f"{who} sends to Service {ns}/{name}, which is not there")
            elif lost := sorted(set(_front_ports(after, name)) - _service_ports(there[name])):
                m.out.breaks.append(f"{who} sends to port {lost[0]} of Service {ns}/{name}, which has no such port")
    if before is None:
        return
    olds, news = _by_host(before), _by_host(after)
    for host in sorted(set(olds) - set(news)):
        m.out.breaks.append(f"{who} no longer routes {host}")
    rest = [{k: v for k, v in o["spec"].items() if k != "rules"} for o in (before, after)]
    if change.plain(rest[0]) != change.plain(rest[1]) or any(olds[h] != news[h] for h in set(olds) & set(news)):
        m.miss(f"{who} changes its paths, its backends or its class, and who that cuts off is not known")


def _by_host(o: Obj) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for r in _sub(o, "spec", "rules") or []:
        out.setdefault(str(r.get("host") or "any host"), []).append(change.plain(r))
    return out


def _autoscaler(m: _Model, who: str, after: Obj, sized: dict[tuple[str, str, str], int]) -> None:
    """``sized`` holds the replicas of the workloads that change in the same command."""
    ns, spec = _ns(after), after["spec"]
    low, high = spec.get("minReplicas"), spec.get("maxReplicas")
    low = 1 if low is None else low
    if not all(isinstance(n, int) and not isinstance(n, bool) for n in (low, high)):
        raise impact._NotRead(f"{who} has a minimum or maximum that is no count")
    if low > high:
        m.out.blocks.append(f"{who}: its minimum of {low} is above its maximum of {high}, so the API server refuses it")
        return
    ref = spec.get("scaleTargetRef") or {}
    kind, name = str(ref.get("kind")), str(ref.get("name"))
    for h in m.need("horizontalpodautoscalers", ns, "whether another autoscaler has the same target is not known"):
        other = _sub(h, "spec", "scaleTargetRef") or {}
        if _name(h) != _name(after) and (other.get("kind"), other.get("name")) == (kind, name):
            m.out.fights.append(f"{who} and HorizontalPodAutoscaler {ns}/{_name(h)} both size {kind} {ns}/{name}")
    if kind not in _SCALED:
        m.miss(f"{who} scales a {kind}, which is not modelled")
        return
    target = next((o for o in m.need(_plural(kind), ns, f"the size of its target {name} is not known")
                   if _name(o) == name), None)  # fmt: skip
    now = sized.get((kind, ns, name), None if target is None else _replicas(target))
    if now is None:
        if m.items(_plural(kind), ns) is not None:
            m.miss(f"{who} scales {kind} {ns}/{name}, which is not there")
    elif now == 0:
        m.out.notes.append(f"{who} does nothing while {kind} {ns}/{name} asks for 0 pods")
    elif low <= now <= high:
        m.out.notes.append(f"{who} keeps {kind} {ns}/{name} between {low} and {high}; it asks for {now} now")
    elif target is not None and _replicas(target) == now:
        m._scale_one(kind, target, high if now > high else low, by=who)
    # Otherwise the size in the same files is the one that does not last, and `_Model.autoscaled` said so.
