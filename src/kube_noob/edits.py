"""What an edited object does to what is running, for `kube-noob plan` (G626).

`plan` reads `kubectl apply -f`, `kubectl patch` and `kubectl set image` as a change from one object to another
(kube_noob.change) and asks what the controllers do about the difference: a new pod template is a rollout, another
number of replicas a scale, a Service with other labels sends its traffic elsewhere, and an autoscaler with a lower
maximum takes pods away. What it does not judge is said, and is no allow.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Any

from kube_noob import change, impact
from kube_noob.impact import _count, _name, _ns, _strings, _sub

if TYPE_CHECKING:
    from kube_noob.impact import _Model

Obj = dict[str, Any]

_SCALED = ("Deployment", "StatefulSet", "ReplicaSet")
_ROLLED = ("Deployment", "StatefulSet", "DaemonSet")
#: The group each kind this judges belongs to: a Knative Service is no Service.
_GROUPS = {
    **dict.fromkeys((*_ROLLED, "ReplicaSet"), "apps"), "Service": "", "ResourceQuota": "",
    "HorizontalPodAutoscaler": "autoscaling", "Ingress": "networking.k8s.io", "Job": "batch", "CronJob": "batch",
}  # fmt: skip
#: Kinds that stop no pod, take no endpoint and delete no volume by being applied.
_QUIET = {
    ("", "ConfigMap"): "pods that mount it see the new content, and what they do with it is not judged",
    ("", "Secret"): "pods that mount it see the new content, and what they do with it is not judged",
    ("", "ServiceAccount"): "", ("", "Namespace"): "its labels can decide which policies apply to new pods",
    ("", "PersistentVolumeClaim"): "", ("policy", "PodDisruptionBudget"): "whether it blocks a drain is not judged",
}  # fmt: skip
_CLUSTER_WIDE = {"Namespace"}
#: What may be changed in the spec of a StatefulSet; the API server refuses the rest.
_STATEFUL = {"replicas", "ordinals", "template", "updateStrategy", "revisionHistoryLimit", "minReadySeconds",
             "persistentVolumeClaimRetentionPolicy"}  # fmt: skip


def _plural(kind: str) -> str:
    return next(p for p, k in impact._KIND_OF.items() if k == kind)


def _group(o: Obj) -> str:
    return str(o.get("apiVersion") or "").rpartition("/")[0]


# -- the three commands ---------------------------------------------------------------------------------------------


def apply(m: _Model, documents: list[Obj]) -> None:
    """`kubectl apply -f`: each object of the files, against the one that is there."""
    if not documents:
        raise impact._NotRead("its files hold no Kubernetes object")
    seen = set()
    pairs = []
    for o in documents:
        kind, group = str(o.get("kind")), _group(o)
        meta = o.get("metadata")
        if not isinstance(meta, dict) or not isinstance(meta.get("name"), str):
            raise impact._NotRead(f"a {kind[:40]} in its files has no name")
        ns = "" if kind in _CLUSTER_WIDE else str(meta.get("namespace") or m.ns)
        who = f"{kind} {f'{ns}/' if ns else ''}{meta['name']}"
        if (group, kind, ns, meta["name"]) in seen:
            raise impact._NotRead(f"its files hold {who} twice")
        seen.add((group, kind, ns, meta["name"]))
        given = m.args.flags.get("--namespace")
        if given and ns and ns != given:
            m.out.blocks.append(f"{who} names another namespace than -n {given}, so kubectl refuses it")
            continue
        pairs.append((who, kind, group, ns, o))
    judged = []
    for who, kind, group, ns, wanted in pairs:
        if (group, kind) in _QUIET:
            if why := _QUIET[(group, kind)]:
                m.out.notes.append(f"{who} is applied: {why}")
        elif _GROUPS.get(kind) != group:
            m.miss(f"{who} is applied, and what that does is not modelled")
        else:
            plural = _plural(kind)
            found = m.need(plural, ns, f"whether {who} is there already is not known")
            if m.items(plural, ns) is None:
                continue
            live = next((x for x in found if _name(x) == _name(wanted)), None)
            o = {**wanted, "metadata": {**wanted["metadata"], "namespace": ns}}
            if live is None and any(who in x for x in m.out.missing):
                continue  # it is there and could not be read
            judged.append(
                (who, kind, live, o if live is None else _merged(who, lambda a=live, b=o: change.applied(a, b)))
            )
    _judge(m, judged, by_list=False)


def patch(m: _Model) -> None:
    how = m.args.flags.get("--type", "strategic")
    if how not in {"strategic", "merge"}:
        raise impact._NotRead(f"a patch of type {how[:20]} is not modelled")
    body = _body(m.args.flags.get("--patch"))
    judged = []
    for plural, kind, name in impact._targets(m.args):
        if kind not in _GROUPS or not name:
            raise impact._NotRead(f"patching a {kind} is not modelled, or it is not named in full")
        for live in m.find(plural, kind, name):
            who = f"{kind} {_ns(live)}/{name}"
            judged.append((who, kind, live, _merged(who, lambda a=live: change.patched(a, body, how))))
    _judge(m, judged, by_list=how == "merge")


def set_image(m: _Model) -> None:
    images = dict(p.partition("=")[::2] for p in m.args.positional if "=" in p)
    m.args.positional = [p for p in m.args.positional if "=" not in p]
    if not images or not all(images.values()):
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


def _body(text: str | None) -> Any:
    from kube_noob.errors import KubeNoobError
    from kube_noob.yamlio import load_documents

    try:
        docs = load_documents(text or "")
    except KubeNoobError:
        raise impact._NotRead("its patch cannot be read") from None
    if len(docs) != 1 or not isinstance(docs[0].data, dict):
        raise impact._NotRead("its patch is not one object")
    return docs[0].data


def _merged(who: str, merge: Any) -> Obj:
    try:
        return dict(merge())
    except change.NotMerged as exc:
        raise impact._NotRead(f"what it makes of {who} is not known: {exc}") from None


# -- one object -----------------------------------------------------------------------------------------------------


def _judge(m: _Model, judged: Sequence[tuple[str, str, Obj | None, Obj]], by_list: bool) -> None:
    for who, kind, _, after in judged:
        if bad := impact._malformed(after, kind):
            raise impact._NotRead(f"{who} would have a {bad} that is missing or not of its type")
    m.coming = {(_ns(o), _name(o)): o for _, kind, _, o in judged if kind == "Service"}
    for who, kind, before, after in judged:
        if before is not None and change.plain(before.get("spec")) == change.plain(after.get("spec")):
            m.out.notes.append(f"{who} already is as this leaves it")
            continue
        m.touched.add(_ns(after))
        if before is not None:
            m.effects.append(("applied", _plural(kind), before, None))
        if kind in {*_ROLLED, "ReplicaSet"}:
            _workload(m, who, kind, before, after, by_list)
        elif kind == "Service":
            _service(m, who, before, after)
        elif kind == "HorizontalPodAutoscaler":
            _autoscaler(m, who, before, after)
        elif kind == "ResourceQuota":
            if before is not None and _scopes(before) != _scopes(after):
                m.out.blocks.append(f"{who}: its scopes cannot be changed, so the API server refuses it")
                continue
            m._edit_quota(
                before or {**after, "status": {}}, _sub(after, "spec", "hard") or {}, there=before is not None
            )
        elif kind == "Ingress":
            _ingress(m, who, before, after)
        elif kind == "Job" and before is not None:
            m.out.blocks.append(f"{who} is there already, and the API server refuses most changes of a Job")
        else:
            m.out.notes.append(f"{who} is applied: what its next run does is not judged")


def _scopes(quota: Obj) -> Any:
    return change.plain([_sub(quota, "spec", "scopes"), _sub(quota, "spec", "scopeSelector")])


def _replicas(o: Obj) -> int:
    n = _sub(o, "spec", "replicas")
    return 1 if n is None else int(n)


def _labels(o: Obj) -> dict[str, str]:
    return _strings(_sub(o, "spec", "template", "metadata", "labels"))


def _workload(m: _Model, who: str, kind: str, before: Obj | None, after: Obj, by_list: bool) -> None:
    wants = _labels(after)
    if impact.selects(_sub(after, "spec", "selector"), wants) is False:
        m.out.blocks.append(
            f"{who}: its selector does not match the labels of its own pods, so the API server refuses it"
        )
        return
    if before is None:
        if kind != "DaemonSet" and (n := _replicas(after)):
            m.started.append(impact._from_template(after))
            m._ask(kind, after, "more", [], n)
        m.out.notes.append(f"{who} is new; whether its pods find a node and become ready is not judged")
        return
    changed = {str(p[0]) for p, _ in change.differences(before.get("spec"), after.get("spec")) if p}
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
    old, new = _sub(before, "spec", "template"), _sub(after, "spec", "template")
    if change.plain(old) == change.plain(new):
        return
    if kind == "ReplicaSet":
        m.out.notes.append(f"{who}: its pods keep running as they are, and only new ones follow the template")
        return
    _taken_out(m, who, old, new, by_list)
    if kind == "Deployment" and _sub(after, "spec", "paused") is True:
        m.out.notes.append(f"{who} is paused, so its pods stay as they are until it is resumed")
        return
    m.changed[(kind, _ns(after), _name(after))] = before
    m._restart_one(kind, base)
    m.relabelled.append((kind, base))
    m.out.notes.append(
        f"whether the new pods of {who} start and become ready (image, command, config, admission) is not judged"
    )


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
    """Which running pods each Service has now and has no more afterwards, and the other way round."""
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
        there = {_name(s): s for s in m.need("services", ns, "whether a Service loses its pods is not known")}
        for name, old in sorted(there.items()):
            new = m.coming.get((ns, name), old)
            who = f"Service {ns}/{name}"
            for p in m.pods(ns):
                if not impact._active(p):
                    continue
                key = (ns, _name(p))
                now = (_strings(impact._meta(p).get("labels")), ports(p), "")
                then = after_of.get(key, now)
                had, has = reaches(old, now[0], now[1]), reaches(new, then[0], then[1])
                if had and not has:
                    m.leaves.setdefault((ns, name), set()).add(key)
                    if key in after_of:
                        bare = {**new, "spec": {**new["spec"], "ports": []}}
                        why = (f"no longer has a port named {', '.join(_lost_ports(new, then[1]))}"
                               if reaches(bare, then[0], then[1]) else
                               f"no longer has the labels {who} selects")  # fmt: skip
                        m.out.notes.append(f"{who}: a new pod of {then[2]} {why}")
                elif has and not had:
                    m.joins.setdefault((ns, name), set()).add(key)
                elif has and (lost := set(_lost_ports(new, then[1])) - set(_lost_ports(old, now[1]))):
                    port = ", ".join(sorted(lost))
                    m.out.breaks.append(
                        f"{who} sends to the port named {port}, which the pods behind it no longer have"
                    )


def _injected(m: _Model, kind: str, o: Obj, pod: Obj) -> set[str]:
    """The names of ports of containers that something puts into the pods and that are in no template."""
    before = m.changed.get((kind, _ns(o), _name(o)))
    own = {c.get("name") for part in ("containers", "initContainers")
           for c in _sub(before, "spec", "template", "spec", part) or [] if isinstance(c, dict)}  # fmt: skip
    spec = _sub(pod, "spec") or {}
    rest = {k: [c for c in spec.get(k) or [] if isinstance(c, dict) and c.get("name") not in own]
            for k in ("containers", "initContainers")}  # fmt: skip
    return ports({"spec": rest})


def _service(m: _Model, who: str, before: Obj | None, after: Obj) -> None:
    if before is None:
        m.out.notes.append(f"{who} is new; whether a pod answers behind it is not judged")
        return
    for ip in ("clusterIP",):
        a, b = _sub(before, "spec", ip), _sub(after, "spec", ip)
        if a and b != a and _sub(after, "spec", "type") != "ExternalName":
            m.out.blocks.append(f"{who}: its {ip} cannot be changed, so the API server refuses it")
            return
    kinds = [_sub(o, "spec", "type") or "ClusterIP" for o in (before, after)]
    if "ExternalName" in kinds and kinds[0] != kinds[1]:
        m.miss(f"{who} changes its type to or from ExternalName, and what answers then is not known")
    if kinds[0] == "LoadBalancer" != kinds[1]:
        m.out.breaks.append(f"{who} is no LoadBalancer any more, so its outside address goes away")
    if kinds[0] == "NodePort" and kinds[1] == "ClusterIP":
        m.out.breaks.append(f"{who} is no NodePort any more, so nothing outside reaches it through a node")
    had, has = _service_ports(before), _service_ports(after)
    if not (gone := had - has):
        return
    used = False
    for resource, kind, _, _ in impact._FRONTS:
        for f in m.items(resource, _ns(before)) or []:
            if named := sorted(gone & set(_front_ports(f, _name(before)))):
                used = True
                m.out.breaks.append(f"{kind} {_ns(f)}/{_name(f)} sends to port {named[0]} of {who}, which goes away")
    if not used:
        numbers = sorted(p for p in gone if p.isdigit())
        m.out.breaks.append(
            f"{who} no longer has port {', '.join(numbers) or sorted(gone)[0]}, and who uses it is not seen"
        )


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
    there = {_name(s) for s in m.need("services", ns, f"whether {who} sends to Services that exist is not known")}
    there |= {n for space, n in m.coming if space == ns}
    if m.items("services", ns) is not None:
        for name in sorted(impact._ingress_backends(after) - there):
            m.out.breaks.append(f"{who} sends to Service {ns}/{name}, which is not there")
    if before is not None:
        hosts = [{str(r.get("host") or "any host") for r in _sub(o, "spec", "rules") or [] if isinstance(r, dict)}
                 for o in (before, after)]  # fmt: skip
        for host in sorted(hosts[0] - hosts[1]):
            m.out.breaks.append(f"{who} no longer routes {host}")
        m.out.notes.append(f"{who} changes; which path goes where is not compared")


def _autoscaler(m: _Model, who: str, before: Obj | None, after: Obj) -> None:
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
            m.out.fights.append(
                f"{who} and HorizontalPodAutoscaler {ns}/{_name(h)} both set the size of {kind} {ns}/{name}"
            )
    if kind not in _SCALED:
        m.miss(f"{who} scales a {kind}, which is not modelled")
        return
    target = next((o for o in m.need(_plural(kind), ns, f"the size of its target {name} is not known")
                   if _name(o) == name), None)  # fmt: skip
    if target is None:
        if m.items(_plural(kind), ns) is not None:
            m.miss(f"{who} scales {kind} {ns}/{name}, which is not there")
        return
    now = _replicas(target)
    if now == 0:
        m.out.notes.append(f"{who} does nothing while {kind} {ns}/{name} asks for 0 pods")
    elif not low <= now <= high:
        m._scale_one(kind, target, high if now > high else low, by=who)
    else:
        m.out.notes.append(f"{who} keeps {kind} {ns}/{name} between {low} and {high}; it runs {_count(now, 'pod')} now")
