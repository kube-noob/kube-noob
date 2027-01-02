"""What ``helm upgrade`` does to what is running, for ``kube-noob plan`` (G735).

Helm works out an upgrade from three things: the manifest the release has now, the one the chart makes with its new
values, and what is there. Two of them it is given here, since a chart is a program that only Helm runs, and the
release is kept in a Secret, which kube-noob never reads:

    helm get manifest web -n shop > now.yaml
    helm template web ./chart -n shop --is-upgrade -f values.yaml > new.yaml
    kube-noob --cluster-enabled plan 'helm upgrade web ./chart -n shop -f values.yaml' \\
        --current now.yaml --rendered new.yaml

Then it is a change like any other. What the new manifest holds is merged as `kubectl apply` merges it, with the old
manifest as what was applied last (``kube_noob.edits``). What only the old one holds is deleted, unless it is marked
keep. An object that is there and belongs to somebody else is refused by Helm. What a hook runs is not known.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from kube_noob import change, edits, impact
from kube_noob.impact import _controller, _name, _ns, _strings

if TYPE_CHECKING:
    from kube_noob.impact import _Model

Obj = dict[str, Any]
Key = tuple[str, str, str]

_NAME, _SPACE = "meta.helm.sh/release-name", "meta.helm.sh/release-namespace"
_HOOK, _POLICY = "helm.sh/hook", "helm.sh/resource-policy"
#: What a hook can be and do nothing by itself: it is there for another hook to read.
_QUIET_HOOKS = {"ConfigMap", "Secret", "ServiceAccount"}
#: Kinds that decide together who may do or reach what. Taking one away and changing another is one question.
_TOGETHER = {
    **dict.fromkeys(("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ServiceAccount"), "rights"),
    **dict.fromkeys(impact._HOOKS, "webhooks"), "NetworkPolicy": "network policies",
}  # fmt: skip

HOW = (
    "give what the release has now and what the chart makes: `helm get manifest RELEASE -n NAMESPACE > now.yaml`, "
    "`helm template RELEASE CHART -n NAMESPACE --is-upgrade > new.yaml` with the same values, and then "
    "`--current now.yaml --rendered new.yaml`"
)


def _notes(o: Obj) -> dict[str, str]:
    meta = o.get("metadata")
    return _strings(meta.get("annotations")) if isinstance(meta, dict) else {}


def _keyed(m: _Model, documents: list[Obj], which: str) -> dict[Key, Obj]:
    out: dict[Key, Obj] = {}
    for o in documents:
        kind, meta = o.get("kind"), o.get("metadata")
        if not isinstance(kind, str) or not isinstance(meta, dict) or not isinstance(meta.get("name"), str):
            raise impact._NotRead(f"{which} holds something that is no Kubernetes object with a name")
        ns = "" if kind in impact._CLUSTER_WIDE else str(meta.get("namespace") or m.ns)
        key = (kind, ns, meta["name"])
        if key in out:
            raise impact._NotRead(f"{which} holds {_who(key)} twice")
        out[key] = {**o, "metadata": {**meta, **({"namespace": ns} if ns else {})}}
    return out


def _who(key: Key) -> str:
    kind, ns, name = key
    return f"{kind} {f'{ns}/' if ns else ''}{name}"


def _plural(kind: str) -> str:
    return next((p for p, k in impact._KIND_OF.items() if k == kind), "")


def _live(m: _Model, key: Key) -> tuple[Obj | None, bool]:
    """The object as it is there, and whether that is known."""
    kind, ns, name = key
    if not (plural := _plural(kind)):
        return None, False
    found = m.items(plural, ns or None)
    return next((x for x in found or [] if _name(x) == name), None), found is not None


def upgrade(m: _Model, rendered: list[Obj], current: list[Obj]) -> None:
    if len(m.args.positional) != 2:
        raise impact._NotRead("it does not name one release and one chart")
    release = m.args.positional[0]
    new = _keyed(m, [o for o in rendered if _HOOK not in _notes(o)], "what the chart makes")
    old = _keyed(m, [o for o in current if _HOOK not in _notes(o)], "what the release has now")
    if not new:
        raise impact._NotRead("what the chart makes holds no object")
    if not old:
        raise impact._NotRead(
            "what the release has now holds no object. `helm get manifest` of a release that is not there writes "
            "nothing; for the first install ask about `kubectl apply -f new.yaml`"
        )
    _belongs(m, release, new, old)
    for key, was in old.items():
        live, _ = _live(m, key)
        if live is not None:
            # Helm's three-way merge is kubectl's, with its own manifest as what was applied last.
            meta = live["metadata"]
            meta["annotations"] = {**_strings(meta.get("annotations")), change.LAST: json.dumps(was)}
    _conflicts(m, new)
    for o in rendered:
        _hook(m, o)
    m.args.flags.pop("--namespace", None)  # an object of a chart may be in another namespace than the release
    edits.apply(m, list(new.values()))
    _removed(m, {k: o for k, o in old.items() if k not in new}, set(new))
    m.out.notes.append(
        "a chart's `crds` folder is not touched by an upgrade, and what a template makes up each time (a password, a "
        "certificate) or looks up in the cluster is another one when the upgrade runs"
    )


def _belongs(m: _Model, release: str, new: dict[Key, Obj], old: dict[Key, Obj]) -> None:
    others = set()
    for key in old:
        live, _ = _live(m, key)
        named = _notes(live).get(_NAME) if live else None
        if named and named != release:
            others.add(named)
    if others:
        raise impact._NotRead(f"what --current holds belongs to release {min(others)[:60]}, and not to {release[:60]}")
    # What Helm made says so on itself. One that neither file has was left out of --current: Helm would delete it.
    for plural in impact._IN_NAMESPACE:
        kind = next(k for p, k, _ in impact._KINDS.values() if p == plural)
        for o in m.items(plural, m.ns) or []:
            notes, key = _notes(o), (kind, m.ns, _name(o))
            if _controller(o) is not None:
                continue  # a ReplicaSet has the annotations of its Deployment, and Helm did not make it
            ours = notes.get(_NAME) == release and notes.get(_SPACE, m.ns) == m.ns
            if ours and key not in old and key not in new and notes.get(_POLICY) != "keep":
                m.miss(f"{_who(key)} is of this release and is not in --current, which is cut or of another revision")
    if impact._on(m.args, "--take-ownership"):
        return
    for key in sorted(set(new) - set(old)):
        live, sure = _live(m, key)
        if live is None:
            if not sure:
                m.out.notes.append(f"{_who(key)} is new in the chart. When one is there already that is not this "
                                   "release's, Helm refuses the upgrade, and that could not be looked up")  # fmt: skip
            continue
        notes = _notes(live)
        if notes.get(_NAME) != release or notes.get(_SPACE, m.ns) != m.ns:
            by = f"release {notes[_NAME]}" if notes.get(_NAME) else "no release"
            m.out.blocks.append(f"{_who(key)} is there already and belongs to {by}, so Helm refuses the whole upgrade")


def _conflicts(m: _Model, new: dict[Key, Obj]) -> None:
    """Helm 4 applies on the server, which refuses to take a field from somebody else who gave it another value. A
    release that Helm 3 installed goes on as it was (--server-side=auto), and there the field is overwritten."""
    how = m.args.flags.get("--server-side", "auto").lower()
    if how == "false" or impact._on(m.args, "--force-conflicts"):
        return
    for key, o in sorted(new.items(), key=lambda kv: kv[0]):
        live, _ = _live(m, key)
        if live is None:
            continue
        setters = change.Setters(live)
        applies = any(x["manager"] == "helm" and x.get("operation") == "Apply" for x in setters.managers)
        if setters.managers and how != "true" and not applies:
            continue
        try:
            found = change.undone(live, o)
        except change.NotMerged:
            continue  # it is said where the change itself is worked out
        for x in found[0] if found else ():
            if x.now is None or x.wants is None:
                continue
            at = change.shown(x.path)
            if not setters.managers:
                m.out.notes.append(f"{_who(key)}: {at} was changed by somebody. Helm 4 may refuse the upgrade for it, "
                                   "and an export with `kubectl get --show-managed-fields` says who")  # fmt: skip
            elif by := setters.others(x.path, "helm"):
                m.out.blocks.append(f"{_who(key)}: {at} was set by {', '.join(by)}, so Helm 4 refuses the whole "
                                    "upgrade with a conflict, unless it has --force-conflicts")  # fmt: skip


def _hook(m: _Model, o: Obj) -> None:
    when = {x.strip().lower() for x in _notes(o).get(_HOOK, "").split(",")} & {"pre-upgrade", "post-upgrade"}
    if not when or impact._on(m.args, "--no-hooks"):
        return
    who = f"{str(o.get('kind'))[:60]} {_name(o)}"
    if o.get("kind") in {"Job", "Pod"}:
        before = "before anything else, and when it fails nothing is changed" if "pre-upgrade" in when else "afterwards"
        m.miss(f"{who} is a hook that runs {before}: what its program does is not known")
    elif o.get("kind") in _QUIET_HOOKS:
        m.out.notes.append(f"{who} is a hook: it is deleted and made again")
    else:
        m.miss(f"{who} is a hook, so it is deleted and made again with each upgrade: what that does is not judged")


def _removed(m: _Model, gone: dict[Key, Obj], stays: set[Key]) -> None:
    from kube_noob import paths, rights, webhooks

    before = len(m.gone)
    known = {kind for _, kind, _ in impact._KINDS.values()}
    for key, was in sorted(gone.items(), key=lambda kv: kv[0]):
        kind = key[0]
        live, sure = _live(m, key)
        # Helm asks the object that is there, and the manifest when there is none.
        if _notes(live or was).get(_POLICY) == "keep":  # written so, and not as Keep: an upgrade compares no other way
            m.out.notes.append(f"{_who(key)} is no longer in the chart and is marked keep, so it stays")
        elif kind not in known:
            m.miss(f"{_who(key)} is no longer in the chart and is deleted, and what that does is not modelled")
        elif live is not None and kind == "Namespace":
            m._namespace(live)
        elif live is not None:
            m._delete_one(kind, live)
        elif sure:
            m.out.notes.append(f"{_who(key)} is no longer in the chart, and is gone already")
        else:
            m.miss(f"{_who(key)} is no longer in the chart and is deleted, and it could not be read")
    left = m.gone[before:]
    for what in sorted({_TOGETHER[k] for k, _ in left if k in _TOGETHER} & {_TOGETHER.get(k, "") for k, *_ in stays}):
        m.miss(f"it takes away some {what} and keeps or changes others: the two are judged one without the other")
    webhooks.judge(m, [(k, o, None) for k, o in left if k in impact._HOOKS])
    rights.judge(m, [(k, o, None) for k, o in left if k in rights.KINDS])
    rights.gone(m, [o for k, o in left if k == "ServiceAccount"])
    paths.judge(m, [(f"NetworkPolicy {_ns(o)}/{_name(o)}", o, None) for k, o in left if k == "NetworkPolicy"])
