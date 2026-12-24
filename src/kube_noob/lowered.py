"""Which guards were taken down or weakened, by whom, and whether they are back, for ``posture lowered`` (G647).

Somebody deletes a webhook to get a deployment through, sets a policy to report only, or takes the Pod Security label
off a namespace, and means to put it back. An intruder does the same and does not. Every one of these is a request, so
the audit log has it. ``posture guards`` says what is weak now; this says who made it so, from where and when, and what
was let in meanwhile.

- **A delete is a fact, and so is what was made again after it.** The time between is the time without the guard, and
  what was created in it is listed: putting the guard back does not look at it again.
- **A change is judged by its content.** The log has that only where the audit policy writes request bodies. Without
  one, the object as it is now is looked at: weak now and changed is said and is not decided, since it may have been
  weak all along. A change that is seen and not understood, such as another rule of a NetworkPolicy, is said as well
  and is never taken for harmless.
- **Nothing found counts only in a log without gaps.**
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob.containment import runtime
from kube_noob.errors import KubeNoobError
from kube_noob.sanitize import loads_bounded

Obj = dict[str, Any]
_ENFORCE = "pod-security.kubernetes.io/enforce"
_ADMISSION = "admissionregistration.k8s.io"
#: API group -> its resources that guard, or None for every resource of the group. The second value says whether what
#: is created while it is down went past it.
_GUARDS: dict[str, tuple[frozenset[str] | None, bool]] = {
    _ADMISSION: (None, True), "kyverno.io": (frozenset({"clusterpolicies", "policies"}), True),
    "policies.kyverno.io": (None, True), "constraints.gatekeeper.sh": (None, True),
    "templates.gatekeeper.sh": (None, True), "config.gatekeeper.sh": (None, True),
    "networking.k8s.io": (frozenset({"networkpolicies"}), False),
    "policy.networking.k8s.io": (None, False),
    "cilium.io": (frozenset({"ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies", "tracingpolicies",
                             "tracingpoliciesnamespaced"}), False),
    "projectcalico.org": (frozenset({"networkpolicies", "globalnetworkpolicies"}), False),
    "crd.projectcalico.org": (frozenset({"networkpolicies", "globalnetworkpolicies"}), False),
    "security.openshift.io": (frozenset({"securitycontextconstraints"}), True),
}  # fmt: skip
#: Kinds that let something past a guard: making one weakens, and taking it away does not.
_EXCEPTIONS = frozenset({("kyverno.io", "policyexceptions"), ("policies.kyverno.io", "policyexceptions")})
#: What a guard at the door looks at, and what can carry an intruder.
_CARRIES = frozenset({"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "replicationcontrollers",
                      "jobs", "cronjobs"})  # fmt: skip
_WRITES = frozenset({"create", "update", "patch", "delete", "deletecollection"})
#: The namespace is gone, and what was in it goes with it.
_SWEEPER = "system:serviceaccount:kube-system:namespace-controller"
_FIRST = "the log does not hold how it was before"
MOST = 20


class LoweredError(KubeNoobError):
    """Input that cannot be used."""


# -- what a value means --------------------------------------------------------------------------------------------


def _weak(key: str, value: Any) -> str:
    """Why this value of this field lets more through, or "". ``None`` is a field that is taken out."""
    low = str(value).lower()
    if key == "failurePolicy" and low == "ignore":
        return "failurePolicy is Ignore: when it does not answer, everything passes"
    if key in {"validationFailureAction", "failureAction"} and low == "audit":
        return f"{key} is {value}: it only reports"
    if key == "enforcementAction" and low in {"dryrun", "warn"}:
        return f"enforcementAction is {value}: it only reports"
    if key == "validationActions" and isinstance(value, list) and "Deny" not in value:
        return f"validationActions are {', '.join(str(v) for v in value) or 'none'}: it denies nothing"
    if key == _ENFORCE and (value is None or low in {"", "privileged"}):
        return "Pod Security enforces nothing there" + (" (the label was taken off)" if value is None else "")
    return ""


def _fields(body: Any, depth: int = 0) -> Iterator[tuple[str, Any]]:
    """Every field of a request body: of an object, of a merge patch, or of the steps of a JSON patch."""
    if depth > 40:
        return
    if isinstance(body, list):
        for x in body:
            if isinstance(x, dict) and isinstance(x.get("path"), str) and x.get("op") in {"add", "replace", "remove"}:
                last = x["path"].rpartition("/")[2].replace("~1", "/").replace("~0", "~")
                yield last, None if x["op"] == "remove" else x.get("value")
                yield from _fields(x.get("value"), depth + 1)
            else:
                yield from _fields(x, depth + 1)
    elif isinstance(body, dict):
        for k, v in body.items():
            if k in {"annotations", "managedFields", "status"}:  # what kubectl wrote down of an earlier state
                continue
            yield str(k), v
            yield from _fields(v, depth + 1)


def _why(body: Any) -> list[str]:
    return list(dict.fromkeys(w for k, v in _fields(body) if (w := _weak(k, v))))


def _state(o: Obj, namespace: bool) -> list[str]:
    """What is weak in an object as it is. A namespace without the label enforces nothing, which no field shows."""
    if namespace:
        meta = o.get("metadata")
        labels = meta.get("labels") if isinstance(meta, dict) else None
        found = _weak(_ENFORCE, labels.get(_ENFORCE, "") if isinstance(labels, dict) else "")
        return [found] if found else []
    return _why({k: v for k, v in o.items() if k != "metadata"})


# -- reading the log -----------------------------------------------------------------------------------------------


@dataclass
class _Write:
    e: runtime.Event
    body: Any

    @property
    def row(self) -> Obj:
        e = self.e
        who = e.authenticated or e.user
        if e.user and e.user != who:
            who = f"{who} as {e.user}"
        pod = f"{e.token[0].split(':')[2]}/{e.token[1]}" if e.token[1] else ""
        return {"who": who, "pod": pod, "from": e.source, "at": e.at, "did": e.verb}


@dataclass
class _Log:
    guards: dict[tuple[str, str, str, str], list[_Write]] = field(default_factory=dict)
    carried: list[_Write] = field(default_factory=list)


def _guard(group: str, resource: str) -> bool:
    if (group, resource) in {("", "namespaces"), *_EXCEPTIONS}:
        return True
    kinds, _ = _GUARDS.get(group, (frozenset(), False))
    return kinds is None or resource in kinds


def _read(lines: Iterable[str]) -> _Log:
    out = _Log()
    held: dict[Any, _Write] = {}
    for n, line in enumerate(lines):
        if not any(f'"{v}' in line or f'\\"{v}' in line for v in ("create", "update", "patch", "delete")):
            continue
        start = line.find("{")
        try:
            body = loads_bounded(line[start:]) if start >= 0 else None
        except (ValueError, RecursionError):
            continue  # counted by the reader of the whole log
        for k, item in enumerate(runtime._unwrapped(body)):
            if not isinstance(item, dict) or not isinstance(item.get("verb"), str):
                continue
            e = runtime._event(item)
            if (
                e.authenticated == _SWEEPER
                or e.verb not in _WRITES
                or e.sub
                or e.dry_run
                or e.refused
                or e.when is None
            ):
                continue
            if item.get("stage") in {"RequestReceived", "ResponseStarted"}:
                continue
            if not _guard(e.group, e.resource) and not (e.verb == "create" and e.resource in _CARRIES):
                continue
            held[(e.request, e.verb, e.what) if all(e.request) else (n, k)] = _Write(e, item.get("requestObject"))
    for w in sorted(held.values(), key=lambda w: w.e.when or dt.datetime.min.replace(tzinfo=dt.UTC)):
        e = w.e
        if not _guard(e.group, e.resource):
            out.carried.append(w)
        else:
            name = e.name or _named(w.body)
            space = "" if e.resource == "namespaces" else e.ns
            out.guards.setdefault((e.group, e.resource, space, name), []).append(w)
    # Everything of a kind taken away at once has no name, and is a delete of each one that is known.
    for key in [k for k in out.guards if not k[3]]:
        for w in out.guards[key] if key[1] != "namespaces" else []:
            for other, writes in out.guards.items():
                if w.e.verb == "deletecollection" and other[3] and other[:3] == key[:3]:
                    writes.append(w)
                    writes.sort(key=lambda x: x.e.when or dt.datetime.min.replace(tzinfo=dt.UTC))
    return out


def _named(body: Any) -> str:
    meta = body.get("metadata") if isinstance(body, dict) else None
    return str(meta.get("name") or "") if isinstance(meta, dict) else ""


# -- the answer ----------------------------------------------------------------------------------------------------


def report(files: Sequence[tuple[str, Sequence[str]]], now: Sequence[Any] | None = None) -> Obj:
    """``files`` are the audit logs, ``now`` the objects as they are, exported after the log ends."""
    log = runtime.read(files=files)
    if log.last is None:
        raise LoweredError("the audit log holds no event with a time")
    seen = _read(x for _, lines in files for x in lines)
    there = _objects(now) if now is not None else None
    rows, unknown = [], list(log.reasons)
    for key, writes in sorted(seen.guards.items()):
        rows += _judge(key, writes, there, seen.carried, log.last, unknown)
    if any(sp.window and not sp.threshold for sp in log.spans):
        unknown.append("whether the log has gaps: a file of it holds too few events to tell")
    down = [r for r in rows if r["state"] in {"down", "weak"}]
    verdict = "lowered" if down else "not-determined" if unknown else "back" if rows else "none"
    return {
        "schema": "kube-noob.lowered/1", "verdict": verdict, "guards": rows, "from": _at(log.first or log.last),
        "until": _at(log.last), "objectsGiven": now is not None, "notDetermined": list(dict.fromkeys(unknown)),
    }  # fmt: skip


def _objects(now: Sequence[Any]) -> dict[tuple[str, str, str, str], Obj]:
    out = {}
    for o in now:
        meta = o.get("metadata") if isinstance(o, dict) else None
        if not isinstance(meta, dict) or not isinstance(meta.get("name"), str):
            continue
        group = str(o.get("apiVersion") or "").rpartition("/")[0]
        space = "" if o.get("kind") == "Namespace" else str(meta.get("namespace") or "")
        out[(group, str(o.get("kind")).lower(), space, meta["name"])] = o
    return out


def _find(there: dict[tuple[str, str, str, str], Obj], key: tuple[str, str, str, str]) -> Obj | None:
    group, resource, space, name = key
    for kind in {resource.removesuffix("s"), resource.removesuffix("es"), resource.removesuffix("ies") + "y", resource,
                 resource.replace("policies", "policy")}:  # fmt: skip
        if (o := there.get((group, kind, space, name))) is not None:
            return o
    return None


_ASIDE = frozenset({"metadata", "status", "caBundle", "apiVersion", "kind"})


def _core(body: Any) -> Any:
    """What a guard does, without its metadata, its status and the certificate that a tool renews in a webhook."""
    if isinstance(body, dict):
        return {k: _core(v) for k, v in body.items() if k not in _ASIDE}
    return [_core(x) for x in body] if isinstance(body, list) else body


def _touches(patch: Any) -> bool:
    """Whether a patch changes what the guard does. An empty list or object is a value: `ingress: [{}]` lets all in."""
    if isinstance(patch, list):
        steps = [x for x in patch if isinstance(x, dict) and "op" in x]
        if steps:
            paths = [str(x.get("path")) for x in steps if x["op"] != "test"]
            return any(not p.startswith(("/metadata", "/status")) and not p.endswith("/caBundle") for p in paths)
        return not patch or any(_touches(x) for x in patch)
    if not isinstance(patch, dict):
        return True
    if not patch:
        return True
    # A name says which part of a list is meant, and `$setElementOrder` comes with it.
    return any(_touches(v) for k, v in patch.items() if k not in _ASIDE | {"name"} and not str(k).startswith("$set"))


def _judge(
    key: tuple[str, str, str, str], writes: list[_Write], there: dict[tuple[str, str, str, str], Obj] | None,
    carried: list[_Write], last: dt.datetime, unknown: list[str],
) -> list[Obj]:  # fmt: skip
    """One row for each time the guard was down or weak, the last one with how it stands."""
    group, resource, space, name = key
    title = f"{resource}{'.' + group if group else ''} {'/'.join(x for x in (space, name) if x) or '(all of them)'}"
    exception, namespace = (group, resource) in _EXCEPTIONS, resource == "namespaces"
    rows: list[Obj] = []
    open_: Obj | None = None
    known: list[str] | None = None  # what was weak in it when the log last had the whole of it
    core: Any = None
    asks: dict[str, tuple[str, _Write]] = {}  # what the log does not settle

    def down(w: _Write, state: str, why: list[str]) -> Obj:
        row: Obj = {"guard": title, "state": state, "why": why, "by": w.row, "backBy": None, "letIn": [],
                    "_from": w.e.when, "_door": _door(key), "_space": name if namespace else space}  # fmt: skip
        rows.append(row)
        return row

    for w in writes:
        gone, body = w.e.verb in {"delete", "deletecollection"}, w.body
        if gone:
            asks = {}
            if open_ is not None and (exception or namespace or open_["state"] != "down"):
                _close(open_, w, carried)
                open_ = None
            if open_ is None and not exception and not namespace:  # of a namespace nothing is left to guard
                open_ = down(w, "down", ["it was deleted"])
            continue
        if exception:
            if open_ is None and w.e.verb == "create":
                open_ = down(w, "weak", ["it lets something past a policy"])
            continue
        if not isinstance(body, dict | list):
            if w.e.verb != "create":
                asks["blind"] = ("the log does not hold what was changed", w)
            elif open_ is not None:
                _close(open_, w, carried)
                open_ = None
            continue
        whole = w.e.verb in {"create", "update"} or (isinstance(body, dict) and {"apiVersion", "kind"} <= body.keys())
        weak = _state(body, True) if whole and namespace and isinstance(body, dict) else _why(body)
        new = [x for x in weak if x not in (known or [])]
        if whole:
            is_ = _core(body)
            asks.pop("blind", None)
            if not weak:
                asks.pop("weak", None)
            as_it_was = not (new and known is not None)
            mended = open_ is not None and not set(weak) & set(open_["why"])
            if open_ is not None and (as_it_was if open_["state"] == "down" else mended):
                _close(open_, w, carried)
                open_ = None
            elif open_ is not None:
                open_["state"], open_["why"] = "weak", weak
            elif w.e.verb != "create" and known is not None and new:
                open_ = down(w, "weak", new)
            elif w.e.verb != "create" and known is None and weak:
                asks["weak"] = (f"it is weak, and may have been before ({'; '.join(weak)})", w)
            elif w.e.verb != "create" and not namespace and is_ != core:
                asks.setdefault("edit", ("what that opens is not judged here" if core is not None else _FIRST, w))
            known, core = weak, is_
        elif weak:
            if open_ is None and new:
                open_ = down(w, "weak", new)
            known = [*(known or []), *new]
        elif open_ is not None and _mends(open_, body):
            _close(open_, w, carried)
            open_, known = None, []
        elif not namespace and body and _touches(body):
            asks["edit"] = ("what that opens is not judged here", w)
            core = None
    held = None if there is None else _find(there, key)
    if open_ is not None and held is not None and not exception:
        if not (found := _state(held, namespace)) or (known is not None and not set(found) - set(known)
                                                      and open_["state"] == "down"):  # fmt: skip
            _close(open_, None, carried)
            open_ = None
        elif open_["state"] == "down":
            open_["state"], open_["why"] = "weak", found
    if open_ is not None:
        _meanwhile(open_, last, carried)
    for which, (what, w) in asks.items():
        by = f"{title}: {w.row['who']} changed it at {w.e.at}, and {what}"
        if which == "blind" and held is not None:
            if namespace and not _state(held, True):
                continue
            by += (
                f". It is weak now: {'; '.join(x)}" if (x := _state(held, namespace)) else ". Nothing in it is weak now"
            )
        unknown.append(by)
    for r in rows:
        for k in ("_from", "_door", "_space"):
            r.pop(k)
    return rows


def _mends(row: Obj, body: Any) -> bool:
    """Whether a patch sets a field again that was weakened, to a value that is not weak."""
    keys = [x.partition(" ")[0] for x in row["why"]]
    return any((k in keys or (k == _ENFORCE and "Pod" in keys)) and not _weak(k, v) for k, v in _fields(body))


def _door(key: tuple[str, str, str, str]) -> bool:
    return key[1] == "namespaces" or key[:2] in _EXCEPTIONS or _GUARDS[key[0]][1]


def _close(row: Obj, by: _Write | None, carried: list[_Write]) -> None:
    row["state"], row["backBy"] = "back", by.row if by else {"who": "", "at": ""}
    if by is not None and by.e.when is not None:
        _meanwhile(row, by.e.when, carried)
    else:
        _meanwhile(row, None, carried)


def _meanwhile(row: Obj, until: dt.datetime | None, carried: list[_Write]) -> None:
    if not row["_door"]:
        return
    space = row["_space"]
    for w in carried:
        if w.e.when is None or w.e.when < row["_from"] or (until is not None and w.e.when > until):
            continue
        if space and w.e.ns != space:
            continue
        name = w.e.name or _named(w.body) or "(a name the log does not have)"
        row["letIn"].append({"what": f"{w.e.resource} {w.e.ns}/{name}", "by": w.row["who"], "at": w.e.at})


def _at(when: dt.datetime) -> str:
    return when.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def exit_code(r: Obj) -> int:
    return {"lowered": 1, "not-determined": 5}.get(r["verdict"], 0)


# -- in words ------------------------------------------------------------------------------------------------------


def text(r: Obj) -> str:
    says = {
        "lowered": "a guard was taken down or weakened and is not back",
        "not-determined": "nothing is known to be down, and not everything could be told",
        "back": "guards were down or weak for a time, and each is back",
        "none": "nobody took a guard down or weakened one, and the log has no gap",
    }
    lines = [f"kube-noob posture lowered: {r['verdict']}: {says[r['verdict']]}",
             f"  the log: {r['from']} to {r['until']}"]  # fmt: skip
    order = {"down": 0, "weak": 1, "back": 2}
    for g in sorted(r["guards"], key=lambda g: (order[g["state"]], g["by"]["at"])):
        by, back = g["by"], g["backBy"]
        pod = f" (pod {by['pod']})" if by["pod"] else ""
        lines += [f"{g['state'].upper()} {g['guard']}: {'; '.join(g['why'])}",
                  f"  by {by['who']}{pod} from {by['from'] or 'no address'} at {by['at']}"]  # fmt: skip
        if back:
            lines.append(f"  put back by {back['who']} at {back['at']}" if back["who"]
                         else "  the objects given show it back, and the log does not show who did that")  # fmt: skip
        else:
            lines.append("  put it back from your own files, then ask who that was")
        if g["letIn"]:
            lines.append(f"  created meanwhile, and not looked at by it: {len(g['letIn'])}")
            lines += [f"    - {x['what']} by {x['by']} at {x['at']}" for x in g["letIn"][:MOST]]
            if len(g["letIn"]) > MOST:
                lines.append(f"    - and {len(g['letIn']) - MOST} more (--format json has them all)")
            lines.append("    putting the guard back does not look at these again: check them")
    if r["notDetermined"]:
        lines.append("not determined:")
        lines += [f"  - {x}" for x in r["notDetermined"]]
    # A name in the log is chosen by whoever sent the request: it must not begin a line of its own.
    return "\n".join(" ".join(x.splitlines()) for x in lines)


__all__ = ["LoweredError", "exit_code", "report", "text"]
