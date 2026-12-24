"""``kube-noob undo``: put a change back, and leave alone what somebody else did since (G637).

``kubectl rollout undo`` puts an old template back over whatever is there now, and applying the old file does the same
with everything in it. In an incident that takes back a colleague's fix with the mistake. This keeps, before a command
runs, what each object it changes looks like (``plan --keep-undo``, or the hooks for an agent's commands), and works out
later what puts exactly that change back:

- a field is put back only where it still holds what the change put there. Where it holds a third value somebody set it
  since, and the object is left alone and said, with who that was where the API server wrote it down;
- where the object's ``metadata.generation`` moved by one, the change is the only one there was, and no value needs to
  be compared with what the server made of it;
- the commands carry the condition with them. Each patch tests the generation or the resourceVersion it was worked out
  from, a delete names the uid and the resourceVersion, and what was deleted is made with ``create``. So the API server
  refuses each one if somebody comes in between.

kube-noob runs none of it: it prints a script to read and run. Values that look like a credential are not kept, so a
change of one is said and not put back. Data is not kept either: a deleted volume does not come back.
"""

from __future__ import annotations

import contextlib
import copy
import datetime as dt
import json
import re
import shlex
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kube_noob import __version__, change, impact, sanitize
from kube_noob.errors import ConfigError, KubeNoobError
from kube_noob.grants import RBAC_GROUP
from kube_noob.receipt import digest_of, write_text
from kube_noob.yamlio import json_document

Obj = dict[str, Any]
SCHEMA = "kube-noob.undo/1"
LAST = "last.json"
PERSON, HOOK = "person", "hook"
_ID = re.compile(r"[0-9a-f]{12}\Z")
#: After this a cluster has moved on, and what is kept is thrown away.
KEEP = dt.timedelta(days=30)
MAX_KEPT = 500
#: One step of a path into a list: the item whose field ``by`` says ``is``.
_BY = "by"
#: What names the items of a list, in the order they are tried.
_NAMES = ("name", "mountPath", "containerPort", "port")
#: Fields of an object besides its spec that a person changes, by kind.
_BODY = {
    "Role": ("rules",), "ClusterRole": ("rules", "aggregationRule"), "RoleBinding": ("subjects", "roleRef"),
    "ClusterRoleBinding": ("subjects", "roleRef"),
    "ServiceAccount": ("automountServiceAccountToken", "imagePullSecrets"),
}  # fmt: skip
#: Kinds whose generation the API server raises with each change of the spec, and with nothing else.
_COUNTED = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob", "Ingress", "NetworkPolicy"}
#: The order in which things are made again, so that each finds what it needs.
_FIRST = ("ServiceAccount", "Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding", "ResourceQuota", "Service")
_SERVER_SET = ("uid", "resourceVersion", "generation", "creationTimestamp", "managedFields", "selfLink", "finalizers",
               "ownerReferences", "deletionTimestamp", "deletionGracePeriodSeconds")  # fmt: skip
#: Written by kubectl and by a controller, for themselves.
_JOB_LABELS = ("controller-uid", "job-name", "batch.kubernetes.io/controller-uid", "batch.kubernetes.io/job-name")
_MISSING = object()


class UndoError(KubeNoobError):
    """Nothing can be kept, or what was kept cannot be used."""


# -- keeping ---------------------------------------------------------------------------------------------------


def _hidden(value: Any) -> bool:
    """Whether a value holds something that was masked, so that what is there is not the value."""
    if isinstance(value, dict):
        return any(_hidden(v) for v in value.values())
    if isinstance(value, list):
        return any(map(_hidden, value))
    return isinstance(value, str) and ("***" in value or "<redacted" in value)


def _named(items: Any, other: Any) -> str | None:
    """The field that names each item of both lists, or None where the two are only lists."""
    if not all(isinstance(x, list) and all(isinstance(i, dict) for i in x) for x in (items, other)):
        return None
    for by in _NAMES:
        sides = [[i.get(by) for i in x] for x in (items, other)]
        if all(None not in s and len({str(v) for v in s}) == len(s) for s in sides):
            kept = [[v for v in s if v in t] for s, t in ((sides[0], sides[1]), (sides[1], sides[0]))]
            return by if kept[0] == kept[1] else None
    return None


def changes(was: Any, became: Any, at: tuple[Any, ...] = ()) -> Iterator[Obj]:
    """Each field that differs, with both values. An item of a list is found by its name, and a list without names is
    one value. An item that comes or goes carries its place."""
    if isinstance(was, dict) and isinstance(became, dict):
        for k in sorted({*was, *became}):
            yield from changes(was.get(k, _MISSING), became.get(k, _MISSING), (*at, k))
        return
    if was is not _MISSING and became is not _MISSING and (by := _named(was, became)):
        old, new = ({i[by]: (n, i) for n, i in enumerate(x)} for x in (was, became))
        for key in [*old, *(k for k in new if k not in old)]:
            step = (*at, {_BY: by, "is": key})
            if key in old and key in new:
                yield from changes(old[key][1], new[key][1], step)
            else:
                place, item = old.get(key) or new[key]
                yield _row(step, item if key in old else _MISSING, item if key in new else _MISSING, place)
        return
    name = next((str(s) for s in reversed(at) if isinstance(s, str)), "")
    if was is not _MISSING and became is not _MISSING and _same(was, became, name):
        return
    if (was in (_MISSING, None)) and (became in (_MISSING, None)):
        return
    yield _row(at, was, became)


def _row(at: tuple[Any, ...], was: Any, became: Any, place: int | None = None) -> Obj:
    row: Obj = {"at": list(at)}
    for key, value in (("was", was), ("became", became)):
        if value is not _MISSING:
            row[key] = value
    if place is not None:
        row["place"] = place
    if _hidden(row.get("was")) or _hidden(row.get("became")):
        row = {"at": row["at"], "hidden": True}
    return row


def _within(a: Obj, b: Obj) -> bool:
    """Whether two rows are of one object, and the second says all that the first says."""
    alike = all(a[k] == b[k] for k in ("kind", "namespace", "name", "how"))
    return bool(alike and all(p in b.get("paths", ()) for p in a.get("paths", ())))


def _same(a: Any, b: Any, name: str = "") -> bool:
    return bool(a == b or change.plain({name: a}) == change.plain({name: b}))


def _body(kind: str, o: Obj) -> Obj:
    """What of an object a command can change here."""
    out = {k: o[k] for k in ("spec", *_BODY.get(kind, ())) if o.get(k) is not None}
    meta = impact._meta(o)
    notes = {k: v for k, v in (meta.get("annotations") or {}).items() if k not in change.THEIR_NOTES}
    out["metadata"] = {"labels": dict(meta.get("labels") or {}), "annotations": notes}
    # The API server writes the group of RBAC into a subject that names none.
    if isinstance(out.get("subjects"), list):
        out["subjects"] = [_grouped(s) for s in out["subjects"]]
    if "roleRef" in out:
        out["roleRef"] = _grouped(out["roleRef"])
    return out


def _grouped(subject: Any) -> Any:
    if isinstance(subject, dict) and subject.get("kind") in {"User", "Group", "Role", "ClusterRole"}:
        return {**subject, "apiGroup": subject.get("apiGroup") or RBAC_GROUP}
    return subject


def _version(kind: str) -> str:
    from kube_noob.edits import _VERSIONS

    return _VERSIONS.get(kind, ("v1",))[-1]


def keep(result: Obj, model: impact._Model | None, by: str = PERSON) -> Obj:
    """What it takes to put the command back. Raises when there is nothing, or nothing that could be."""
    from kube_noob.proof import cluster_id

    if model is None:
        raise UndoError("nothing to keep: the command is not one plan models")
    if isinstance(model.w, impact.FileWorld):
        raise UndoError("what a change takes to undo is kept from a live cluster, and these objects come from files")
    if not model.changes:
        why = "; ".join(dict.fromkeys(model.unkept)) or "it changes no object this could put back"
        raise UndoError(f"nothing to keep: {why}")
    cluster = cluster_id(model.w)
    if cluster is None:
        raise UndoError("kube-system could not be read among the namespaces, so this cluster cannot be told apart")
    rows: list[Obj] = []
    for kind, before, after in model.changes:
        o = before or after or {}
        meta = o.get("metadata") or {}
        row: Obj = {
            "kind": kind, "resource": next(p for p, k in impact._KIND_OF.items() if k == kind),
            "apiVersion": str(o.get("apiVersion") or _version(kind)), "name": impact._name(o),
            "namespace": "" if kind in {*impact._CLUSTER_WIDE, "Node"} else impact._ns(o),
            "uid": str(meta.get("uid") or ""), "generation": meta.get("generation"),
        }  # fmt: skip
        if before is None:
            row |= {"how": "made", "body": _body(kind, after or {}), "generation": 0}
            row["hidden"] = _hidden(row["body"])
            if row["hidden"]:
                row["body"] = {}
        elif after is None:
            again = _again(kind, before)
            row |= {"how": "deleted", "hidden": _hidden(again), "body": {} if _hidden(again) else again}
        else:
            row |= {"how": "changed", "paths": list(changes(_body(kind, before), _body(kind, after)))}
            # A file that changes the replicas among other things is an edit to plan and a scale as well: one change.
            if not row["paths"] or any(_within(row, r) for r in rows):
                continue
            rows = [r for r in rows if not _within(r, row)]
        rows.append(row)
    if not rows:
        raise UndoError("nothing to keep: every object already is as the command leaves it")
    doc = {
        "schema": SCHEMA, "kubeNoob": __version__, "made": dt.datetime.now(dt.UTC).isoformat(), "by": by,
        "cluster": cluster, "context": result["context"], "command": result["command"], "changes": rows,
        "left": list(dict.fromkeys(model.unkept)),
    }  # fmt: skip
    return {"id": digest_of(doc)[:12], **doc}


def _again(kind: str, o: Obj) -> Obj:
    """The object as somebody would make it, without what the server and the controllers wrote into it."""
    held = {k: v for k, v in o.items() if k != "status"}
    meta = {k: v for k, v in (o.get("metadata") or {}).items() if k not in _SERVER_SET and v}
    notes = {k: v for k, v in (meta.get("annotations") or {}).items() if k != "deployment.kubernetes.io/revision"}
    # The file it was applied from is masked where it holds a secret. Without it the next apply still works.
    notes = {k: v for k, v in notes.items() if not (k == change.LAST and _hidden(v))}
    meta |= {"annotations": notes} if notes else {}
    if not notes:
        meta.pop("annotations", None)
    if kind == "ServiceAccount":
        held.pop("secrets", None)
    if kind == "Job":  # its controller makes both, from a uid the new one does not have
        spec = {k: v for k, v in (held.get("spec") or {}).items() if k != "selector"}
        template = dict(spec.get("template") or {})
        inner = dict(template.get("metadata") or {})
        for m in (meta, inner):
            m["labels"] = {k: v for k, v in (m.get("labels") or {}).items() if k not in _JOB_LABELS}
        held["spec"] = {**spec, "template": {**template, "metadata": inner}}
    return {**held, "apiVersion": str(o.get("apiVersion") or _version(kind)), "kind": kind, "metadata": meta}


class Shelf:
    """What is kept on this machine, in the data directory, readable by its owner only."""

    def __init__(self, data_dir: Path) -> None:
        self.dir = data_dir / "undo"

    def put(self, doc: Obj, last: bool = True) -> None:
        self.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not self.dir.is_symlink():
            self.dir.chmod(0o700)
        self._clear()
        write_text(self.dir / f"{doc['id']}.json", json_document(doc, sort_keys=True) + "\n")
        if last:
            write_text(self.dir / LAST, json_document({"id": doc["id"]}) + "\n")

    def _files(self) -> list[Path]:
        return [p for p in self.dir.glob("*.json") if _ID.match(p.stem)] if self.dir.is_dir() else []

    def _clear(self) -> None:
        def age(p: Path) -> float:
            with contextlib.suppress(OSError):
                return p.stat().st_mtime
            return 0.0

        files = sorted(self._files(), key=age, reverse=True)
        oldest = (dt.datetime.now(dt.UTC) - KEEP).timestamp()
        for n, p in enumerate(files):
            if n >= MAX_KEPT - 1 or age(p) < oldest:
                with contextlib.suppress(OSError):
                    p.unlink()

    def last(self) -> str:
        try:
            ident = sanitize.loads_bounded((self.dir / LAST).read_text(encoding="utf-8"), 8).get("id")
        except (OSError, ValueError, AttributeError):
            ident = None
        if not isinstance(ident, str):
            raise ConfigError(
                "nothing is kept to undo: run `kube-noob --cluster-enabled plan --keep-undo COMMAND` before the command"
            )
        return ident

    def load(self, ident: str) -> Obj:
        if not _ID.match(ident):
            raise ConfigError(f"{ident[:40]!r} is not the id of a kept change (kube-noob undo --list shows them)")
        try:
            text = (self.dir / f"{ident}.json").read_text(encoding="utf-8")
            doc = sanitize.loads_bounded(text, sanitize.MAX_JSON_DEPTH_FILE)
        except FileNotFoundError as exc:
            raise ConfigError(f"no change {ident} is kept here (kube-noob undo --list shows them)") from exc
        except (OSError, ValueError) as exc:
            raise UndoError(f"{ident}.json could not be read as a kept change") from exc
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
            raise UndoError(f"{ident}.json is not a kept change this version reads")
        if digest_of({k: v for k, v in doc.items() if k != "id"})[:12] != doc.get("id") or doc["id"] != ident:
            raise UndoError(f"{ident}.json was changed after it was kept, so it is not used")
        return doc

    def all(self) -> list[Obj]:
        """Every kept change that can be used, the oldest first."""
        out = []
        for p in self._files():
            with contextlib.suppress(UndoError, ConfigError):
                out.append(self.load(p.stem))
        return sorted(out, key=lambda d: str(d["made"]))


# -- several changes as one ------------------------------------------------------------------------------------


@dataclass
class _Whole:
    """One object with everything that the chosen commands did to it."""

    row: Obj
    broken: str = ""  # why they cannot be taken as one
    steps: int = field(init=False)  # how often these commands changed the spec, or -1 where others did in between

    def __post_init__(self) -> None:
        self.steps = _counts(self.row)


def _counts(row: Obj) -> int:
    """How far a command moves the generation: labels and annotations leave it as it is."""
    return int(row["how"] == "made" or any(p["at"][0] == "spec" for p in row.get("paths", ())))


def _together(docs: Sequence[Obj]) -> list[_Whole]:
    out: dict[tuple[str, str, str], _Whole] = {}
    for doc in docs:
        for row in doc["changes"]:
            key = (row["kind"], row["namespace"], row["name"])
            if key not in out:
                out[key] = _Whole(row)
                continue
            w = out[key]
            if w.broken:
                continue
            first = w.row
            if first["how"] != "changed" or row["how"] != "changed" or first["uid"] != row["uid"]:
                w.broken = (
                    "it was made or deleted as well by these commands: put them back one at a time, the last first"
                )
                continue
            joined = _joined(first["paths"], row["paths"])
            if joined is None:
                w.broken = "these commands changed overlapping parts of it: put them back one at a time, the last first"
                continue
            if w.steps >= 0 and isinstance(first["generation"], int) and (
                row["generation"] == first["generation"] + w.steps
            ):  # fmt: skip
                w.steps += _counts(row)
            else:
                w.steps = -1  # somebody else was there in between, so each value is compared
            w.row = {**first, "paths": joined}
    return list(out.values())


def _joined(a: list[Obj], b: list[Obj]) -> list[Obj] | None:
    out = {json.dumps(p["at"]): p for p in a}
    turn = 1 + max((p.get("turn", 0) for p in a), default=0)  # what went last comes back first
    for p in b:
        key = json.dumps(p["at"])
        if key in out:
            old = out[key]
            if old.get("hidden") or p.get("hidden"):
                out[key] = {"at": p["at"], "hidden": True}
            elif "place" in old or "place" in p:
                return None
            else:
                out[key] = {
                    **{k: v for k, v in old.items() if k != "became"},
                    **{k: p[k] for k in ("became",) if k in p},
                }
        elif any(p["at"][: len(q["at"])] == q["at"] or q["at"][: len(p["at"])] == p["at"] for q in out.values()):
            return None
        else:
            out[key] = {**p, "turn": turn}
    return list(out.values())


# -- putting it back -------------------------------------------------------------------------------------------


@dataclass
class Answer:
    commands: list[Obj] = field(default_factory=list)
    back: list[str] = field(default_factory=list)  # what the script puts back
    already: list[str] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)  # what somebody changed since, and is left alone
    lost: list[str] = field(default_factory=list)  # what no command brings back
    missing: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def undo(docs: Sequence[Obj], world: impact.World) -> Obj:
    """What puts these changes back in the cluster as it is now."""
    from kube_noob.debug.cluster import keeping_applied
    from kube_noob.proof import cluster_id

    out = Answer()
    here = cluster_id(world)
    if here is None:
        out.missing.append("kube-system could not be read among the namespaces, so which cluster this is is not known")
    elif {d["cluster"] for d in docs} != {here}:
        raise ConfigError("this is another cluster than the one the change was kept from")
    else:
        with keeping_applied(managers=True):
            for w in reversed(_together(docs)):
                _one(w, world, out)
    for d in docs:
        out.lost += [f"{x} ({d['command']})" for x in d["left"]]
    if out.conflicts:
        verdict = "conflict"
    elif out.missing:
        verdict = "not-determined"
    elif out.commands:
        verdict = "partly" if out.lost else "ready"
    else:
        verdict = "partly" if out.lost else "nothing-to-do"
    order = {k: n for n, k in enumerate(_FIRST)}
    made = sorted((c for c in out.commands if c["how"] == "create"), key=lambda c: order.get(c["kind"], len(order)))
    rest = [c for c in out.commands if c["how"] != "create"]
    context = docs[-1]["context"]
    return {
        "verdict": verdict, "context": context,
        "undoes": [{"id": d["id"], "made": d["made"], "command": d["command"], "by": d["by"]} for d in docs],
        "back": out.back, "already": out.already, "conflicts": out.conflicts, "cannot": out.lost,
        "notDetermined": out.missing, "notes": list(dict.fromkeys(out.notes)),
        "commands": [_shell(c, context) for c in (*made, *rest)],
        "unread": [{"what": k, "why": v} for k, v in sorted(world.unread.items()) if v != impact._NOT_HERE],
    }  # fmt: skip


def _who(row: Obj) -> str:
    return f"{row['kind']} {row['namespace']}/{row['name']}" if row["namespace"] else f"{row['kind']} {row['name']}"


def _one(w: _Whole, world: impact.World, out: Answer) -> None:
    row, who = w.row, _who(w.row)
    if w.broken:
        out.conflicts.append(f"{who}: {w.broken}")
        return
    found = world.items(row["resource"], row["namespace"] or None)
    if found is None:
        out.missing.append(f"{row['resource']} could not be read, so what {who} is now is not known")
        return
    live = next((o for o in found if impact._name(o) == row["name"]), None)
    if live is not None and impact._meta(live).get("deletionTimestamp"):
        out.missing.append(f"{who} is being deleted: ask again when it is gone")
        return
    if row["how"] == "deleted":
        _deleted(row, who, live, out)
        return
    if live is None:
        if row["how"] == "made":
            out.already.append(f"{who} is not there")
        else:
            out.conflicts.append(f"{who} was deleted since")
        return
    meta = impact._meta(live)
    if row["how"] == "changed" and row["uid"] and meta.get("uid") != row["uid"]:
        out.conflicts.append(f"{who} was deleted and made again since, so it is another object")
        return
    counted = row["kind"] in _COUNTED and isinstance(row["generation"], int) and isinstance(meta.get("generation"), int)
    alone = bool(counted and w.steps > 0 and meta["generation"] == row["generation"] + w.steps)
    if row["how"] == "made":
        _made(row, who, live, alone, out)
    else:
        _changed(row, who, live, alone, counted, out)


def _by(live: Obj, at: Sequence[Any]) -> str:
    """Who set a field last, where the API server wrote it down."""
    path = tuple(s["is"] if isinstance(s, dict) else s for s in at)
    by = change.Setters(live).of(path)
    return f" (set by {by})" if by else ""


def _shown(at: Sequence[Any]) -> str:
    return change.shown(tuple(s["is"] if isinstance(s, dict) else s for s in at)) or "it"


def _changed(row: Obj, who: str, live: Obj, alone: bool, counted: bool, out: Answer) -> None:
    body = _body(row["kind"], live)
    todo: list[tuple[int, int, int, Obj]] = []
    tests: list[Obj] = []
    put: list[str] = []
    theirs: list[str] = []
    same = 0
    for p in row["paths"]:
        at, name = p["at"], next((str(s) for s in reversed(p["at"]) if isinstance(s, str)), "")
        if p.get("hidden"):
            out.lost.append(f"{who}: {_shown(at)} held a value that looks like a credential, and it was not kept: "
                            "take it from your files")  # fmt: skip
            continue
        now = _at(body, at)
        if now is None:
            theirs.append(f"{_shown(at)} is in a part that is gone")
            continue
        pointer, value = now
        was, became = p.get("was", _MISSING), p.get("became", _MISSING)
        if _equal(value, was, name):
            same += 1
            continue
        if not (alone and at[0] == "spec") and not _equal(value, became, name):
            theirs.append(f"{_shown(at)} is neither what the change set nor what was there before{_by(live, at)}")
            continue
        when = 1 if was is _MISSING else 2 if value is _MISSING else 0  # what is there, what goes, what comes back
        todo.append((when, -p.get("turn", 0), p.get("place", 0), p))
        if at[0] == "metadata" and value is not _MISSING:  # the generation does not tell of these
            tests.append({"op": "test", "path": pointer, "value": value})
        put.append(_shown(at))
    if theirs:
        more = " and more" if len(theirs) > 4 else ""
        out.conflicts.append(f"{who}: {'; '.join(theirs[:4])}{more}. Nothing of it is put back")
        return
    if not todo:
        if same and same == len(row["paths"]):  # each one was looked at, and none held a credential
            out.already.append(f"{who} is as it was")
        return
    ops = _steps(body, [x[-1] for x in sorted(todo, key=lambda x: x[:-1])])
    if ops is None:
        out.missing.append(f"{who}: the changes to it cannot be written as one patch that is sure to fit")
        return
    meta = impact._meta(live)
    if row["kind"] == "Node":  # its status is written all the time, and so is its resourceVersion
        guard = {"op": "test", "path": "/spec/unschedulable", "value": True}
    elif counted:
        guard = {"op": "test", "path": "/metadata/generation", "value": meta["generation"]}
    else:
        guard = {"op": "test", "path": "/metadata/resourceVersion", "value": str(meta.get("resourceVersion") or "")}
    if not counted and row["kind"] != "Node" and not guard["value"]:
        out.missing.append(f"{who} has no resourceVersion, so a later change could not be told")
        return
    out.back.append(f"{who}: {', '.join(put[:6])}{f' and {len(put) - 6} more' if len(put) > 6 else ''}")
    _managed(live, who, out)
    out.commands.append({**_place(row), "how": "patch", "body": [guard, *tests, *_whole_maps(ops, live)]})


def _whole_maps(ops: list[Obj], live: Obj) -> list[Obj]:
    """A label cannot be added where there are no labels at all, so the map is added with it."""
    out = [op for op in ops if op["path"].count("/") != 3 or not op["path"].startswith("/metadata/")]
    for key in ("labels", "annotations"):
        mine = [op for op in ops if op["path"].startswith(f"/metadata/{key}/")]
        if mine and not impact._meta(live).get(key):
            names = {op["path"].rpartition("/")[2].replace("~1", "/").replace("~0", "~"): op["value"] for op in mine}
            out.append({"op": "add", "path": f"/metadata/{key}", "value": names})
        else:
            out += mine
    return out


def _steps(body: Obj, paths: Sequence[Obj]) -> list[Obj] | None:
    """The operations that put these fields back, in this order, or None where they do not end as they should.

    A patch finds an item of a list by its number, and each operation is carried out on what the one before it left. So
    every number is worked out on a copy that has had the operations before it: with the numbers of the start, a removed
    container would send what follows to its neighbour.
    """
    after, ops = copy.deepcopy(body), []
    for p in paths:
        now = _at(after, p["at"])
        above = _at(after, p["at"][:-1])
        if now is None or above is None:
            return None
        (pointer, value), holder = now, above[1]
        key: Any = p["at"][-1]
        if isinstance(holder, list):  # an item, by its number now, or its old place in a list that may be shorter
            key = min(p.get("place", 0), len(holder)) if value is _MISSING else int(pointer.rpartition("/")[2])
            pointer = f"{above[0]}/{key}"
        if "was" not in p:
            ops.append({"op": "remove", "path": pointer})
            del holder[key]
        elif value is _MISSING:
            ops.append({"op": "add", "path": pointer, "value": p["was"]})
            holder.insert(key, copy.deepcopy(p["was"])) if isinstance(holder, list) else holder.update({key: p["was"]})
        else:
            ops.append({"op": "replace", "path": pointer, "value": p["was"]})
            holder[key] = copy.deepcopy(p["was"])
    for p in paths:
        now = _at(after, p["at"])
        if now is None or now[1] != p.get("was", _MISSING):
            return None
        if p["at"][-2:-1] == ["containers"] and not _at(after, p["at"][:-1])[1]:  # type: ignore[index]
            return None  # somebody took the others away since, and the API server refuses a pod without one
    return ops


def _equal(a: Any, b: Any, name: str) -> bool:
    if a is _MISSING or b is _MISSING:
        return a is b or (a if b is _MISSING else b) is None
    return _same(a, b, name)


def _at(body: Obj, at: Sequence[Any]) -> tuple[str, Any] | None:
    """The JSON pointer of a path in the object as it is, and the value there. None where the way to it is gone."""
    here: Any = body
    pointer = ""
    for n, step in enumerate(at):
        last = n == len(at) - 1
        if isinstance(step, dict):
            if not isinstance(here, list):
                return None
            found = next(
                (i for i, x in enumerate(here) if isinstance(x, dict) and x.get(step[_BY]) == step["is"]), None
            )
            if found is None:
                return (f"{pointer}/-", _MISSING) if last else None
            pointer, here = f"{pointer}/{found}", here[found]
            continue
        if not isinstance(here, dict):
            return None
        pointer = f"{pointer}/{str(step).replace('~', '~0').replace('/', '~1')}"
        if step not in here:
            return (pointer, _MISSING) if last else None
        here = here[step]
    return pointer, here


def _made(row: Obj, who: str, live: Obj, alone: bool, out: Answer) -> None:
    """Something the command made is deleted, when nobody has touched it since."""
    if not alone:
        why = _touched(row, live)
        if why is None:
            out.missing.append(f"{who} was made by it, and whether somebody changed it since cannot be told")
            return
        if why:
            out.conflicts.append(f"{who} was made by it and changed since: {why}. It is not deleted")
            return
    meta = impact._meta(live)
    if not meta.get("uid") or not meta.get("resourceVersion"):
        out.missing.append(f"{who} has no uid or resourceVersion, so a later change could not be told")
        return
    if row["kind"] == "PersistentVolumeClaim":
        out.lost.append(
            f"{who} was made by it, and deleting it would delete what was written there since: do that yourself"
        )
        return
    out.back.append(f"{who} is deleted again")
    _managed(live, who, out)
    when = {"uid": meta["uid"], "resourceVersion": str(meta["resourceVersion"])}
    options = {"kind": "DeleteOptions", "apiVersion": "v1", "propagationPolicy": "Background", "preconditions": when}
    out.commands.append({**_place(row), "how": "delete", "body": options})


def _touched(row: Obj, live: Obj) -> str | None:
    """What somebody changed of an object after it was made, "" for nothing, None where that cannot be told."""
    if row["kind"] in _COUNTED:
        return "its spec is not the first one it had"
    if row.get("hidden"):
        return None
    found = list(changes(row["body"], _body(row["kind"], live)))
    for p in found:
        if "was" in p:
            return f"{_shown(p['at'])}{_by(live, p['at'])}"
    # What is only there now is a default of the server or somebody's, and the managers of its fields say which.
    names = {m["manager"] for m in change.Setters(live).managers}
    if len(names) > 1:
        return f"{_listed(sorted(names))} wrote to it"
    return "" if names or not found else None


def _listed(names: list[str]) -> str:
    return ", ".join(n[:60] for n in names[:4])


def _deleted(row: Obj, who: str, live: Obj | None, out: Answer) -> None:
    if live is not None:
        same = bool(row["uid"]) and impact._meta(live).get("uid") == row["uid"]
        (out.already if same else out.conflicts).append(
            f"{who} is still there" if same else f"{who} was made again since: it is left as it is"
        )
        return
    if row["kind"] == "PersistentVolumeClaim":
        out.lost.append(f"{who} is gone, and a new claim of that name is an empty volume. With the reclaim policy "
                        "Retain the old one is still there: `kubectl get pv` shows it as Released")  # fmt: skip
        return
    if row["hidden"]:
        out.lost.append(f"{who} held a value that looks like a credential, and it was not kept: make it again from "
                        "your files")  # fmt: skip
        return
    if row["kind"] == "ServiceAccount":
        out.notes.append(f"{who} is another account to the API server: restart the pods that run as it, for new tokens")
    if row["kind"] == "Service" and impact._sub(row["body"], "spec", "clusterIP") not in {None, "", "None"}:
        out.notes.append(f"{who} asks for its old address again, and the API server refuses it if that is taken")
    out.back.append(f"{who} is made again")
    out.commands.append({**_place(row), "how": "create", "body": row["body"]})


def _managed(live: Obj, who: str, out: Answer) -> None:
    from kube_noob.impact import managed_by

    if by := managed_by(live):
        out.notes.append(f"{who} is managed by {by}, which may set its own state again: change it there as well")


def _place(row: Obj) -> Obj:
    return {k: row[k] for k in ("kind", "resource", "apiVersion", "namespace", "name")}


def _shell(c: Obj, context: str | None) -> Obj:
    """One command, with what goes to its standard input."""
    base = ["kubectl", *(["--context", context] if context else [])]
    group, _, version = c["apiVersion"].rpartition("/")
    body = json.dumps(c["body"], ensure_ascii=True, separators=(",", ":"))
    where = ["-n", c["namespace"]] if c["namespace"] else []
    if c["how"] == "patch":
        typed = f"{c['resource']}.{group}" if group else c["resource"]
        return {"run": [*base, *where, "patch", typed, c["name"], "--type=json", "-p", body], "stdin": ""}
    if c["how"] == "create":
        return {"run": [*base, "create", "-f", "-"], "stdin": body}
    root = f"/apis/{group}/{version}" if group else f"/api/{version}"
    inside = f"/namespaces/{c['namespace']}" if c["namespace"] else ""
    return {"run": [*base, "delete", "--raw", f"{root}{inside}/{c['resource']}/{c['name']}", "-f", "-"], "stdin": body}


def script(r: Obj) -> str:
    """The commands as a script for any POSIX shell. It stops at the first one the API server refuses."""
    lines = ["#!/bin/sh", "# Made by kube-noob undo. Read it, then run it. The API server refuses each command if"]
    lines += ["# somebody changed that object after this was made; make it again then.", "set -eu"]
    for c in r["commands"]:
        run = shlex.join(c["run"])
        lines += [f"{run} <<'KUBE_NOOB_END'", c["stdin"], "KUBE_NOOB_END"] if c["stdin"] else [run]
    return "\n".join(lines) + "\n"


def exit_code(r: Obj) -> int:
    return {"conflict": 1, "partly": 1, "not-determined": 5}.get(r["verdict"], 0)


_SAYS = {
    "ready": "ready: all of it can be put back",
    "partly": "only part of it can be put back",
    "conflict": "somebody changed some of it since, and that is left alone",
    "nothing-to-do": "nothing to put back",
    "not-determined": "not determined",
}


def text(r: Obj) -> str:
    lines = [f"kube-noob undo: {_SAYS[r['verdict']]}"]

    def section(title: str, rows: Iterable[str]) -> None:
        if held := list(rows):
            lines.append(f"{title}:")
            lines.extend(f"  - {x}" for x in held)

    section("undoes", (f"{u['made'][:16].replace('T', ' ')} UTC: {u['command']}" for u in r["undoes"]))
    section("puts back", r["back"])
    section("changed by somebody since, so left alone", r["conflicts"])
    section("cannot be put back from here", r["cannot"])
    section("is already as it was", r["already"])
    section("not determined", r["notDetermined"])
    section("also", r["notes"])
    section("not read", (f"{x['what']}: {x['why']}" for x in r["unread"]))
    if r["commands"]:
        lines.append("nothing was changed. To get the commands: the same command with --script")
    return "\n".join(lines)


__all__ = ["HOOK", "Shelf", "UndoError", "exit_code", "keep", "script", "text", "undo"]
