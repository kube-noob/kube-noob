"""``kube-noob hook before`` and ``hook after``: an agent's changes are predicted and held to the prediction (G617).

``plan --promise`` and ``prove`` only build a record when somebody remembers to run them. These two do it around every
command an agent runs: ``before`` (PreToolUse) keeps a promise when the command is one ``plan`` models, and ``after``
(PostToolUse, in the background) looks at the cluster until the promise is settled. When a prediction was wrong, the
agent and the user are told what the cluster shows instead; when it held, nothing is said.

They never decide whether a command runs. That is ``hook claude-code`` and ``hook codex``, which these do not touch:
both always exit 0, say nothing about an error unless KUBE_NOOB_DEBUG is set, and are separate entries in the settings,
so a slow or unreachable cluster cannot block a command or let one through. They read the cluster, so they are installed
only with ``--prove``.

From the hooks references (code.claude.com/docs/en/hooks and learn.chatgpt.com/docs/hooks.md, read 2026-12-23): both
events carry ``session_id``, ``tool_name``, ``tool_input.command`` and ``tool_use_id``. Neither says that the id is the
same in both events, so a promise is found by it or, failing that, by the session and the same command. A hook with
``async: true`` runs beside the agent and is stopped when the session ends; a promise it did not get to is in the record
as made and never checked. Claude Code sends ``PostToolUseFailure`` for a command that failed, Codex sends
``PostToolUse`` for both.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from kube_noob import impact, proof, sanitize, undo, unseen
from kube_noob.receipt import digest_of, write_text

Obj = dict[str, Any]

BEFORE = "PreToolUse"
AFTER = ("PostToolUse", "PostToolUseFailure")
MAX_INPUT = 4_000_000  # a PostToolUse call carries the command's output too
#: Long enough for a change that is slow to start and slow to end, and for what is still wrong then to be a miss.
WATCH = 2 * proof.MOVING.total_seconds()
#: A command that failed changed nothing, or something at once.
WATCH_FAILED = 2 * proof.STILL
MAX_SAID = 4_000


def _call(raw: bytes, events: tuple[str, ...]) -> tuple[Obj, str] | None:
    """The hook input and its shell command, or None for a call that is not this hook's business."""
    if len(raw) > MAX_INPUT:
        return None
    doc = sanitize.loads_bounded(raw)
    if not isinstance(doc, dict) or doc.get("hook_event_name") not in events or doc.get("tool_name") != "Bash":
        return None
    given = doc.get("tool_input")
    command = given.get("command") if isinstance(given, dict) else None
    return (doc, command) if isinstance(command, str) else None


def _mark(doc: Obj, command: str) -> Obj:
    """What tells this call from another, as digests: neither the session nor the command is written down."""
    use = doc.get("tool_use_id")
    return {
        "call": digest_of([doc.get("session_id"), use])[:32] if isinstance(use, str) and use else "",
        "line": digest_of([doc.get("session_id"), command])[:32],
    }


def before(
    raw: bytes,
    book: proof.Book,
    open_world: impact.OpenWorld,
    files_of: Callable[[Path], impact.Files] | None = None,
) -> str | None:
    """Keep a promise for this command; its id, or None when there is nothing to promise. ``files_of`` reads the files
    a `kubectl apply -f` names, from the directory the agent runs it in."""
    call = _call(raw, (BEFORE,))
    if call is None:
        return None
    doc, command = call
    # An earlier call with this command was blocked, or it would have been taken: it must not stand in for this one.
    _forget(book, _mark(doc, command)["line"])
    since = dt.datetime.now(dt.UTC).isoformat()
    cwd = doc.get("cwd")
    files = files_of(Path(cwd)) if files_of and isinstance(cwd, str) and Path(cwd).is_dir() else None
    model = None
    try:
        result, model = impact.study(command, open_world, files)
    finally:
        _began(book, doc, command, since, model)
    if model is None:
        return None
    # What it takes to put the command back (kube_noob.undo, G637): kept also where nothing can be promised.
    with contextlib.suppress(undo.UndoError, OSError):
        undo.Shelf(book.dir.parent).put(undo.keep(result, model, by=undo.HOOK), last=False)
    made = proof.promise(result, model, by=proof.HOOK)
    book.keep(made, last=False)
    write_text(_waiting(book, made["id"]), json.dumps({"id": made["id"], "made": made["made"], **_mark(doc, command)}))
    return str(made["id"])


def after(
    raw: bytes, book: proof.Book, open_world: Callable[[str | None], impact.World], wait: float | None = None
) -> str:
    """Look until the promise of this command is settled. What to print: nothing, unless a Service went dark that no
    promise foresaw or the prediction was wrong otherwise."""
    call = _call(raw, AFTER)
    if call is None:
        return ""
    doc, command = call
    failed = doc["hook_event_name"] == "PostToolUseFailure"
    _ended(book, doc, command, failed)
    ident = _claim(book, _mark(doc, command))
    if ident is None:
        kind = "" if failed else _kind_of_change(command, doc.get("cwd"))
        if kind:
            book.note(proof.OTHER, kind)
        return ""
    if ident == _TAKEN:
        return ""
    promise = book.load(ident)
    if not failed:  # one that failed may have done nothing, so it explains nothing
        book.note(proof.RAN, promise["command"], promise)
    if wait is None:
        wait = WATCH_FAILED if failed else WATCH
    out = proof.settle(promise, lambda: open_world(promise["context"]), wait)
    entries = book.entries()[0]
    others = proof.overlapping(entries, ident)
    already = _told_since(entries, promise)
    down = [x for x in out["unforeseen"] if x not in already and not _foreseen(x, others)]
    entry = book.add(promise, {**out, "touches": {"told": down}})
    if entry["outcome"] != "wrong":  # a miss is kept for its case
        with contextlib.suppress(OSError):
            (book.dir / f"{ident}.json").unlink()
    more = []
    if out["outcome"] == "wrong":
        # What a predicted change explains is no news. What only an unpredicted one may explain is told, with it.
        predicted = [o for o in others if o["outcome"] != proof.OTHER]
        about = {w: a for w in out["why"] if not (a := out["about"].get(w, "")).startswith("Service ")}
        more = [w for w, a in about.items() if proof.explained(a, predicted) is None]
    if not down and not more:
        return ""
    said = _message(entry, down, more, [o["command"] for o in others if o["outcome"] == proof.OTHER])
    told = {
        "systemMessage": said,
        "hookSpecificOutput": {"hookEventName": doc["hook_event_name"], "additionalContext": said},
    }
    return json.dumps(told) + "\n"


# -- when a command ran, for `hook unseen` (G627) ------------------------------------------------------------------


#: Programs that start no other and change no cluster. A line of nothing else is not written down. git, awk, sed, sort,
#: rg and less can all be told to run something.
_HARMLESS = frozenset({
    "basename", "cat", "cd", "cut", "date", "diff", "dirname", "du", "echo", "egrep", "false", "fgrep", "file", "grep",
    "head", "jq", "ls", "mkdir", "printf", "pwd", "sleep", "stat", "tail", "tee", "test", "touch", "tr", "tree", "true",
    "uniq", "wc", "which", "yq",
})  # fmt: skip
#: What each verb `plan` reads asks of the API server for the objects it names: the subresource and the request.
_ASKS = {
    "scale": [["", "patch"], ["", "update"], ["scale", "patch"], ["scale", "update"]], "restart": [["", "patch"]],
    "patch": [["", "patch"]], "set_image": [["", "patch"]], "delete": [["", "delete"]], "create": [["", "create"]],
    "apply": [["", "create"], ["", "patch"]],
}  # fmt: skip
_WIDE = frozenset({
    "namespaces", "nodes", "clusterroles", "clusterrolebindings", "customresourcedefinitions", "persistentvolumes",
    "storageclasses", "priorityclasses", "validatingwebhookconfigurations", "mutatingwebhookconfigurations",
    "ingressclasses", "runtimeclasses",
})  # fmt: skip


def _began(book: proof.Book, doc: Obj, command: str, since: str, model: impact._Model | None) -> None:
    kind = _runs(command, doc.get("cwd"))
    if kind is None:
        return
    said: Obj = {"what": unseen.BEGAN, "at": since, "kind": kind, **_mark(doc, command), "names": [], "cluster": ""}
    if model is not None:
        said["names"] = _objects(model)
        with contextlib.suppress(Exception):  # who the cluster is, when it can be read
            said["cluster"] = proof.cluster_id(model.w) or ""
    with contextlib.suppress(OSError):  # a full disk must not cost the prediction too
        unseen.write_down(book.dir, said)


def _ended(book: proof.Book, doc: Obj, command: str, failed: bool) -> None:
    now = dt.datetime.now(dt.UTC).isoformat()
    if _runs(command, doc.get("cwd")) is not None:
        with contextlib.suppress(OSError):
            unseen.write_down(book.dir, {"what": unseen.ENDED, "at": now, **_mark(doc, command), "failed": failed})


def _runs(command: str, cwd: Any) -> str | None:
    """The tool and verb of a line that changes a cluster, "" for one that might and does not say, None for one that
    does not. Nothing else of the line is written down: it may hold a password."""
    from kube_noob import verify
    from kube_noob.debug import shell

    here = Path(cwd) if isinstance(cwd, str) and Path(cwd).is_dir() else Path("/")
    if kind := _kind_of_change(command, str(here)):
        return kind
    line = shell.parse(command)
    found = verify.plan(command, cwd=here, deadline=time.monotonic() + 10)
    if line.opaque or found.undetermined or any(c["class"] not in {"read-only", "local"} for c in found.commands):
        return ""
    return None if {c.tool for c in line.commands} <= _HARMLESS | shell.KUBE_TOOLS else ""


def _objects(model: impact._Model) -> list[Obj]:
    """The objects a command changes, each with what is asked of it. Names only, and only what can be one."""
    verb, args = model.args.verb, model.args
    groups = {plural: group for plural, _, group in impact._KINDS.values()}
    asks = _ASKS.get(verb, [])
    out: list[tuple[str, str, str, str, list[list[str]]]] = []
    if verb == "apply":
        for o in model.documents:
            group = str(o.get("apiVersion") or "").rpartition("/")[0]
            ns = str(impact._meta(o).get("namespace") or model.ns)
            out.append((group, unseen.plural(str(o.get("kind"))), ns, impact._name(o), asks))
    elif verb == "drain":
        node = args.positional[0].rpartition("/")[2] if args.positional else ""
        out = [("", "nodes", "", node, [["", "patch"]])]
        gone = [["", "delete"], ["eviction", "create"]]
        out += [("", "pods", impact._ns(p), impact._name(p), gone) for p in model.evicted]
    elif verb == "create":
        out = [("", "resourcequotas", model.ns, args.positional[-1], asks)]
    else:
        out = [(groups[p], p, impact._ns(o), impact._name(o), asks) for p, o in model.named]
    return [
        {"group": g, "resource": r, "namespace": "" if r in _WIDE else ns, "name": n, "asks": wants}
        for g, r, ns, n, wants in out
        if all(unseen.PLAIN.match(x) for x in (r, n, ns, g) if x)
    ]


#: The words a change without a promise is written down in. Nothing of the line itself is: it may hold a password.
_TOOLS = frozenset({"kubectl", "oc", "helm", "helmfile", "kapp", "argocd", "flux", "terraform", "tofu", "pulumi"})
_VERBS = frozenset(
    {
        "annotate", "apply", "autoscale", "cordon", "create", "delete", "drain", "edit", "exec", "expose", "install",
        "label", "patch", "replace", "rollback", "rollout", "run", "scale", "set", "sync", "taint", "uncordon",
        "uninstall", "up", "destroy", "upgrade",
    }
)  # fmt: skip


def _kind_of_change(command: str, cwd: Any) -> str:
    """The tool and the verb of a command without a promise that changes a cluster, as `verify` classes it; or ""."""
    from kube_noob import verify

    if not isinstance(cwd, str) or not Path(cwd).is_dir():
        return ""
    found = verify.plan(command, cwd=Path(cwd), deadline=time.monotonic() + 10)
    kinds = []
    for c in found.commands:
        if c["tool"] in _TOOLS and c["class"] in {"runs-code", "changes-state", "destructive"}:
            verb = next((w for w in str(c["command"]).split() if w in _VERBS), "")
            kinds.append(f"{c['tool']} {verb}".strip())
    return ", ".join(dict.fromkeys(kinds))[:200]


def _foreseen(service: str, others: list[Obj]) -> bool:
    """Whether another change that ran was predicted to stop this Service. One without a promise foresaw nothing."""
    return any(f"Service {service}" in (o["touches"].get("effects") or []) for o in others)


def _told_since(entries: list[Obj], promise: Obj) -> set[str]:
    """What another watcher of this cluster has said since this promise was made: one outage is one message. A Service
    that was told before that answered again by then, or this promise would not expect it to."""
    at = next((i for i, e in enumerate(entries) if e["promise"] == promise["id"]), 0)
    return {x for e in entries[at:] if e["cluster"] == promise["cluster"] for x in e["touches"].get("told") or []}


def _message(entry: Obj, down: list[str], more: list[str], beside: list[str]) -> str:
    rows = [f"- Service {sanitize.one_line(x)} answered before and does not now" for x in down]
    rows += [f"- {sanitize.one_line(x)}" for x in more]
    wrong = entry["outcome"] == "wrong"
    head = [
        "kube-noob: this change did not do what was predicted."
        if wrong
        else "kube-noob: something happened while this change was watched that no prediction foresaw.",
        f"command: {sanitize.one_line(entry['command'])}",
        *[f"also run at about the same time, and not predicted: {sanitize.one_line(x)}" for x in dict.fromkeys(beside)][
            :3
        ],
        "the cluster shows (the names are the cluster's own):",
    ]
    tail = "Something else may have caused it. Look at the cluster before changing anything more, and tell the user."
    return "\n".join([*head, *rows])[:MAX_SAID] + f"\n{tail}"


# -- which promise belongs to which call --------------------------------------------------------------------------


#: Not an id: the promise of this call was taken by another copy of this hook.
_TAKEN = "taken"


def _waiting(book: proof.Book, ident: str) -> Path:
    return book.dir / f"waiting-{ident}.json"


def _read(path: Path) -> Obj | None:
    try:
        doc = sanitize.loads_bounded(path.read_text(encoding="utf-8"), 8)
        if dt.datetime.fromisoformat(doc["made"]).tzinfo is None or not proof.is_id(doc["id"]):
            return None
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return doc if all(isinstance(doc.get(k), str) for k in ("id", "call", "line")) else None


def _claim(book: proof.Book, mark: Obj) -> str | None:
    """The promise made for this call, taken so that no second call gets it: by its id, else the last one of this
    session for the very same command, since an earlier one may be of a call that was blocked."""
    held = [(p, d) for p in sorted(book.dir.glob("waiting-*.json")) if (d := _read(p)) is not None]
    held.sort(key=lambda x: str(x[1]["made"]), reverse=True)
    found = [x for x in held if mark["call"] and x[1]["call"] == mark["call"]]
    found = found or [x for x in held if x[1]["line"] == mark["line"]]
    for path, doc in found:
        try:
            path.rename(book.dir / f"taken-{doc['id']}.json")  # only one of two that race succeeds
        except OSError:
            continue
        return str(doc["id"])
    taken = [d for p in book.dir.glob("taken-*.json") if (d := _read(p)) is not None]
    mine = found or any(d["line"] == mark["line"] or (mark["call"] and d["call"] == mark["call"]) for d in taken)
    return _TAKEN if mine else None


def _forget(book: proof.Book, line: str) -> None:
    """Calls that were blocked, or whose end was never seen: those of this very line, and those that lapsed. The record
    keeps their promises."""
    now = dt.datetime.now(dt.UTC)
    for path in [*book.dir.glob("waiting-*.json"), *book.dir.glob("taken-*.json")]:
        doc = _read(path)
        if doc is None or doc["line"] == line or now - dt.datetime.fromisoformat(doc["made"]) > proof.LAPSE:
            with contextlib.suppress(OSError):
                path.unlink()
                if doc is not None and path.name.startswith("waiting-"):
                    (book.dir / f"{doc['id']}.json").unlink()
