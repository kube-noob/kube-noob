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
from collections.abc import Callable
from pathlib import Path
from typing import Any

from kube_noob import impact, proof, sanitize
from kube_noob.receipt import digest_of, write_text

Obj = dict[str, Any]

BEFORE = "PreToolUse"
AFTER = ("PostToolUse", "PostToolUseFailure")
MAX_INPUT = 4_000_000  # a PostToolUse call carries the command's output too
#: Long enough for a slow change to end and for what is still wrong then to be called a miss.
WATCH = proof.MOVING.total_seconds() + 2 * proof.STILL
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


def before(raw: bytes, book: proof.Book, open_world: impact.OpenWorld) -> str | None:
    """Keep a promise for this command; its id, or None when there is nothing to promise."""
    call = _call(raw, (BEFORE,))
    if call is None:
        return None
    doc, command = call
    # An earlier call with this command was blocked, or it would have been taken: it must not stand in for this one.
    _forget(book, _mark(doc, command)["line"])
    result, model = impact.study(command, open_world)
    if model is None:
        return None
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
    ident = _claim(book, _mark(doc, command))
    if ident is None:
        return ""
    promise = book.load(ident)
    if wait is None:
        wait = WATCH_FAILED if doc["hook_event_name"] == "PostToolUseFailure" else WATCH
    out = proof.settle(promise, lambda: open_world(promise["context"]), wait)
    entry = book.add(promise, out)
    if entry["outcome"] != "wrong":  # a miss is kept for its case
        with contextlib.suppress(OSError):
            (book.dir / f"{ident}.json").unlink()
    foreseen = {x for o in proof.overlapping(book.entries()[0], ident) for x in o["touches"].get("dark") or []}
    down = [x for x in out["unforeseen"] if x not in foreseen]
    if entry["outcome"] != "wrong" and not down:
        return ""
    said = _message(entry, down)
    told = {
        "systemMessage": said,
        "hookSpecificOutput": {"hookEventName": doc["hook_event_name"], "additionalContext": said},
    }
    return json.dumps(told) + "\n"


def _message(entry: Obj, down: list[str]) -> str:
    rows = [f"- Service {sanitize.one_line(x)} answered before and does not now" for x in down]
    if entry["outcome"] == "wrong":
        rows += [f"- {w}" for w in (sanitize.one_line(str(x)) for x in entry["why"]) if "and does not now" not in w]
    head = [
        "kube-noob: this change did not do what was predicted.",
        f"command: {sanitize.one_line(entry['command'])}",
        "the cluster shows (the names are the cluster's own):",
    ]
    tail = "Something else may have caused it. Look at the cluster before changing anything more, and tell the user."
    return "\n".join([*head, *rows])[:MAX_SAID] + f"\n{tail}"


# -- which promise belongs to which call --------------------------------------------------------------------------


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
            path.unlink()  # only one of two that race succeeds
        except OSError:
            continue
        return str(doc["id"])
    return None


def _forget(book: proof.Book, line: str) -> None:
    """Calls that were blocked, or whose end was never seen: those of this very line, and those that lapsed. The record
    keeps their promises."""
    now = dt.datetime.now(dt.UTC)
    for path in book.dir.glob("waiting-*.json"):
        doc = _read(path)
        if doc is None or doc["line"] == line or now - dt.datetime.fromisoformat(doc["made"]) > proof.LAPSE:
            with contextlib.suppress(OSError):
                path.unlink()
                if doc is not None:
                    (book.dir / f"{doc['id']}.json").unlink()
