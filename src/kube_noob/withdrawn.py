"""``kube-noob withdrawn``: answers of released versions that were wrong, and whether yours is one of them (G685).

A check that said "ok" and should not have is worth more than the next feature: somebody applied what it passed. This
is the list of those answers, ``data/withdrawn.yaml``. Each entry has a case, and which versions answer it wrongly is
measured and not remembered: ``scripts/withdrawn_versions.py`` installs every release from PyPI and asks it. So a
mistake that no release ever made is not on the list, and one that is can be seen by anybody.

A report says which version made it. Given one, this names the answers of that version that are taken back, and what to
look at again. A version that the list does not know is not one without mistakes.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kube_noob import sanitize
from kube_noob.errors import ConfigError
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
_VERSION = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")
_ENTRY = {"id": str, "title": str, "look": str, "fixed": str, "runs": list, "wrongIn": dict}
WHERE = "https://github.com/kube-noob/kube-noob/blob/main/src/kube_noob/data/withdrawn.yaml"


def order(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


@dataclass
class Kept:
    """The list: the releases that were asked, oldest first, and the answers that are taken back."""

    releases: list[str]
    entries: list[Obj]


def load(text: str = "") -> Kept:
    """The list that comes with kube-noob, or the text of a newer one."""
    text = text or (Path(__file__).parent / "data" / "withdrawn.yaml").read_text(encoding="utf-8")
    held = [d.data for d in load_documents(text)]
    top = held[0] if len(held) == 1 and isinstance(held[0], dict) else {}
    releases, entries = top.get("releases"), top.get("entries")
    if not isinstance(releases, list) or not releases or not isinstance(entries, list):
        raise ConfigError("no list of answers that are taken back: it has `releases` and `entries`")
    if bad := [r for r in releases if not isinstance(r, str) or not _VERSION.fullmatch(r)]:
        raise ConfigError(f"{str(bad[0])[:40]!r} in `releases` is no version")
    for n, e in enumerate(entries):
        if not isinstance(e, dict) or any(not isinstance(e.get(k), t) for k, t in _ENTRY.items()):
            raise ConfigError(f"entry {n + 1} of the list does not have {', '.join(_ENTRY)}, each as it should be")
        for versions in e["wrongIn"].values():
            if not isinstance(versions, list) or not versions or not set(map(str, versions)) <= set(releases):
                raise ConfigError(f"entry {n + 1} of the list names a version that is not in `releases`")
    return Kept(sorted(releases, key=order), entries)


def command_of(run: Sequence[str]) -> str:
    """What a run is called: the command, and the one below it where there is one."""
    return " ".join(run[: 2 if len(run) > 1 and run[0] in {"posture", "policy", "vuln", "build"} else 1])


def spans(versions: Iterable[str], releases: Sequence[str]) -> str:
    """`0.10.0 to 0.16.0`: neighbours among the releases as one."""
    out: list[list[str]] = []
    for r in releases:
        if r not in versions:
            out.append([])
        elif out and out[-1]:
            out[-1].append(r)
        else:
            out.append([r])
    return ", ".join(x[0] if len(x) == 1 else f"{x[0]} to {x[-1]}" for x in out if x)


def _wrong_in(e: Obj) -> set[str]:
    return {str(v) for versions in e["wrongIn"].values() for v in versions}


def right_from(e: Obj, releases: Sequence[str]) -> str:
    """The first release after the last wrong one, or nothing where there is none yet."""
    last = max(order(v) for v in _wrong_in(e))
    return next((r for r in releases if order(r) > last), "")


# ------------------------------------------------------------------------------------------------- whose answer


@dataclass(frozen=True)
class Made:
    """Where an answer is from: a version, and the command, if the report says it."""

    what: str
    version: str
    command: str = ""


def made_by(name: str, doc: Any) -> list[Made]:
    """What a saved report says of who made it: a receipt, a gate report, SARIF, OSCAL and whatever else names the tool
    and its version beside each other."""
    out: dict[Made, None] = {}

    def walk(node: Any, command: str, depth: int) -> None:
        if depth > 40:
            return
        if isinstance(node, list):
            for x in node[:2000]:
                walk(x, command, depth + 1)
        elif isinstance(node, dict):
            said = node.get("command")
            command = said if isinstance(said, str) and "tool" in node else command
            if "failOn" in node and "passed" in node and "tool" in node:
                command = "gate"
            version = str(node.get("version") or node.get("semanticVersion") or "")
            if str(node.get("name") or "").lower() == "kube-noob" and _VERSION.fullmatch(version):
                out.setdefault(Made(name, version, command))
            for x in node.values():
                walk(x, command, depth + 1)

    walk(doc, "", 0)
    return list(out)


def _asked(e: Obj, m: Made) -> list[str]:
    """The commands of an entry that answer wrongly in that version, of those that the report may be from."""
    return [c for c, versions in e["wrongIn"].items()
            if m.version in map(str, versions) and (not m.command or c == m.command or c.startswith(f"{m.command} "))
            ]  # fmt: skip


def report(kept: Kept, asked: Sequence[Made], unread: Sequence[str] = (), accepted: Iterable[str] = ()) -> Obj:
    """What is taken back of the answers that are asked about, or the whole list where none is."""
    from kube_noob.detections import _answer

    findings: list[Obj] = []
    opened: list[Obj] = [{"what": f"{x} does not say which version of kube-noob made it: give it with --version"}
                         for x in unread]  # fmt: skip
    for m in asked:
        if m.version not in kept.releases:
            newer = order(m.version) > order(kept.releases[-1])
            more = f": take a newer one, {WHERE}" if newer else ""
            opened.append({"what": f"{m.what}: this list does not know {m.version}. It was made with the releases up "
                           f"to {kept.releases[-1]}{more}"})  # fmt: skip
    for e in kept.entries:
        hits = {m: c for m in asked if (c := _asked(e, m))}
        if hits:
            to = right_from(e, kept.releases)
            findings.append({
                "id": e["id"], "severity": "high", "title": e["title"],
                "objects": list(dict.fromkeys(m.what for m in hits)),
                "commands": sorted({x for c in hits.values() for x in c}),
                "look": e["look"], "rightFrom": to or None, "fixed": e["fixed"],
                "acceptAs": e["id"]})  # fmt: skip
    answers = [{"id": e["id"], "title": e["title"], "look": e["look"], "fixed": e["fixed"],
                "wrongIn": {c: [str(v) for v in versions] for c, versions in e["wrongIn"].items()},
                "rightFrom": right_from(e, kept.releases) or None} for e in kept.entries]  # fmt: skip
    return _answer(findings, opened, accepted, {
        "releases": kept.releases, "asked": [{"what": m.what, "version": m.version, "command": m.command or None}
                                             for m in asked],
        **({} if asked or unread else {"answers": answers}), "limits": _LIMITS})  # fmt: skip


_LIMITS = [
    "It names what was found and tried on every release. A mistake that nobody has found is not on it.",
    "An entry says that the version answers such a case wrongly, and not that your files had one: ask again with a "
    "version that is right.",
]


def exit_code(r: Obj) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


def _right(a: Obj) -> str:
    return f"  right from: {a['rightFrom'] or 'the next release'} ({a['fixed']})"


def text(r: Obj) -> str:
    import shlex

    releases = r["releases"]
    if "answers" in r:
        lines = [f"{len(r['answers'])} answers of kube-noob are taken back, tried on {len(releases)} releases, "
                 f"{releases[0]} to {releases[-1]}:"]  # fmt: skip
        for a in sorted(r["answers"], key=lambda a: max(map(order, _wrong_in(a))), reverse=True):
            lines += [a["title"], *(f"  {c}: {spans(v, releases)}" for c, v in a["wrongIn"].items()), _right(a),
                      f"  {a['look']}"]  # fmt: skip
        lines.append("Whether a report of yours is among them: kube-noob withdrawn REPORT, or --version 0.14.0")
        return "\n".join(lines)
    lines = [f"kube-noob withdrawn: {r['verdict']}"]
    lines += [f"  {x['what']}" + (f": made by {x['version']}" + (f", {x['command']}" if x["command"] else "")
                                  if x["what"] != x["version"] else "") for x in r["asked"]]  # fmt: skip
    for f in r["findings"]:
        lines.append(f"{'accepted' if f['accepted'] else 'TAKEN BACK'} {f['title']}")
        lines += [f"  by: {', '.join(f['commands'])}", _right(f), f"  {f['look']}"]
        if not f["accepted"]:
            lines.append(f"  looked at? --accept {shlex.quote(f['acceptAs'])}")
    lines += [f"not determined: {x['what']}" for x in r["notDetermined"]]
    if r["verdict"] == "ok" and not r["findings"]:
        lines.append("nothing that is known of")
    return "\n".join([*lines, "what this does not say:", *(f"  {x}" for x in r["limits"])])


def from_files(files: Iterable[tuple[str, str]]) -> Iterator[tuple[str, list[Made]]]:
    """Each file with what it says of who made it. A report is JSON or YAML."""
    for name, held in files:
        docs = [sanitize.loads_bounded(held)] if held.lstrip()[:1] in ("{", "[") else [
            d.data for d in load_documents(held)]  # fmt: skip
        yield name, [m for d in docs for m in made_by(name, d)]
