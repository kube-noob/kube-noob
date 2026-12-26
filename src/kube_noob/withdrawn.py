"""``kube-noob withdrawn``: answers of released versions that were wrong, and whether yours is one of them (G685).

A check that said "ok" and should not have is worth more than the next feature: somebody applied what it passed. This
is the list of those answers, ``data/withdrawn.yaml``. Each entry has a case, and which versions answer it wrongly is
measured and not remembered: ``scripts/withdrawn_versions.py`` installs every release from PyPI and asks it. So a
mistake that no release ever made is not on the list, and one that is can be seen by anybody.

A report says which version made it. Given one, this names the answers of that version that are taken back, and what to
look at again. A version, a command or a report that the list does not know is not one without mistakes.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kube_noob import __version__, sanitize
from kube_noob.errors import ConfigError
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
_VERSION = re.compile(r"\d{1,4}\.\d{1,4}\.\d{1,4}")
_ENTRY = {"id": str, "title": str, "look": str, "fixed": str, "runs": list, "wrongIn": dict}
_GROUPS = {"posture", "policy", "vuln", "build", "code", "hook"}
_BY = re.compile(r"kube-noob (\S+) (posture [a-z-]+)")
WHERE = "https://github.com/kube-noob/kube-noob/blob/main/src/kube_noob/data/withdrawn.yaml"


def order(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


@dataclass
class Kept:
    """The list: the releases that were asked, oldest first, and the answers that are taken back."""

    releases: list[str]
    entries: list[Obj]
    #: The version that the list came with. The tests hold it to a right answer in every case, and no release can be
    #: asked before it is one.
    here: str = ""

    def knows(self, version: str) -> bool:
        return version in self.releases or version == self.here

    @property
    def commands(self) -> list[str]:
        return sorted({c for e in self.entries for c in e["wrongIn"]})


def load(text: str | None = None) -> Kept:
    """The list that comes with kube-noob, or the text of a newer one."""
    here = __version__ if text is None else ""
    if text is None:
        text = (Path(__file__).parent / "data" / "withdrawn.yaml").read_text(encoding="utf-8")
    held = [d.data for d in load_documents(text)]
    top = held[0] if len(held) == 1 and isinstance(held[0], dict) else {}
    releases, entries = top.get("releases"), top.get("entries")
    if not isinstance(releases, list) or not releases or not isinstance(entries, list) or not entries:
        raise ConfigError("no list of answers that are taken back: it has `releases` and `entries`")
    if bad := [r for r in releases if not isinstance(r, str) or not _VERSION.fullmatch(r)]:
        raise ConfigError(f"{str(bad[0])[:40]!r} in `releases` is no version")
    ids: set[str] = set()
    for n, e in enumerate(entries):
        if not isinstance(e, dict) or any(not isinstance(e.get(k), t) or not e[k] for k, t in _ENTRY.items()):
            raise ConfigError(f"entry {n + 1} of the list does not have {', '.join(_ENTRY)}, each as it should be")
        if e["id"] in ids:
            raise ConfigError(f"the list has {e['id']} twice")
        ids.add(e["id"])
        for command, versions in e["wrongIn"].items():
            if not isinstance(command, str) or not isinstance(versions, list) or not versions or not all(
                    isinstance(v, str) and v in releases for v in versions):  # fmt: skip
                raise ConfigError(f"entry {n + 1} of the list names a command or a version that it does not have")
    return Kept(sorted(set(releases), key=order), entries, here)


def command_of(run: Sequence[str]) -> str:
    """What a run is called: the command, and the one below it where there is one."""
    return " ".join(run[: 2 if len(run) > 1 and run[0] in _GROUPS else 1])


def spans(versions: Iterable[str], releases: Sequence[str]) -> str:
    """`0.10.0 to 0.16.0`: neighbours among the releases as one."""
    wanted = set(versions)
    out: list[list[str]] = [[]]
    for r in releases:
        if r in wanted:
            out[-1].append(r)
        elif out[-1]:
            out.append([])
    return ", ".join(x[0] if len(x) == 1 else f"{x[0]} to {x[-1]}" for x in out if x)


def right_from(e: Obj, kept: Kept) -> str:
    """The first release after the last wrong one, or nothing where there is none yet."""
    last = max(order(v) for versions in e["wrongIn"].values() for v in versions)
    return next((r for r in [*kept.releases, *([kept.here] if kept.here else [])] if order(r) > last), "")


# ------------------------------------------------------------------------------------------------- whose answer


@dataclass(frozen=True)
class Made:
    """Where an answer is from: a version, and the commands that it may be from, or none where it does not say."""

    what: str
    version: str
    commands: tuple[str, ...] = ()


def made_by(name: str, doc: Any) -> list[Made]:
    """Who made a saved report. Only what kube-noob writes is read as a report of it, each kind by its own marks: a
    chart or another scanner's report may name kube-noob and a version as well."""
    if not isinstance(doc, dict):
        return []
    tool, schema = _map(doc.get("tool")), str(doc.get("schema") or "")
    ours = str(tool.get("name")) == "kube-noob" and "version" in tool
    if schema.startswith("kube-noob.receipt/"):
        payload = _map(doc.get("payload"))
        tool = _map(payload.get("tool"))
        said = payload.get("command")
        return [Made(name, str(tool.get("version")), (said,) if isinstance(said, str) else ())] if tool else []
    if ours and schema.startswith("kube-noob/containment "):
        return [Made(name, str(tool["version"]), ("posture contain",))]
    if ours and {"failOn", "passed"} <= set(doc):
        return [Made(name, str(tool["version"]), ("gate",))]
    if isinstance(doc.get("runs"), list):
        return [m for r in doc["runs"] for m in _sarif(name, _map(r))]
    if results := _map(doc.get("assessment-results")):
        about = _map(results.get("metadata"))
        title = str(about.get("title") or "")
        commands = ("posture contain",) if title.startswith("kube-noob posture contain") else ("audit", "gate")
        return [Made(name, str(about.get("version")), commands)] if title.startswith("kube-noob ") else []
    if schema.startswith("kube-noob/observed-policy ") and isinstance(doc.get("workloads"), list):
        objects = [_map(_map(w).get("proposal")).get("policy") for w in doc["workloads"]]
    else:
        objects = doc["items"] if isinstance(doc.get("items"), list) else [doc]
    notes = [_map(_map(_map(o).get("metadata")).get("annotations")) for o in objects]
    found = [_BY.fullmatch(str(n.get("kube-noob.io/generated-by") or "")) for n in notes]
    return list(dict.fromkeys(Made(name, m[1], (m[2],)) for m in found if m))


def _map(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _sarif(name: str, run: Obj) -> Iterator[Made]:
    driver = _map(_map(run.get("tool")).get("driver"))
    if str(driver.get("name")) != "kube-noob":
        return
    calls = run.get("invocations")
    schemas = (
        [str(_map(_map(c).get("properties")).get("schema") or "") for c in calls] if isinstance(calls, list) else []
    )
    commands: tuple[str, ...] = ("audit", "gate")
    if any(s.startswith("kube-noob/containment ") for s in schemas):
        commands = ("posture contain",)
    elif any(s.startswith("kube-noob/observed-policy ") for s in schemas):
        commands = ("posture netpol",)
    yield Made(name, str(driver.get("version")), commands)


def from_files(files: Iterable[tuple[str, str]]) -> Iterator[tuple[str, list[Made], bool]]:
    """Each file with what it says of who made it, and whether a part of it does not say it."""
    for name, held in files:
        docs = [sanitize.loads_bounded(held)] if held.lstrip()[:1] in ("{", "[") else [
            d.data for d in load_documents(held)]  # fmt: skip
        each = [made_by(name, d) for d in docs if d is not None]
        yield name, list(dict.fromkeys(m for x in each for m in x)), not each or not all(each)


def _asked(e: Obj, m: Made) -> list[str]:
    """The commands of an entry that answer wrongly in that version, of those that the report may be from."""
    return [c for c, versions in e["wrongIn"].items() if m.version in versions and (not m.commands or c in m.commands)]


def report(kept: Kept, asked: Sequence[Made], unread: Sequence[str] = (), accepted: Iterable[str] = (),
           only: str = "") -> Obj:  # fmt: skip
    """What is taken back of the answers that are asked about, or the whole list where none is."""
    from kube_noob.detections import _answer

    findings: list[Obj] = []
    opened: list[Obj] = [{"what": f"{x} does not say which version of kube-noob made it: give it with --version"}
                         for x in unread]  # fmt: skip
    known = set(kept.commands)
    for m in asked:
        if not kept.knows(m.version):
            newer = bool(_VERSION.fullmatch(m.version)) and order(m.version) > order(kept.releases[-1])
            more = f": take a newer one, {WHERE}" if newer else ""
            opened.append({"what": f"{m.what}: this list does not know {m.version[:40]}. It was made with the releases "
                           f"up to {kept.releases[-1]}{more}"})  # fmt: skip
        if m.commands and not known & set(m.commands):
            opened.append(
                {"what": f"{m.what}: the list has nothing about {' or '.join(m.commands)[:80]}, right or wrong"}
            )
    for e in kept.entries:
        hits = {m: c for m in asked if (c := _asked(e, m))}
        if hits:
            findings.append({
                "id": e["id"], "severity": "high", "title": e["title"],
                "objects": list(dict.fromkeys(m.what for m in hits)),
                "commands": sorted({x for c in hits.values() for x in c}),
                "look": e["look"], "rightFrom": right_from(e, kept) or None, "fixed": e["fixed"],
                "acceptAs": e["id"]})  # fmt: skip
    answers = [{"id": e["id"], "title": e["title"], "look": e["look"], "fixed": e["fixed"],
                "wrongIn": {c: v for c, v in e["wrongIn"].items() if not only or c == only},
                "rightFrom": right_from(e, kept) or None}
               for e in kept.entries if not only or only in e["wrongIn"]]  # fmt: skip
    return _answer(findings, opened, accepted, {
        "releases": kept.releases, "asked": [{"what": m.what, "version": m.version, "commands": list(m.commands)}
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


def _made(x: Obj) -> str:
    said = " or ".join(x["commands"])
    if x["what"] == x["version"]:
        return f"  {x['version']}" + (f", {said}" if said else "")
    return f"  {x['what']}: made by {x['version']}, {said or 'and it does not say with which command'}"


def text(r: Obj) -> str:
    import shlex

    releases = r["releases"]
    if "answers" in r:
        lines = [f"{len(r['answers'])} answers of kube-noob are taken back, tried on {len(releases)} releases, "
                 f"{releases[0]} to {releases[-1]}:"]  # fmt: skip
        latest = {a["id"]: max(order(v) for vs in a["wrongIn"].values() for v in vs) for a in r["answers"]}
        for a in sorted(r["answers"], key=lambda a: latest[a["id"]], reverse=True):
            lines += [a["title"], *(f"  {c}: {spans(v, releases)}" for c, v in a["wrongIn"].items()), _right(a),
                      f"  {a['look']}"]  # fmt: skip
        lines.append("Whether a report of yours is among them: kube-noob withdrawn REPORT, or --version 0.14.0")
        return "\n".join(lines)
    lines = [f"kube-noob withdrawn: {r['verdict']}", *map(_made, r["asked"])]
    for f in r["findings"]:
        lines += [f"{'accepted' if f['accepted'] else 'TAKEN BACK'} {f['title']}",
                  f"  by: {', '.join(f['commands'])}", _right(f), f"  {f['look']}"]  # fmt: skip
        if not f["accepted"]:
            lines.append(f"  looked at? --accept {shlex.quote(f['acceptAs'])}")
    lines += [f"not determined: {x['what']}" for x in r["notDetermined"]]
    if r["verdict"] == "ok" and not r["findings"]:
        lines.append("nothing that is known of")
    return "\n".join([*lines, "what this does not say:", *(f"  {x}" for x in r["limits"])])
