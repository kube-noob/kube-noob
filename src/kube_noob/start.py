"""`kube-noob start`: what is wrong in this folder, in one screen, for somebody who has just installed it (G688).

It answers with the gate: the same walk, the same reader and the same rules, over the manifests and the Containerfiles
that it finds. It picks the few findings to look at first, says what it did not look at and with which command that is
looked at, and what to run next. It starts no program, writes nothing and asks no cluster.

What it does not look at is never left out: a chart and a kustomization are templates of what is deployed, so with one
of those, or with a file that cannot be read, the answer is not a pass (exit code 5).
"""

from __future__ import annotations

import json
import os
import shlex
from collections import Counter
from collections.abc import Callable, Mapping
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from kube_noob import gate, limits, sanitize
from kube_noob.errors import ManifestError
from kube_noob.yamlio import load_documents

#: Folders that hold other people's code, a tool's cache or the history of the repository. They are not entered, and
#: the answer names the ones that were there.
LEFT_OUT = frozenset(
    (".git", ".hg", ".svn", ".idea", ".vscode", ".venv", "venv", ".tox", ".nox", ".terraform", ".terragrunt-cache")
    + (
        ".cache",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "__pycache__",
        "site-packages",
        "node_modules",
        "vendor",
    )
)
#: Folders whose manifests are often wrong on purpose or never deployed: what is found there is shown last.
FOR_SHOW = frozenset(
    ("test", "tests", "testdata", "fixture", "fixtures", "e2e", "docs")
    + ("example", "examples", "sample", "samples", "demo", "demos")
)
MAX_DIRECTORIES = 5_000
MAX_MANIFESTS = 500
MAX_OBJECTS = 900  # the audit refuses more than 1,000 documents
MAX_BYTES = 4_000_000  # of one file
MAX_TEXT = 1_000_000  # of all the manifests together: about a minute, and most of it is reading YAML
FIRST = 3
TWICE = "KN-V014"  # "Duplicate object in bundle"
SHOWN = 6
SEVERITIES = ("critical", "high", "medium", "low", "info")
SERIOUS = SEVERITIES[:2]  # what `gate` fails at unless it is told otherwise
#: API groups that only OpenShift serves, of objects that a team writes for itself.
OPENSHIFT = tuple(f"{g}.openshift.io/" for g in ("route", "apps", "build", "image", "project", "security", "template"))


def _uri(path: Path) -> str:
    """The path as it is typed from here. A name is shown as it is on disk, so not what a link points at."""
    return os.path.relpath(path)


def _word(path: str) -> str | None:
    """The path as one word of a shell command, or None for a name that would not survive being shown and pasted."""
    if sanitize.one_line(path) != path or not path.isprintable():
        return None
    return shlex.quote(f"./{path}" if path.startswith("-") else path)


def _command(template: str, *paths: str) -> str | None:
    words = [_word(p) for p in paths]
    return None if None in words else template.format(*words)


def _maybe_manifest(text: str) -> bool:
    """Whether it is worth parsing: both keys are there in some spelling, or an escape could spell them."""
    folded = text.replace("-", "").replace("_", "").lower()
    return ("apiversion" in folded and "kind" in folded) or "\\" in text


def _is_containerfile(name: str) -> bool:
    if name.endswith((".dockerignore", ".containerignore")):
        return False
    stem = name.split(".")
    return stem[0] in ("Dockerfile", "Containerfile") or stem[-1].lower() in ("dockerfile", "containerfile")


def _documents(text: str) -> list[dict[str, Any]]:
    try:
        return [d for d in sanitize.safe_load_all_bounded(text) if isinstance(d, dict)]
    except (sanitize.YamlTooDeep, yaml.YAMLError, RecursionError):
        return []


def _uses(folder: Path, text: str) -> set[Path]:
    """The folders a kustomization builds on: those are rendered with it."""
    out = set()
    for doc in _documents(text):
        for key in ("resources", "bases", "components"):
            named = doc.get(key)
            for entry in named if isinstance(named, list) else []:
                if isinstance(entry, str) and "://" not in entry and "\0" not in entry:
                    out.add(Path(os.path.normpath(folder / entry)))
    return out


class _Found:
    def __init__(self) -> None:
        self.sources: list[gate.Source] = []
        self.containerfiles: list[tuple[str, str]] = []
        self.charts: set[Path] = set()
        self.kustomizations: dict[Path, set[Path]] = {}
        self.not_read: list[dict[str, Any]] = []
        self.left_out: list[str] = []
        self.stopped: str | None = None
        self.openshift: str | None = None
        self.twice: set[tuple[str, str]] = set()  # an object that one file holds more than once
        self.full = False
        self.size = 0
        self.objects = 0

    def unread(self, path: str, why: str, command: str | None = None) -> None:
        self.not_read.append({"path": path, "why": why, "command": command})


def look(root: Path) -> _Found:
    """Everything under ``root`` that this can tell something about, and everything that it cannot."""
    found = _Found()
    entered = 0

    def enter(folder: Path) -> bool:
        nonlocal entered
        if folder.name in LEFT_OUT:
            found.left_out.append(_uri(folder))
            return False
        entered += 1
        if entered > MAX_DIRECTORIES:
            found.stopped = f"there are more than {MAX_DIRECTORIES} folders here, and the rest was not entered"
            return False
        return True

    files, gaps = gate.walk(root, enter=enter)
    seen: set[tuple[int, int]] = set()
    # What is deployed is read before what is there to show: a look that has to stop has then read what matters.
    for f in sorted(files, key=lambda f: _for_show(str(f), str(root))):
        kustomize = f.name in gate.KUSTOMIZATION_NAMES
        manifest = f.suffix.lower() in gate.MANIFEST_SUFFIXES or kustomize
        if not manifest and not _is_containerfile(f.name):
            continue
        who = gate._identity(f)
        if who is not None and who in seen:
            continue  # the same file under a second name
        if who is not None:
            seen.add(who)
        _one(found, f, manifest, kustomize, _for_show(str(f), str(root)))
    for entry, why in gaps:
        found.unread(_uri(entry), why.removeprefix(f"{gate.NOT_OPENED_PREFIX}: "))
    return found


def _one(found: _Found, f: Path, manifest: bool, kustomize: bool, show: bool) -> None:
    uri = _uri(f)
    try:
        if f.stat().st_size > MAX_BYTES:
            found.unread(uri, f"larger than {MAX_BYTES // 1_000_000} MB")
            return
        text = f.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        found.unread(uri, f"it cannot be opened ({exc.__class__.__name__})")
        return
    if not manifest:
        if any(line.split()[:1] and line.split()[0].upper() == "FROM" for line in text.splitlines()):
            found.containerfiles.append((uri, text))
        return
    if (chart := gate.chart_of(f)) is not None:
        found.charts.add(chart)
        return
    if kustomize and (gate.KUSTOMIZE_GROUP in text or gate.unrendered_reason(f, text) is not None):
        found.kustomizations[Path(os.path.normpath(f.parent))] = _uses(f.parent, text)
        return
    if found.full or not _maybe_manifest(text):
        return
    if f.suffix not in (".yaml", ".yml"):
        if gate._holds_a_manifest(f):
            found.unread(
                uri, "a manifest, and only .yaml and .yml are read in a folder", _command("kube-noob gate -f {}", uri)
            )
        return
    try:
        loaded = load_documents(text)
    except ManifestError as exc:
        broken = gate.unreadable_reason(text)
        if broken or gate._holds_a_manifest(f):
            found.unread(uri, broken or str(exc))
        return
    docs = [d.data for d in loaded]
    if not any(isinstance(d, dict) and "apiVersion" in d and "kind" in d for d in docs):
        if (why := gate._near_miss_reason(docs)) is not None:
            found.unread(uri, why)
        return
    size = limits.utf8_len(text)
    if size > MAX_TEXT or len(docs) > MAX_OBJECTS:
        found.unread(uri, "too large for this look", _command("kube-noob gate -f {}", uri))
        return
    if len(found.sources) >= MAX_MANIFESTS or found.size + size > MAX_TEXT or found.objects + len(docs) > MAX_OBJECTS:
        found.stopped = f"there is more here than one look takes, and the rest from {uri} on was not read"
        found.full = True
        return
    found.size += size
    found.objects += len(docs)
    found.sources.append(gate.Source(uri, text))
    refs = Counter(d.ref() for d in loaded)
    found.twice |= {(uri, ref) for ref, n in refs.items() if n > 1}
    if (
        found.openshift is None
        and not show
        and any(isinstance(d, dict) and str(d.get("apiVersion")).startswith(OPENSHIFT) for d in docs)
    ):
        found.openshift = uri


def _for_show(uri: str, root: str) -> bool:
    inside = os.path.relpath(uri, root)
    return bool(FOR_SHOW & {p.lower() for p in PurePosixPath(inside).parts[:-1]})


def _changes(source: gate.Source, platform: str, version: str | None) -> list[Any]:
    """What `fix` would change in this file; nothing for a file that it refuses."""
    from kube_noob.audit.fixer import fix_manifests

    try:
        if version and platform == "kubernetes":
            return fix_manifests(source.text, platform, version).changes
        return fix_manifests(source.text, platform).changes
    except (ManifestError, ValueError):
        return []


def first(
    findings: list[dict[str, Any]], sources: list[gate.Source], root: str, platform: str, version: str | None
) -> list[dict[str, Any]]:
    """The findings to look at first, one of each rule: what fails a gate before the rest, what is deployed before
    what looks like a test or an example, the worst before the others, and what was found more often before the rest."""
    texts = {s.uri: s for s in sources}
    groups: dict[str, list[dict[str, Any]]] = {}
    for f in findings:
        groups.setdefault(str(f["ruleId"]), []).append(f)

    def order(f: dict[str, Any]) -> tuple[bool, bool, int]:
        serious = f["severity"] in SERIOUS
        return not serious, _for_show(str(f.get("uri") or ""), root), SEVERITIES.index(f["severity"])

    picked = []
    for rule, group in groups.items():
        best = min(group, key=order)  # the first of them in the gate's own order
        picked.append((*order(best), -len(group), rule, best))
    out = []
    for _, show, _, _, rule, f in sorted(picked, key=lambda p: p[:5])[:FIRST]:
        uri = str(f.get("uri") or "")
        changes = _changes(texts[uri], platform, version) if uri in texts else []
        ours = next((c for c in changes if c.rule_id == rule and c.resource == f.get("resource")), None)
        out.append(
            {
                "ruleId": rule,
                "severity": f["severity"],
                "title": f.get("title"),
                "file": uri,
                "line": f.get("line"),
                "resource": f.get("resource"),
                "message": f.get("message"),
                "do": f.get("remediation"),
                "more": len(groups[rule]) - 1,
                "looksLikeAnExample": show,
                "fix": {"path": ours.path, "before": ours.before, "after": ours.after} if ours else None,
                "fixesInFile": len(changes),
            }
        )
    return out


def agents(project: Path, home: Path, env: Mapping[str, str]) -> tuple[list[str], list[str]]:
    """The coding agents on this machine, and which of them have kube-noob's hook in a settings file."""
    from kube_noob import hook

    try:
        there = hook.installed_agents(home, env)
    except hook.InstallError:
        return [], []
    guarded = []
    for agent in there:
        for scope in ("user", "project"):
            try:
                text = hook.settings_path(scope, project, home, agent, env).read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                continue
            if f"hook {agent}" in text:
                guarded.append(agent)
                break
    return there, guarded


def _top(paths: list[str]) -> str:
    """The one folder, or the one file, that holds all of them."""
    return paths[0] if len(paths) == 1 else os.path.commonpath([os.path.abspath(p) for p in paths])


def _next(
    report: dict[str, Any], found: _Found, flags: str, there: list[str], guarded: list[str]
) -> list[dict[str, Any]]:
    from kube_noob.hook import AGENTS

    out: list[dict[str, Any]] = []

    def add(why: str, command: str | None) -> None:
        if command:
            out.append({"why": why, "command": command})

    paths = [s.uri for s in found.sources]
    where = os.path.relpath(_top(paths)) if paths else None
    if not paths and not found.containerfiles and not report["notLookedAt"]:
        add("see it work on a bundled example", "kube-noob demo --list")
    if report["first"]:
        add("why the first one matters", f"kube-noob explain {report['first'][0]['ruleId']}")
    fixable = next((f for f in report["first"] if f["fixesInFile"]), None)
    if fixable:
        add(
            f"make the {fixable['fixesInFile']} change(s) that need no decision, in a new file (yours stays as it is)",
            _command(f"kube-noob fix{flags} -f {{}} -o kube-noob-fixed.yaml", fixable["file"]),
        )
    if found.full:
        where = None  # `audit` and `gate` refuse a folder of this size
    if where and sum(report["counts"].values()) > len(report["first"]):
        add("everything that was found", _command(f"kube-noob audit{flags} -f {{}}", where))
    if where or (found.containerfiles and not found.full):
        files = [where] if where else []
        builds = [c for c, _ in found.containerfiles][:FIRST]
        words = " -f {}" * len(files) + " --containerfile {}" * len(builds)
        add(
            "the same check in a pipeline: exit code 1 fails it",
            _command(f"kube-noob gate{flags}{words}", *files, *builds),
        )
    if open_ := [a for a in there if a not in guarded]:
        names = " and ".join(AGENTS[a] for a in open_)
        flag = "".join(f" --{a}" for a in open_) + " --user" if guarded else ""
        add(
            f"{names} can change a cluster from this machine: have each kubectl and helm command checked first",
            f"kube-noob hook install{flag} --write",
        )
    return out


def _templates(found: _Found) -> list[dict[str, Any]]:
    out = []
    for chart in sorted(found.charts):
        out.append(
            {
                "path": (uri := _uri(chart)),
                "why": "a Helm chart: what it deploys is known when Helm has filled it in",
                "command": _command("kube-noob gate --chart {}", uri),
            }
        )
    used = set().union(*found.kustomizations.values()) if found.kustomizations else set()
    tops = [k for k in sorted(found.kustomizations) if k not in used] or sorted(found.kustomizations)
    for folder in tops:
        out.append(
            {
                "path": (uri := _uri(folder)),
                "why": "a kustomization: it changes the files it names before they are deployed",
                "command": _command("kubectl kustomize {} | kube-noob gate -f -", uri),
            }
        )
    return out


def report(
    root: Path,
    *,
    platform: str | None = None,
    version: str | None = None,
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    found = look(root)
    guessed = platform is None and found.openshift is not None
    chosen = platform or ("openshift" if guessed else "kubernetes")
    judged: dict[str, Any] = {}
    if found.sources or found.containerfiles:
        judged = gate.run(found.sources, containerfiles=found.containerfiles, platform=chosen, version=version)
    # A repository is not one bundle: the same object in `dev/` and in `prod/` is how it is meant to be.
    # In one file it is a mistake all the same.
    said = judged.get("findings") or []
    twice = [f for f in said if f["ruleId"] == TWICE and (f["uri"], f["resource"]) not in found.twice]
    findings = [f for f in said if f not in twice]
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}
    for uri, _ in found.containerfiles:
        for why in judged.get("failures") or []:
            if str(why).startswith(f"{uri}: "):
                found.unread(uri, str(why).removeprefix(f"{uri}: "))
    out: dict[str, Any] = {
        "folder": _uri(root),
        "platform": chosen,
        **({"platformFrom": found.openshift} if guessed else {}),
        "manifests": len(found.sources),
        "containerfiles": [u for u, _ in found.containerfiles],
        "counts": counts,
        "objectsTwice": len(twice),
        "first": first(findings, found.sources, str(root), chosen, version),
        "notLookedAt": [*_templates(found), *found.not_read],
        "notAudited": [{k: n.get(k) for k in ("object", "why", "uri", "line")} for n in judged.get("notAudited") or []],
        "undecided": judged.get("undetermined"),
        "leftOut": sorted(found.left_out),
        "stopped": found.stopped,
    }
    flags = (f" --platform {chosen}" if chosen != "kubernetes" else "") + (
        f" --version {shlex.quote(version)}" if version else ""
    )
    there, guarded = agents(Path.cwd(), home or Path.home(), os.environ if env is None else env)
    out["next"] = _next(out, found, flags, there, guarded)
    out["answer"] = _answer(out, bool(judged))
    return out


def _answer(out: dict[str, Any], judged: bool) -> str:
    if any(out["counts"][s] for s in SERIOUS):
        return "findings"
    if not judged or out["notLookedAt"] or out["notAudited"] or out["undecided"] or out["stopped"]:
        return "undetermined"
    return "nothing-serious"


def exit_code(out: dict[str, Any]) -> int:
    return {"findings": 1, "undetermined": 5, "nothing-serious": 0}[out["answer"]]


def text(out: dict[str, Any]) -> str:
    """One screen: what to fix first, what was not looked at, what to run next."""
    say = sanitize.one_line
    builds = len(out["containerfiles"])
    had = [
        f"{n} {word}{'s' if n != 1 else ''}"
        for n, word in ((out["manifests"], "manifest"), (builds, "Containerfile"))
        if n
    ]
    what = " and ".join(had) or "No manifest and no Containerfile"
    lines = [f"{what} read in {say(out['folder'])}, on this machine: nothing was changed, sent or run."]
    if "platformFrom" in out:
        lines.append(
            f"Read as OpenShift, because of {say(out['platformFrom'])}; --platform kubernetes reads it as Kubernetes."
        )
    if out["first"]:
        lines += [
            "",
            "look at these first:" if out["answer"] == "findings" else "nothing serious; the first of the rest:",
        ]
    for n, f in enumerate(out["first"], 1):
        where = say(f["file"]) + (f":{f['line']}" if f["line"] else "")
        lines.append(f"  {n}. {f['severity']}: {say(str(f['title']))} ({f['ruleId']})")
        lines.append(f"     {where}  {say(str(f['resource']))}")
        lines.append(f"     {say(str(f['message']))}")
        if f["do"]:
            lines.append(f"     do: {say(str(f['do']))}")
        if fix := f["fix"]:
            now = "removed" if fix["after"] is None else say(json.dumps(fix["after"], default=str))[:120]
            lines.append(f"     kube-noob fix can do this one: {say(fix['path'])} becomes {now}")
        if f["more"]:
            lines.append(f"     and {f['more']} more like it")
        if f["looksLikeAnExample"]:
            lines.append("     in a folder for tests or examples: perhaps wrong on purpose")
    if any(out["counts"].values()):
        lines += ["", "in all: " + ", ".join(f"{n} {s}" for s, n in out["counts"].items() if n)]
    elif out["answer"] == "nothing-serious":
        lines += ["", "No rule found anything in them."]
    if out["objectsTwice"]:
        lines += [
            "",
            f"{out['objectsTwice']} object(s) are here a second time: right for a folder per environment, wrong when "
            "they are applied together. Give `gate` one environment at a time.",
        ]
    lines += _unseen(out, say)
    if out["next"]:
        lines += ["", "next:"]
        for step in out["next"]:
            lines += [f"  {step['why']}", f"    {step['command']}"]
    return "\n".join(lines)


def _unseen(out: dict[str, Any], say: Callable[[str], str]) -> list[str]:
    lines: list[str] = []
    rows = [(r["path"], r["why"], r["command"]) for r in out["notLookedAt"]]
    rows += [(n["object"] or n["uri"], f"not audited: {n['why']}", None) for n in out["notAudited"]]
    if rows:
        lines += ["", "not looked at, so this is no pass:"]
        for path, why, command in rows[:SHOWN]:
            lines.append(f"  {say(str(path))}: {say(str(why))}")
            if command:
                lines.append(f"    {command}")
        if len(rows) > SHOWN:
            lines.append(f"  and {len(rows) - SHOWN} more (--format json names each)")
    elif out["undecided"]:
        lines += ["", f"not decided, so this is no pass: {say(out['undecided'])}"]
    if out["stopped"]:
        lines += ["", f"Not everything was read: {say(out['stopped'])}. Name a smaller folder: kube-noob start k8s/"]
    if out["leftOut"]:
        names = sorted({PurePosixPath(p).name for p in out["leftOut"]})
        lines += ["", f"left out: {', '.join(names)}"]
    return lines
