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
from collections.abc import Callable, Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from kube_noob import folder, gate, sanitize
from kube_noob.errors import ManifestError

FIRST = 3
TWICE = "KN-V014"  # "Duplicate object in bundle"
SHOWN = 6
MAX_PATHS = 6  # in one command
WIDTH = 400  # of a name or a message
SEVERITIES = ("critical", "high", "medium", "low", "info")
SERIOUS = SEVERITIES[:2]  # what `gate` fails at unless it is told otherwise


def _word(path: str) -> str | None:
    """The path as one word of a shell command, or None for a name that would not survive being shown and pasted."""
    shown = sanitize.defuse_workflow_commands(sanitize.defuse_service_messages(sanitize.one_line(path)))
    if shown != path or sanitize.has_invisible(path):
        return None
    return shlex.quote(f"./{path}" if path.startswith("-") else path)


def _command(template: str, *paths: str, flags: str = "") -> str | None:
    words = [_word(p) for p in paths]
    return None if None in words else template.format(*words, flags=flags)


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
        return not serious, folder.for_show(str(f.get("uri") or ""), root), SEVERITIES.index(f["severity"])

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


def _next(
    report: dict[str, Any], found: folder.Found, flags: str, there: list[str], guarded: list[str]
) -> list[dict[str, Any]]:
    from kube_noob.hook import AGENTS

    out: list[dict[str, Any]] = []

    def add(why: str, command: str | None) -> None:
        if command:
            out.append({"why": why, "command": command})

    if not found.sources and not found.containerfiles and not report["notLookedAt"]:
        add("see it work on a bundled example", "kube-noob demo --list")
    if report["first"]:
        add("why the first one matters", f"kube-noob explain {report['first'][0]['ruleId']}")
    if fixable := next((f for f in report["first"] if f["fixesInFile"]), None):
        add(
            f"make the {fixable['fixesInFile']} change(s) that need no decision, in a new file (yours stays as it is)",
            _command("kube-noob fix{flags} -f {} -o {}", fixable["file"], _new_file(fixable["file"]), flags=flags),
        )
    # With a part of the folder unread, a command on the folder would be about something else.
    paths = [] if found.stopped else folder.cover(found)
    builds = [] if found.stopped else [c for c, _ in found.containerfiles]
    if paths or builds:
        why = "everything that was found, and the check for a pipeline: exit code 1 fails it"
        some = len(paths) > 1 and (report["objectsTwice"] or len(paths) > MAX_PATHS)
        if some:
            report["places"] = paths
            why = (
                "all that was found in one place, and the check for a pipeline: "
                f"one of {len(paths)} places (--format json names each)"
            )
            worst = os.path.abspath(report["first"][0]["file"]) + "/" if report["first"] else ""
            paths = [p for p in paths if worst.startswith(os.path.abspath(p) + "/")] or paths[:1]
        elif len(builds) > MAX_PATHS:
            why += f" (with {MAX_PATHS} of the {len(builds)} Containerfiles)"
        builds = builds[:MAX_PATHS]
        words, build_words = " -f {}" * len(paths), " --containerfile {}" * len(builds)
        if some and builds:
            add(why, _command(f"kube-noob gate{{flags}}{words}", *paths, flags=flags))
            add("the same for the Containerfiles", _command(f"kube-noob gate{build_words}", *builds))
        else:
            add(why, _command(f"kube-noob gate{{flags}}{words}{build_words}", *paths, *builds, flags=flags))
    if open_ := [a for a in there if a not in guarded]:
        names = " and ".join(AGENTS[a] for a in open_)
        flag = "".join(f" --{a}" for a in open_) + " --user" if guarded else ""
        add(
            f"{names} can change a cluster from this machine: have each kubectl and helm command checked first",
            f"kube-noob hook install{flag} --write",
        )
    return out


def _new_file(path: str) -> str:
    """A name that is free: `fix -o` writes over what is there."""
    stem = f"{folder.FIXED}{PurePosixPath(path).stem}"
    name = f"{stem}.yaml"
    for n in range(2, 100):
        if not os.path.lexists(name):
            break
        name = f"{stem}-{n}.yaml"
    return name


def _not_looked_at(found: folder.Found, flags: str) -> list[dict[str, Any]]:
    rows = [
        folder.Unread(
            folder.uri_of(chart),
            "a Helm chart: what it deploys is known when Helm has filled it in",
            "kube-noob gate{flags} --chart {}",
        )
        for chart in sorted(found.charts)
    ]
    rows += [
        folder.Unread(
            folder.uri_of(top),
            "a kustomization: it changes the files it names before they are deployed",
            "kubectl kustomize {} | kube-noob gate{flags} -f -",
        )
        for top in folder.tops(found.kustomizations)
    ]
    return [
        {"path": u.path, "why": u.why, "command": _command(u.how, u.path, flags=flags) if u.how else None}
        for u in [*rows, *found.unread]
    ]


def _judge(
    found: folder.Found, sources: list[gate.Source], builds: list[tuple[str, str]], platform: str, version: str | None
) -> dict[str, Any]:
    """What the gate says. When it will not take the files together, each half is asked for itself, so that one file
    does not take away the answer about the others; a file that it does not take alone is named."""
    try:
        return gate.run(sources, containerfiles=builds, platform=platform, version=version)
    except ManifestError as exc:
        if len(sources) < 2:
            found.unread += [folder.Unread(s.uri, str(exc)) for s in sources]
            return gate.run([], containerfiles=builds, platform=platform, version=version) if builds else {}
    found.stop("the files are too much to be judged together, so they were judged in parts")
    half = len(sources) // 2
    parts = [_judge(found, sources[:half], builds, platform, version)]
    parts.append(_judge(found, sources[half:], [], platform, version))
    out: dict[str, Any] = {
        key: [row for part in parts for row in part.get(key) or []]
        for key in ("findings", "failures", "notAudited", "assumptions")
    }
    out["undetermined"] = next((p["undetermined"] for p in parts if p.get("undetermined")), None)
    return out


def report(
    root: Path,
    *,
    platform: str | None = None,
    version: str | None = None,
    default: str = "kubernetes",
    home: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """``default``: the platform of the configuration, which is what a command without `--platform` would use."""
    found = folder.look(root)
    guessed = platform is None and default == "kubernetes" and found.openshift is not None
    chosen = platform or ("openshift" if guessed else default)
    judged: dict[str, Any] = {}
    if found.sources or found.containerfiles:
        judged = _judge(found, found.sources, found.containerfiles, chosen, version)
    # A repository is not one bundle: the same object in `dev/` and in `prod/` is how it is meant to be.
    said = judged.get("findings") or []
    twice = [f for f in said if f["ruleId"] == TWICE and not folder.together(found, f["uri"], f["resource"])]
    findings = [f for f in said if f not in twice]
    counts = {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES}
    for uri, _ in found.containerfiles:
        for why in judged.get("failures") or []:
            if str(why).startswith(f"{uri}: "):
                found.unread.append(folder.Unread(uri, str(why).removeprefix(f"{uri}: ")))
    flags = (f" --platform {chosen}" if chosen != default else "") + (
        f" --version {shlex.quote(version)}" if version else ""
    )
    out: dict[str, Any] = {
        "folder": folder.uri_of(root.resolve()),
        "platform": chosen,
        **({"platformFrom": found.openshift} if guessed else {}),
        "manifests": len(found.sources),
        "containerfiles": [u for u, _ in found.containerfiles],
        "counts": counts,
        "objectsTwice": len(twice),
        "first": first(findings, found.sources, str(root.resolve()), chosen, version),
        "notLookedAt": _not_looked_at(found, flags),
        "notAudited": [{k: n.get(k) for k in ("object", "why", "uri", "line")} for n in judged.get("notAudited") or []],
        "undecided": judged.get("undetermined"),
        "assumptions": judged.get("assumptions") or [],
        "leftOut": sorted(found.left_out),
        "patches": sorted(found.patches_here),
        "stopped": found.stopped,
    }
    try:
        there, guarded = agents(Path.cwd(), home or Path.home(), os.environ if env is None else env)
    except RuntimeError:  # there is no home folder
        there, guarded = [], []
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


def _say(value: Any) -> str:
    """One line, and no more than one screen can take."""
    line = sanitize.one_line(str(value)[:2_000])
    return line if len(line) <= WIDTH else line[: WIDTH - 1] + "…"


def text(out: dict[str, Any]) -> str:
    """One screen: what to fix first, what was not looked at, what to run next."""
    say = _say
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
        by_name: dict[str, list[str]] = {}
        for p in out["leftOut"]:
            by_name.setdefault(PurePosixPath(p).name, []).append(p)
        named = [say(ps[0]) if len(ps) == 1 else f"{len(ps)} of {name}" for name, ps in sorted(by_name.items())]
        lines += ["", f"left out: {', '.join(named)}"]
    if out["patches"]:
        some = ", ".join(say(p) for p in out["patches"][:SHOWN])
        more = f" and {len(out['patches']) - SHOWN} more" if len(out["patches"]) > SHOWN else ""
        lines += ["", f"patches, which change an object and are none: {some}{more}"]
    return lines
