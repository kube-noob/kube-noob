"""``kube-noob lab``: public outages rebuilt as tests anyone can run (G639).

A tool that says it would have warned you should show it on outages it did not choose the outcome of. Each folder under
``examples/incidents`` is one that a company wrote about: ``incident.yaml`` tells it in our words with the link,
``cluster.yaml`` is the cluster as they describe it, and ``change.yaml`` is what was applied, where something was. The
question is put to the same code that a user runs, and the answer is worked out each time.

What is ours and not theirs is said (``rebuilt``), and so is what kube-noob does not see of the outage (``misses``):
some had a cause outside the cluster. ``proof`` names a case in docs/accuracy.md in which the same rule was held to a
real cluster, since a rebuilt outage shows that the rule fits the story and not that the rule is right.
"""

from __future__ import annotations

import shlex
import textwrap
from collections.abc import Callable
from pathlib import Path
from typing import Any

from kube_noob import impact, rehearse, webhooks
from kube_noob.demo import examples_dir
from kube_noob.sanitize import safe_load_bounded

Obj = dict[str, Any]


_TOLD = ("title", "who", "when", "source", "happened", "rebuilt", "sees", "misses")


def _folder() -> Path:
    return examples_dir() / "incidents"


def names() -> list[str]:
    return sorted(p.parent.name for p in _folder().glob("*/incident.yaml"))


def _read(name: str) -> Obj:
    return dict(safe_load_bounded((_folder() / name / "incident.yaml").read_text(encoding="utf-8")))


def listing() -> list[Obj]:
    keys = ("title", "who", "when", "source", "sees")
    return [{"name": n, **{k: held[k] for k in keys}} for n in names() for held in (_read(n),)]


def list_text(rows: list[Obj]) -> str:
    width = max(len(r["name"]) for r in rows)
    lines = [f"{r['name']:{width}}  {r['who'].split(' (')[0]}: {r['title']}" for r in rows]
    return "\n".join([*lines, "", "Run: kube-noob lab NAME   or   kube-noob lab all"])


def _asked(ask: Obj, folder: Path) -> tuple[str, str, int]:
    """The question as a command line, kube-noob's answer and its exit code."""
    world = impact.FileWorld((folder / "cluster.yaml").read_text(encoding="utf-8"), complete=True)
    files, tool = "-f cluster.yaml --complete", ask["tool"]
    if tool == "plan":

        def change(paths: list[str]) -> list[str]:
            return [(folder / Path(p).name).read_text(encoding="utf-8") for p in paths]

        result = impact.plan(ask["command"], lambda context: (world, context, None), change)
        return f"plan {files} {shlex.quote(ask['command'])}", impact.text(result), impact.exit_code(result)
    if tool == "outage":
        result = webhooks.outage(world)
        return f"policy outage {files}", webhooks.text(result), webhooks.exit_code(result)
    nodes, surge = list(ask["nodes"]), bool(ask.get("surge"))
    chosen: Callable[[Obj], bool] = lambda n: not nodes or n["metadata"]["name"] in nodes  # noqa: E731
    result = rehearse.rehearse(world, chosen, surge)
    line = " ".join(["rehearse", files, *(["--surge"] if surge else []), *nodes])
    return line, rehearse.text(result), rehearse.exit_code(result)


def run(name: str) -> Obj:
    held, folder = _read(name), _folder() / name
    line, answer, code = _asked(held["ask"], folder)
    missing = [x for x in held["says"] if x not in answer]
    return {
        "name": name, **{k: held[k] for k in _TOLD},
        "folder": f"examples/incidents/{name}", "command": f"kube-noob {line}", "exit": code, "answer": answer,
        "asExpected": not missing and code == held["exit"], "notSaid": missing, "sameRuleOnRealClusters": held["proof"],
    }  # fmt: skip


def _wrapped(text: str) -> str:
    return textwrap.fill(text, 100, initial_indent="  ", subsequent_indent="  ")


def text(r: Obj) -> str:
    lines = [
        f"{r['title']}",
        f"  {r['who']}, {r['when']}",
        f"  {r['source']}",
        "",
        "What happened:",
        _wrapped(r["happened"]),
    ]
    lines += ["", "What is rebuilt:", _wrapped(r["rebuilt"]), "", f"Asked in {r['folder']}:", f"  $ {r['command']}"]
    lines += [textwrap.indent(r["answer"], "  "), f"  (exit code {r['exit']})", ""]
    lines += ["What it does not see:", _wrapped(r["misses"] or "Nothing that mattered in this one, as far as we know.")]
    lines += ["", f"The same rule on real clusters: `{r['sameRuleOnRealClusters']}` in docs/accuracy.md"]
    if not r["asExpected"]:
        lines.append(f"THIS IS NOT THE ANSWER IT SHOULD GIVE: {'; '.join(r['notSaid']) or 'another exit code'}")
    return "\n".join(lines)


__all__ = ["list_text", "listing", "names", "run", "text"]
