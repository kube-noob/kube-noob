"""Which releases give the wrong answers of `kube-noob withdrawn` (G685): each is installed from PyPI and asked.

    python scripts/withdrawn_versions.py            # say what differs from src/kube_noob/data/withdrawn.yaml
    python scripts/withdrawn_versions.py --write    # and write it there

A case is wrong in a release when a run of it ends with 0 and, where the entry has `says`, prints that. The code at hand
is asked as well, and has to give the right answer, and not only another one: a crash is none. After a release the list
does not have it, and this says so until somebody writes it.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from kube_noob.withdrawn import command_of, order
from kube_noob.yamlio import load_documents

Obj = dict[str, Any]
ROOT = Path(__file__).parents[1]
LIST = ROOT / "src" / "kube_noob" / "data" / "withdrawn.yaml"
HERE = "here"


def releases() -> list[str]:
    with urllib.request.urlopen("https://pypi.org/pypi/kube-noob/json", timeout=60) as r:
        held = json.loads(r.read())["releases"]
    return sorted((v for v, files in held.items() if re.fullmatch(r"[\d.]+", v) and files
                   and not all(f.get("yanked") for f in files)), key=order)  # fmt: skip


def install(version: str, at: Path) -> list[str]:
    """The command of a release, in an environment of its own."""
    if version == HERE:
        return [sys.executable, "-m", "kube_noob"]
    home = at / version
    program = home / "bin" / "kube-noob"
    if not program.exists():
        subprocess.run([sys.executable, "-m", "venv", str(home)], check=True)
        subprocess.run([str(home / "bin" / "pip"), "-q", "install", "--disable-pip-version-check",
                        f"kube-noob=={version}"], check=True)  # fmt: skip
    return [str(program)]


def answer(entry: Obj, run: list[str], program: list[str]) -> str:
    """`wrong`, `right`, or `other`: an old release may not have the command at all."""
    with tempfile.TemporaryDirectory() as tmp:
        home, work = Path(tmp) / "home", Path(tmp) / "work"
        home.mkdir()
        work.mkdir()
        lay_out(entry, work)
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT / "src") if program[1:] else ""}
        given = str(entry.get("stdin") or "")
        p = subprocess.run([*program, *run], cwd=work, env=env, input=given, capture_output=True, text=True,
                           timeout=180, check=False)  # fmt: skip
    return judged(entry, p.returncode, p.stdout)


def lay_out(entry: Obj, work: Path) -> None:
    for name, text in (entry.get("files") or {}).items():
        (work / name).parent.mkdir(parents=True, exist_ok=True)
        (work / name).write_text(text, encoding="utf-8")
    for name, many in (entry.get("lines") or {}).items():
        start = datetime.fromisoformat(many["from"])
        at = [(start + timedelta(seconds=i * many["every"])).strftime("%Y-%m-%dT%H:%M:%S.000000Z")
              for i in range(many["count"])]  # fmt: skip
        lines = [*((t, many["line"].replace("{at}", t)) for t in at), (many["then"], many["last"])]
        (work / name).write_text("".join(f"{line}\n" for _, line in sorted(lines)), encoding="utf-8")
    for name, target in (entry.get("links") or {}).items():
        (work / name).symlink_to(target)


def judged(entry: Obj, code: int, out: str) -> str:
    if "says" in entry:
        if code == 0 and re.search(entry["says"], out):
            return "wrong"
        return "right" if code == 0 and re.search(entry["now"], out) else "other"
    return "wrong" if code == 0 else "right" if code in entry.get("right", (1, 5)) else "other"


def measured(entries: list[Obj], versions: list[str], at: Path) -> list[dict[str, list[str]]]:
    with ThreadPoolExecutor(os.cpu_count() or 2) as pool:
        programs = dict(zip([*versions, HERE], pool.map(lambda v: install(v, at), [*versions, HERE]), strict=True))
        out = []
        for e in entries:
            found: dict[str, list[str]] = {}
            if len({command_of(run) for run in e["runs"]}) != len(e["runs"]):
                raise SystemExit(f"{e['id']} has two runs of one command, and only one can be told")
            for run in e["runs"]:
                said = list(pool.map(lambda v, e=e, run=run: answer(e, run, programs[v]), [*versions, HERE]))
                found[command_of(run)] = [v for v, x in zip([*versions, HERE], said, strict=True)
                                          if x == "wrong" or (v == HERE and x != "right")]  # fmt: skip
            print(f"{e['id']}: " + "; ".join(f"{c}: {' '.join(v) or 'nowhere'}" for c, v in found.items()), flush=True)
            out.append(found)
        return out


def written(top: Obj, note: str) -> str:
    class Dumper(yaml.SafeDumper):
        pass

    def text(dumper: yaml.SafeDumper, s: str) -> yaml.Node:
        return dumper.represent_scalar("tag:yaml.org,2002:str", s, style="|" if "\n" in s else None)

    def items(dumper: yaml.SafeDumper, held: list[Any]) -> yaml.Node:
        return dumper.represent_sequence("tag:yaml.org,2002:seq", held, all(isinstance(x, str) for x in held))

    Dumper.add_representer(str, text)
    Dumper.add_representer(list, items)
    return note + yaml.dump(top, Dumper=Dumper, sort_keys=False, width=112, allow_unicode=True)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write", action="store_true")
    p.add_argument("--at", default=str(Path(tempfile.gettempdir()) / "kube-noob-releases"))
    a = p.parse_args()
    held = LIST.read_text(encoding="utf-8")
    note = held[: held.index("releases:")]
    (doc,) = load_documents(held)
    top = json.loads(json.dumps(doc.data))
    versions = releases()
    found = measured(top["entries"], versions, Path(a.at))
    problems = []
    known = set(top["releases"])
    if new := [v for v in versions if v not in known]:
        problems.append(f"the list does not have {', '.join(new)}: write it again with --write")
    if gone := sorted(known - set(versions)):
        problems.append(f"the list has {', '.join(gone)}, which PyPI does not")
    for e, now in zip(top["entries"], found, strict=True):
        if bad := [c for c, v in now.items() if HERE in v]:
            problems.append(f"{e['id']}: {', '.join(bad)} is not right in the code at hand")
        there = {c: [v for v in vs if v != HERE] for c, vs in now.items()}
        if none := [c for c, v in there.items() if not v]:
            problems.append(f"{e['id']}: {', '.join(none)} is wrong in no release, so there is nothing to take back")
        if there != e.get("wrongIn"):
            problems.append(f"{e['id']}: the list says {e.get('wrongIn')}, and measured is {there}")
        e["wrongIn"] = there
    top["releases"] = versions
    if a.write:
        LIST.write_text(written(top, note), encoding="utf-8")
    print("\n".join(problems) or f"{len(found)} answers, {len(versions)} releases: the list is as measured")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
