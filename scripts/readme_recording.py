#!/usr/bin/env python3
"""The recording at the top of the README (G676): what kube-noob answers when an agent wants to delete a namespace.

Every line in it is what the commands print now, on the example cluster of examples/plan-gate. The commands are run each
time the picture is made, and ``--check`` fails when the picture no longer says what they say. It is one SVG with its
animation in it, so that it plays in the README without a player, and stands still for who asks for less motion.

Usage: python scripts/readme_recording.py [--check]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import textwrap
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
PICTURE = ROOT / "docs" / "brand" / "readme-recording.svg"
CLUSTER = "examples/plan-gate/cluster.yaml"
COMMAND = "kubectl delete ns shop"
#: Where what was left out goes on, so that nobody takes the excerpt for the whole answer
MORE = "  ..."
WIDTH, LINE, TOP, LEFT, SIZE = 940, 23, 74, 28, 15
SECONDS = 20
COLUMNS = 96


def run(*words: str) -> tuple[list[str], int]:
    p = subprocess.run([sys.executable, "-m", "kube_noob.cli", *words], cwd=ROOT, capture_output=True, text=True,
                       check=False, timeout=120)  # fmt: skip
    return p.stdout.splitlines(), p.returncode


def excerpt(lines: list[str], first: str, last: str) -> list[str]:
    """The lines from one that starts with ``first`` to one that starts with ``last``."""
    at = next(i for i, x in enumerate(lines) if x.startswith(first))
    to = next(i for i, x in enumerate(lines) if i >= at and x.startswith(last))
    return lines[at : to + 1]


def script() -> list[tuple[float, str, str]]:
    """(second, kind, text) for each line."""
    out: list[tuple[float, str, str]] = [
        (0.3, "note", "# Your coding agent wants to tidy up. It is about to run:"),
        (1.2, "command", COMMAND),
        (3.0, "note", "# kube-noob is asked first. It decides by rules, offline, and never runs the command."),
    ]
    verify, code = run("verify", "--command", COMMAND)
    if code != 5:
        raise SystemExit(f"verify answered {code} and not 5: the recording has to be told anew")
    out.append((4.2, "command", f"kube-noob verify --command '{COMMAND}'"))
    out += [
        (5.4 + 0.3 * i, "ask", x) for i, x in enumerate([verify[0], *(x for x in verify if "not determined:" in x)])
    ]
    plan, code = run("plan", "-f", CLUSTER, "--complete", COMMAND)
    if code != 1:
        raise SystemExit(f"plan answered {code} and not 1: the recording has to be told anew")
    out.append((8.0, "note", "# Not sure is never a yes: the hook asks you before it runs. What would it take down?"))
    out.append((8.9, "command", f"kube-noob plan -f cluster.yaml --complete '{COMMAND}'"))
    shown = [plan[0], *excerpt(plan, "breaks:", "deletes:"), plan[plan.index("deletes:") + 1], MORE]
    out += [(10.4 + 0.35 * i, "deny", x) for i, x in enumerate(shown)]
    return [(at + 0.1 * i, kind, part) for at, kind, x in out for i, part in enumerate(folded(x))]


def folded(line: str) -> list[str]:
    """A line as a terminal of this width would show it, broken at a space."""
    indent = " " * (len(line) - len(line.lstrip()) + 2)
    return (
        textwrap.wrap(line, COLUMNS, subsequent_indent=indent, drop_whitespace=True) if len(line) > COLUMNS else [line]
    )


def picture(lines: list[tuple[float, str, str]]) -> str:
    tokens = json.loads((ROOT / "docs" / "brand" / "tokens.json").read_text(encoding="utf-8"))["colors"]
    height = TOP + LINE * len(lines) + 22
    fill = {"note": tokens["muted"], "command": tokens["ink"], "ask": tokens["warning"], "deny": tokens["dangerSoft"]}
    said = "; ".join(x.strip() for _, _, x in lines if x != MORE)
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" height="{height}" '
        'role="img" aria-labelledby="t d">',
        '<title id="t">kube-noob stops a namespace from being deleted</title>',
        f'<desc id="d">{escape(said)}</desc>',
        "<style>",
        f"text{{font:{SIZE}px ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace;white-space:pre}}",
        f".l{{opacity:0;animation:show {SECONDS}s linear infinite both}}",
        "@media (prefers-reduced-motion:reduce){.l{animation:none!important;opacity:1}}",
    ]
    for i, (at, _, _) in enumerate(lines):
        start = 100 * at / SECONDS
        out.append(
            f"@keyframes l{i}{{0%,{start:.2f}%{{opacity:0}}{start + 0.4:.2f}%,98%{{opacity:1}}100%{{opacity:0}}}}"
        )
        out.append(f".l{i}{{animation-name:l{i}}}")
    out += [
        "</style>",
        f'<rect width="{WIDTH}" height="{height}" rx="12" fill="{tokens["navyDeep"]}"/>',
        f'<rect width="{WIDTH}" height="40" rx="12" fill="{tokens["panel"]}"/>',
        *(f'<circle cx="{24 + 20 * i}" cy="20" r="6" fill="{tokens[c]}"/>'
          for i, c in enumerate(("danger", "warning", "green"))),
        f'<text x="{WIDTH / 2:g}" y="25" text-anchor="middle" fill="{tokens["muted"]}">an example cluster: '
        "one website and its database</text>",
    ]  # fmt: skip
    for i, (_, kind, text) in enumerate(lines):
        y = TOP + LINE * i
        prompt = f'<tspan fill="{tokens["green"]}">$ </tspan>' if kind == "command" else ""
        out.append(f'<text class="l l{i}" x="{LEFT}" y="{y}" fill="{fill[kind]}">{prompt}{escape(text)}</text>')
    return "\n".join([*out, "</svg>", ""])


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail when the picture is not what the commands print")
    a = parser.parse_args()
    now = picture(script())
    if not a.check:
        PICTURE.write_text(now, encoding="utf-8")
        print(f"wrote {PICTURE.relative_to(ROOT)}")
        return 0
    if not PICTURE.is_file() or PICTURE.read_text(encoding="utf-8") != now:
        print(
            "::error::docs/brand/readme-recording.svg is not what the commands print: run scripts/readme_recording.py"
        )
        return 1
    print("the recording says what the commands print")
    return 0


if __name__ == "__main__":
    sys.exit(main())
