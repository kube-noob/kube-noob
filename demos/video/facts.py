#!/usr/bin/env python3
"""Every number and recorded terminal line a demo video shows or says, computed when the video is built.

The scripts never type a count by hand. A voice-over line, caption or terminal line in stage/videos.json or the
voice-over table in demos/youtube-walkthrough.md writes {name} where a number goes, {name:words} to spell it out for
the voice ("sixty-three"), and a terminal line "@name" is replaced by a recording made now. A release that changes a
count, a score or a line number therefore changes the video, and tests/test_video_facts.py fails a script that types a
number instead.

Usage:
  python demos/video/facts.py [--sidecar <transcript.txt>]          print every fact as JSON
  python demos/video/facts.py fill <file> [--sidecar <transcript>]  print <file> with each {name} filled in

Facts:
  version, rules, selftest                       the installed kube-noob
  audit.score, audit.critical, audit.high, audit.medium, audit.low
                                                 examples/insecure-deployment.yaml for OpenShift 4.22, through the
                                                 same audit tool Claude calls
  fix.changes, fix.manual, fix.score             the same file through the fix tool (score after the fixes)
  scan.findings, scan.unevaluated, scan.evaluated, scan.replicas, scan.exit, scan.verdict,
  scan.object, scan.why                          the adversarial corpus case whose every severity count is
                                                 honestly zero (demos/video/facts.py SCAN)
  walk.hops, walk.holds, walk.unchecked, walk.judged, walk.unwalked, walk.broken_rule,
  walk.complete_exit, walk.broken_exit, walk.fragment_exit
                                                 `kube-noob learn mechanism` on the three inputs the walk video
                                                 shows (demos/video/facts.py WALKS)
  lessons.count, lessons.<key>.hops, .holds, .unchecked, .broken, .rules, .holds_exit, .broken_exit
                                                 `kube-noob learn mechanism` on the two bundles each lesson of the
                                                 lessons video ships (demos/video/facts.py LESSON_WALKS)
  protocol.steps, protocol.score                 `kube-noob demo protocol` (the walkthrough's chapter 3)
  sidecar.version, sidecar.tools, sidecar.peak, sidecar.limit
                                                 the transcript scripts/demo_sidecar_kind.sh records on a kind cluster
                                                 in CI (--sidecar, or KN_SIDECAR_TRANSCRIPT)
Recordings: @cli:audit (the CLI audit of that file), @tool:audit (Claude's audit and fix tool calls on it, as the
plugin shows them), @sidecar:client (the app calling the sidecar on 127.0.0.1, and the closed pod port, from the CI
transcript).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
# The source tree whose example and sidecar manifest the facts describe: the release tag's checkout when
# .github/workflows/videos.yml renders an older tag with a newer pipeline (pipeline_ref); this tree otherwise.
PRODUCT = Path(os.environ.get("KN_PRODUCT_ROOT") or ROOT).resolve()
RUNTIME = Path(__file__).resolve().parent / "stage" / "runtime"  # the recording of the film (demos/film/)
EXAMPLE = "examples/insecure-deployment.yaml"
SIDECAR_MANIFEST = "deploy/sidecar/app-with-kube-noob-sidecar.yaml"
#: The adversarial corpus case the scan video is about: a privileged container inside a kind no rule reads,
#: so every severity count is honestly zero and the honest answer is still not a pass. `honest-answer.yaml`
#: beside it pins the verdict word and the exit code, and `scripts/corpus_run.py` reproduces it.
SCAN = "corpus/09-a-rollout-with-a-privileged-container/manifests/rollout.yaml"
#: The mechanism walk the walk video is about, and the three inputs it is shown on. The first two are the
#: fixture's own directories (a directory is taken to be the whole namespace). The third is the SAME bundle as
#: the first, passed as one file: a file is a fragment of a namespace, so the policy hop cannot be judged and the
#: walk stops there -- tests/fixtures/mechanism/README.md, "Exit 5".
WALK_LESSON = "mech-net-request-to-pod"
WALKS = {
    "complete": "tests/fixtures/mechanism/complete",
    "broken": "tests/fixtures/mechanism/broken",
    "fragment": "tests/fixtures/mechanism/complete/bundle.yaml",
}
#: The lessons video (G541, G554): four lessons, each walked on the two bundles it names under `examples:` in
#: src/kube_noob/data/curriculum.yaml, the first that holds and the second that breaks. The walks are `<key>_holds`
#: and `<key>_broken`, and the paths are the lesson's own, so none is typed here. "A node goes dark" is not one of
#: them: it borrows the request walk's two bundles and is broken on both (tests/fixtures/mechanism/README.md), so it
#: has no bundle that holds to show.
LESSON_WALKS = {
    "rbac": "mech-sec-rbac-and-serviceaccounts",
    "netpol": "mech-net-network-policy",
    "scaling": "mech-cp-autoscaling",
    "rollout": "mech-cp-roll-out-a-new-version",
}
LESSON_RUNS = ("holds", "broken")
#: The longest label the stage writes under a hop's dot: the hop's `short:` in the curriculum. A hop without one is
#: refused, never labelled with its id slug.
SHORT_MAX = 24
#: A hop the walk stopped before. `learn mechanism` prints no mark for one -- it prints the sentence the scene
#: shows under the path -- so this is the one state the video names itself, and it is never `holds`.
NOT_WALKED = ("not-walked", "not walked")
#: The containment video (G511): `kube-noob posture contain` on the bundles in this directory, each run from
#: inside its own bundle so that the command on screen is the command that ran. tests/fixtures/containment/README.md
#: says what each one is for.
CONTAIN = "tests/fixtures/containment"
CONTAIN_ARGS = ("posture", "contain", "-f", "manifests.yaml", "--profile", "profile.yaml")
#: What the runtime bundle's evidence needs beside the directory: the cluster the CloudTrail exchange names, and when
#: its manifests were collected (the log's events before then are already in them).
CONTAIN_EVIDENCE = (
    "--evidence",
    "evidence",
    "--cloud-cluster",
    "oidc.eks.eu-west-1.amazonaws.com/id/0A1B2C3D4E5F60718293A4B5C6D7E8F9",
    "--collected-at",
    "2026-12-08T10:00:00Z",
)
#: The four kinds of evidence the runtime scene names, as the report words each reason; with them the sequence they
#: make, which since G537 is proven (in order, somebody seen inside the pod) and makes the pod not contained, exit 1.
CONTAIN_TAKEN = (
    "running:jane ran a command in it",
    "running:its token was used from",
    "running:falco rule",
    "cloud:",
    # G512: the exec and the token used elsewhere are one pod's steps, read as one sequence.
    "running:attack sequence",
)
#: The words a lane of the ways-out board says for each way out a containment path takes (the part of its path before
#: the first colon), in the order the voice-over names them (G535). Words only: every count, state and field on the
#: board is the report's. A way out the report has and this table does not is refused, never drawn as a bare code.
WAY_OUT = {
    "in-pod": "In the container",
    "node": "Onto its node",
    "capability": "Through its role and token",
    "network": "Out over the network",
}
#: The boards the containment video draws, and the scene kind that draws each.
CONTAIN_BOARDS = {"stepup": "lanes", "fix": "lanes", "lateral": "peers", "files": "evidence", "sequence": "evidence"}
PLATFORM, VERSION = "openshift", "4.22"
PLACEHOLDER = re.compile(r"\{([a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)*)(?::(words))?\}")
RECORDING = re.compile(r"^@([a-z]+:[a-z]+)$")


class FactError(ValueError):
    pass


def _paired(examples: tuple[str, ...]) -> list[str]:
    """A lesson's bundle that holds and the one that breaks, as one brace line when they share a directory."""
    pair = examples[: len(LESSON_RUNS)]
    parents = {ex.rsplit("/", 1)[0] for ex in pair}
    if len(pair) == len(LESSON_RUNS) and len(parents) == 1 and all("/" in ex for ex in pair):
        return [f"  {parents.pop()}/{{{','.join(ex.rsplit('/', 1)[1] for ex in pair)}}}"]
    return [f"  {ex}" for ex in pair]


def _focus(steps: list[dict[str, Any]]) -> int:
    """The hop a hops scene reads out on its card: the first BROKEN or unjudged one, else the first that does not
    hold (a hop not checked). The card is the scene's story, so a broken walk reads out a broken hop even when a
    hop nothing records comes before it."""
    for states in (("fails", "cannot-judge"), ("not-observable", "not-walked")):
        found = next((i for i, s in enumerate(steps) if s["state"] in states), None)
        if found is not None:
            return found
    return 0


def _num(x: float) -> int | float:
    return int(x) if float(x).is_integer() else round(float(x), 1)


_ONES = [
    "zero",
    "one",
    "two",
    "three",
    "four",
    "five",
    "six",
    "seven",
    "eight",
    "nine",
    "ten",
    "eleven",
    "twelve",
    "thirteen",
    "fourteen",
    "fifteen",
    "sixteen",
    "seventeen",
    "eighteen",
    "nineteen",
]
_TENS = ["_", "_", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"]


def words(n: int) -> str:
    """63 -> "sixty-three" (0 to 9999), for voice lines."""
    if not 0 <= n <= 9999 or n != int(n):
        raise FactError(f"cannot spell {n}")
    n = int(n)
    if n < 20:
        return _ONES[n]
    if n < 100:
        return _TENS[n // 10] + ("" if n % 10 == 0 else "-" + _ONES[n % 10])
    if n < 1000:
        rest = n % 100
        return _ONES[n // 100] + " hundred" + ("" if rest == 0 else " and " + words(rest))
    rest = n % 1000
    return words(n // 1000) + " thousand" + ("" if rest == 0 else (" and " if rest < 100 else " ") + words(rest))


def _product(rel: str) -> Path:
    path = PRODUCT / rel
    if not path.is_file():
        raise FactError(f"{path} not found (KN_PRODUCT_ROOT={os.environ.get('KN_PRODUCT_ROOT', '')!r})")
    return path


def _cli(*args: str) -> str:
    _product(EXAMPLE)
    r = subprocess.run(
        [sys.executable, "-m", "kube_noob", *args],
        cwd=PRODUCT,
        capture_output=True,
        text=True,
        check=False,
        timeout=600,
    )
    if r.returncode not in (0, 1) or not r.stdout.strip():  # audit exits 1 when it finds problems
        raise FactError(f"`kube-noob {' '.join(args)}` failed ({r.returncode}): {r.stderr.strip()[:300]}")
    return r.stdout


def _kit() -> Any:
    from kube_noob.config import load_settings
    from kube_noob.toolkit import Toolkit

    return Toolkit(load_settings(overrides={"offline": True}))


def parse_transcript(text: str) -> list[dict[str, Any]]:
    """`# caption` / `$ command` / output lines, the format scripts/demo_sidecar_kind.sh writes."""
    steps: list[dict[str, Any]] = []
    for line in text.splitlines():
        if line.startswith("# "):
            steps.append({"caption": line[2:], "command": "", "output": []})
        elif line.startswith("$ ") and steps and not steps[-1]["command"]:
            steps[-1]["command"] = line[2:]
        elif steps and steps[-1]["command"]:
            steps[-1]["output"].append(line)
    for s in steps:
        while s["output"] and not s["output"][-1].strip():
            s["output"].pop()
    return steps


_QUANTITY = re.compile(r"(\d+(?:\.\d+)?)([KMGTPE]i|[kMGTPE]|)")
_UNITS = {"": 1, "k": 10**3, "M": 10**6, "G": 10**9, "T": 10**12, "P": 10**15, "E": 10**18}
_UNITS.update({f"{u}i": 2 ** (10 * (i + 1)) for i, u in enumerate("KMGTPE")})


def _manifest_limit_mib() -> int:
    """limits.memory of the kube-noob container in the sidecar example, in MiB (rounded down, as the cgroup is)."""
    import yaml

    for doc in yaml.safe_load_all(_product(SIDECAR_MANIFEST).read_text(encoding="utf-8")):
        if doc and doc.get("kind") == "Deployment":
            for c in doc["spec"]["template"]["spec"]["containers"]:
                if c["name"] != "kube-noob":
                    continue
                value = str(((c.get("resources") or {}).get("limits") or {}).get("memory", ""))
                m = _QUANTITY.fullmatch(value)
                if not m:
                    raise FactError(f"{SIDECAR_MANIFEST}: kube-noob memory limit {value!r} is not a quantity")
                return int(float(m.group(1)) * _UNITS[m.group(2)]) // 2**20
    raise FactError(f"{SIDECAR_MANIFEST}: no kube-noob container")


def _payoff(
    manifests: str, rules: dict[str, Any], shown: list[dict[str, Any]], fix: dict[str, Any], values: dict[str, Any]
) -> dict[str, Any]:
    lines = manifests.splitlines()
    marked = sorted({x["line"] for x in shown if x["line"]})
    first, last = max(1, marked[0] - 9), min(len(lines), marked[-1] + 1)
    fixed_rules = {c["ruleId"] for c in fix["changes"]}

    def value(v: Any) -> str:
        if isinstance(v, bool):
            return str(v).lower()
        if isinstance(v, dict):
            return "{" + ", ".join(f"{k}: {value(x)}" for k, x in v.items()) + "}"
        if isinstance(v, list):
            return "[" + ", ".join(value(x) for x in v) + "]"
        return str(v)

    diff = []
    for c in fix["changes"]:
        name = c["path"].rsplit(".", 1)[-1]
        if c.get("before") is not None:
            diff.append({"op": "-", "text": f"{name}: {value(c['before'])}"})
        if c.get("after") is not None:
            diff.append({"op": "+", "text": f"{name}: {value(c['after'])}"})
    return {
        "yaml": [{"n": i, "text": lines[i - 1]} for i in range(first, last + 1)],
        "findings": [
            {"rule": x["ruleId"], "severity": x["severity"], "line": x["line"], "title": rules[x["ruleId"]]["title"]}
            for x in shown
        ],
        "fixedLines": [x["line"] for x in shown if x["ruleId"] in fixed_rules],
        "diff": diff,
        "score": values["audit.score"],
        "fixed": values["fix.score"],
        "manual": values["fix.manual"],
    }


def _change(c: dict[str, Any]) -> str:
    def show(v: Any) -> str:
        if v is None:
            return "removed" if c.get("before") is not None else "unset"
        if isinstance(v, bool):
            return str(v).lower()
        if isinstance(v, dict) and "type" in v:
            return str(v["type"])
        if isinstance(v, list):
            return ",".join(map(str, v))
        return str(v)

    name = c["path"].rsplit(".", 1)[-1]
    return (
        f"{name} → {show(c['after'])}"
        if c.get("before") is None
        else f"{name}: {show(c['before'])} → {show(c['after'])}"
    )


def _contain_run(where: Path, *extra: str) -> tuple[list[str], dict[str, Any]]:
    """`kube-noob posture contain` in ``where``, as text and as JSON: the lines it printed and the report.

    Both runs must exit with the code the report names, and with one of the three answers the command has (0
    contained, 1 a path out proven, 5 undetermined); anything else is a crash, not a verdict, and the video would be
    drawn over it.
    """
    args = [*CONTAIN_ARGS, *extra]
    runs = [
        subprocess.run(
            [sys.executable, "-m", "kube_noob", *args, *fmt],
            cwd=where,
            capture_output=True,
            text=True,
            check=False,
            timeout=600,
            env={**os.environ, "KUBE_NOOB_LEARNING_ENABLED": "false"},
        )
        for fmt in ([], ["--format", "json"])
    ]
    as_text, as_json = runs
    if as_json.returncode not in (0, 1, 5) or as_text.returncode != as_json.returncode or not as_json.stdout.strip():
        raise FactError(
            f"`kube-noob {' '.join(args)}` in {where} failed ({as_text.returncode}, {as_json.returncode}): "
            f"{(as_json.stderr or as_text.stderr).strip()[:300]}"
        )
    report = json.loads(as_json.stdout)
    if report["exitCode"] != as_json.returncode:
        raise FactError(f"`kube-noob {' '.join(args)}` says exit {report['exitCode']} and exits {as_json.returncode}")
    return as_text.stdout.splitlines(), report


def short_field(field: str) -> str:
    """A ledger field as a board prints it: a pod-template path without the `spec.template.spec.` and `containers[N].`
    every one of them starts with; any other field (a NetworkPolicy, a binding) as the report words it."""
    return re.sub(r"^containers\[\d+\]\.", "", field.removeprefix("spec.template.spec."))


def _way(path: str) -> str:
    return path.split(":", 1)[0]


def _objectives(report: dict[str, Any], titles: dict[str, str]) -> list[dict[str, str]]:
    return [{"id": rc, "title": titles[rc], "state": st} for rc, st in sorted(report["objectives"].items())]


def _lanes(w: dict[str, Any], titles: dict[str, str]) -> list[dict[str, Any]]:
    """One lane per way out of one workload: its proven paths (`ledger.cut`), the ones not determined
    (`ledger.supply`), the fields that close them and the objectives they break, from the report's reasons."""
    cut, supply = w["ledger"]["cut"], w["ledger"]["supply"]
    for p in cut + supply:
        if _way(p["path"]) not in WAY_OUT:
            raise FactError(f"no words for the way out {_way(p['path'])!r} (WAY_OUT in demos/video/facts.py)")
    lanes = []
    for way, words_ in WAY_OUT.items():
        mine = [c for c in cut if _way(c["path"]) == way]
        unsure = [s for s in supply if _way(s["path"]) == way]
        if not mine and not unsure:
            continue
        rcs = sorted({r.split(":", 1)[0] for r in w["reasons"] for p in mine + unsure if r.endswith(" " + p["path"])})
        if not rcs:
            raise FactError(f"{w['workload']}: no objective's reason names a path out {way!r}")
        lanes.append(
            {
                "way": way,
                "words": words_,
                "objectives": [titles[rc] for rc in rcs],
                "state": "not-contained" if mine else "undetermined",
                "mark": "not-contained" if mine else "undetermined",
                "open": len(mine),
                "undetermined": len(unsure),
                "fields": list(dict.fromkeys(short_field(c["field"]) for c in mine)),
            }
        )
    return lanes


class Facts:
    """The facts, each group computed the first time one of its names is asked for."""

    def __init__(self, sidecar: Path | str | None = None) -> None:
        env = os.environ.get("KN_SIDECAR_TRANSCRIPT")
        self.sidecar = Path(sidecar) if sidecar else Path(env) if env else None
        self._values: dict[str, Any] = {}
        self._recordings: dict[str, list[str]] = {}
        self._groups: dict[str, Callable[[], None]] = {
            "version": self._base,
            "rules": self._base,
            "selftest": self._base,
            "audit": self._audit,
            "fix": self._audit,
            "protocol": self._protocol,
            "sidecar": self._sidecar,
            "cli": self._cli_audit,
            "tool": self._audit,
            "scan": self._scan,
            "walk": self._walk,
            "lessons": self._lessons,
            "contain": self._contain,
            "runtime": self._runtime,
        }
        self._walks: dict[str, dict[str, Any]] = {}
        self._boards: dict[str, dict[str, Any]] = {}
        self._runs: dict[str, dict[str, Any]] = {}
        self._done: set[str] = set()

    # ---------------------------------------------------------------- groups

    def _base(self) -> None:
        from kube_noob import __version__
        from kube_noob.audit.engine import list_rules

        self._values["version"] = __version__
        self._values["rules"] = len(list_rules())
        self._values["selftest"] = int(json.loads(_cli("--format", "json", "selftest"))["total"])

    def _audit(self) -> None:
        from kube_noob.audit.engine import list_rules
        from kube_noob.toolkit import AuditIn, FixIn

        kit = _kit()
        manifests = _product(EXAMPLE).read_text(encoding="utf-8")
        # EXAMPLE is one file, and the recording below runs `audit -f <that file>`, which reports a partial
        # bundle. The numbers in the script have to be the numbers on screen, so ask for the same thing.
        a = kit.audit(AuditIn(manifests=manifests, platform=PLATFORM, version=VERSION, partial_bundle=True))
        counts = a["summary"]["counts"]
        self._values.update(
            {
                "audit.score": _num(a["summary"]["score"]),
                "audit.critical": counts["critical"],
                "audit.high": counts["high"],
                "audit.medium": counts["medium"],
                "audit.low": counts["low"],
            }
        )
        f = kit.fix(FixIn(manifests=manifests, platform=PLATFORM, version=VERSION))
        self._values.update(
            {
                "fix.changes": len(f["changes"]),
                "fix.manual": len(f["manualFollowUps"]),
                "fix.score": _num(f["after"]["score"]),
            }
        )
        rules = {r["ruleId"]: r for r in list_rules()}
        high = [x for x in a["findings"] if x["severity"] in ("critical", "high")]
        wiring = [x for x in a["findings"] if x["severity"] == "medium" and rules[x["ruleId"]]["stage"] == "validate"]
        lines = [
            f"● kube-noob · kubenoob_audit_manifests (platform: {PLATFORM}, version: {VERSION})",
            f"  score {self._values['audit.score']} · "
            + (f"critical {counts['critical']} · " if counts["critical"] else "")
            + f"high {counts['high']} · medium {counts['medium']} · low {counts['low']}",
        ]
        lines += [
            f"  {'CRIT' if x['severity'] == 'critical' else 'HIGH'}  {x['ruleId']}  line {x['line']}  "
            f"{rules[x['ruleId']]['title']}"
            for x in high
        ]
        lines += [f"  MED   {x['ruleId']}  line {x['line']}  {rules[x['ruleId']]['title']}" for x in wiring[:1]]
        changes = [_change(c) for c in f["changes"]]
        self._payoff = _payoff(manifests, rules, high + wiring[:1], f, self._values)
        lines.append("● kube-noob · kubenoob_fix_manifests")
        for i in range(0, len(changes), 3):
            lines.append("  " + " · ".join(changes[i : i + 3]))
        lines.append(f"  score after the automatic fixes: {self._values['fix.score']}")
        self._recordings["tool:audit"] = lines

    def _cli_audit(self) -> None:
        args = ["audit", "-f", EXAMPLE, "--platform", PLATFORM, "--version", VERSION]
        out = _cli(*args).splitlines()
        lines = [f"$ kube-noob {' '.join(args)}", out[0]]
        rest = 0
        for i, line in enumerate(out):
            if line.startswith("[HIGH") or line.startswith("[CRITICAL"):
                lines.append(re.sub(r"( L\d+) .*$", r"\1", line))  # the field path makes the line too wide
                lines.append(out[i + 1])
            elif re.match(r"\[(MEDIUM|LOW)", line):
                rest += 1
        if rest:
            lines.append(f"… {rest} medium and low findings, and the fix, RHACS and red-team lines, left out")
        self._recordings["cli:audit"] = lines

    def _scan(self) -> None:
        """The zero that is not a pass, through the same audit tool Claude calls and the same gate CI runs.

        Nothing here is typed. The counts come from the audit, the object's name and the reason it was not read
        come from `notAudited`, and the exit code comes from `receipt.audit_exit_code` -- the one place that
        arithmetic lives -- so the video cannot claim an exit code the command does not return.
        """
        import yaml

        from kube_noob import receipt
        from kube_noob.audit.engine import list_rules
        from kube_noob.toolkit import AuditIn

        manifests = _product(SCAN).read_text(encoding="utf-8")
        a = _kit().audit(AuditIn(manifests=manifests, platform=PLATFORM, partial_bundle=True))
        summary = a["summary"]
        counts = summary["counts"]
        not_audited = a.get("notAudited") or []
        if not not_audited:
            raise FactError(f"{SCAN} is audited in full, so the scan video would be about nothing")
        if sum(counts.values()) or a.get("findings"):
            raise FactError(f"{SCAN} now produces findings, so its zero is no longer the point")
        unevaluated = (a.get("controlSummary") or {}).get("rulesNotEvaluated") or {}
        doc = yaml.safe_load(manifests)
        self._values.update(
            {
                "scan.findings": sum(counts.values()),
                "scan.unevaluated": len(unevaluated),
                "scan.evaluated": len(list_rules()) - len(unevaluated),
                "scan.replicas": int(doc["spec"]["replicas"]),
                "scan.exit": receipt.audit_exit_code(a, "high"),
                "scan.verdict": str(summary.get("verdict")),
                "scan.object": str(not_audited[0]["object"]),
                "scan.why": str(not_audited[0].get("why") or not_audited[0].get("reason") or ""),
            }
        )
        args = ["gate", "-f", str(Path(SCAN).parent)]
        out = _cli(*args).splitlines()
        # Two recordings, not one: the terminal holds about a dozen lines, and a single scene showed the end of
        # the severity table with its own heading scrolled off -- a caption saying every severity is zero over a
        # frame showing two of them.
        table = [ln for ln in out if ln.startswith("| ")]
        if len(table) < 2:
            raise FactError("the gate no longer prints a severity table for this input")
        self._recordings["scan:table"] = [f"$ kube-noob {' '.join(args)}", out[0], "", *table]
        for i, line in enumerate(out):
            if line.startswith("### Not passed"):
                verdict = [line, "", out[i + 2], "", out[i + 4]]
                break
        else:
            raise FactError("the gate no longer prints a `### Not passed` section for this input")
        verdict += ["", f"$ echo $?  -> {self._values['scan.exit']}"]
        self._recordings["scan:verdict"] = verdict

    @staticmethod
    def _labels(lesson: str) -> dict[str, str]:
        """Each hop's label under its dot: its `short:` in the curriculum. A hop with none, or one too long to fit,
        refuses to render; the id slug is never drawn in its place."""
        from kube_noob.learn import mechanism as mech

        out: dict[str, str] = {}
        for s in mech.lessons()[lesson]["steps"]:
            short = s.get("short")
            if not isinstance(short, str) or not short.strip() or short == s["id"]:
                raise FactError(f"{lesson}: hop {s['id']!r} has no short title (`short:` in curriculum.yaml)")
            if len(short) > SHORT_MAX:
                raise FactError(f"{lesson}: hop {s['id']!r} has a short title over {SHORT_MAX} characters: {short!r}")
            out[str(s["id"])] = short
        return out

    def _walk_one(self, lesson: str, path: str) -> dict[str, Any]:
        """One run of `learn mechanism`, as the scene draws it: the command, every declared hop with the mark the
        command printed for it, its short title, the reason, the finding, and the exit code the process returned."""
        if not (PRODUCT / path).exists():
            raise FactError(f"{PRODUCT / path} not found (KN_PRODUCT_ROOT={os.environ.get('KN_PRODUCT_ROOT', '')!r})")
        args = ["learn", "mechanism", lesson, "-f", path]
        runs = [
            subprocess.run(
                [sys.executable, "-m", "kube_noob", *args, *extra],
                cwd=PRODUCT,
                capture_output=True,
                text=True,
                check=False,
                timeout=600,
            )
            for extra in (["--format", "json"], [])
        ]
        as_json, as_text = runs
        # 0 holds, 1 broken, 5 stopped: the three answers a walk has. Anything else is a crash, not a walk.
        if (
            as_json.returncode not in (0, 1, 5)
            or not as_json.stdout.strip()
            or as_text.returncode != as_json.returncode
        ):
            raise FactError(
                f"`kube-noob {' '.join(args)}` failed ({as_json.returncode}, {as_text.returncode}): "
                f"{as_json.stderr.strip()[:300]}"
            )
        walked = json.loads(as_json.stdout)
        if walked["exitCode"] != as_json.returncode:
            raise FactError(
                f"`kube-noob {' '.join(args)}` says exit {walked['exitCode']} and exits {as_json.returncode}"
            )
        # The marks are the words the command prints (`3. [holds] ...`), read from its text and not typed here.
        marks = re.findall(r"^\d+\. \[([^\]]+)\] ", as_text.stdout, re.M)
        if len(marks) != len(walked["steps"]):
            raise FactError(f"`kube-noob {' '.join(args)}` prints {len(marks)} hops and reports {len(walked['steps'])}")
        steps = [
            {
                "id": str(s["step"]),
                "title": str(s["title"]),
                "state": str(s["verdict"]),
                "mark": mark,
                "why": str(s["why"]),
                "finding": " · ".join(
                    f"{f['severity'].upper()}  {f['ruleId']}  {f['resource']}  {f['title']}"
                    for f in s.get("findings") or ()
                ),
            }
            for s, mark in zip(walked["steps"], marks, strict=True)
        ]
        note = next((ln for ln in as_text.stdout.splitlines() if "were not walked" in ln), "")
        labels = self._labels(lesson)
        for s in steps:
            s["label"] = labels[s["id"]]
        return {
            "command": f"kube-noob {' '.join(args)}",
            "title": str(walked["title"]),
            "verdict": str(walked["verdict"]),
            "reason": str(walked["verdictReason"]),
            "note": note,
            "exit": as_json.returncode,
            "steps": steps,
            "counts": walked["counts"],
            "stoppedAt": walked.get("stoppedAt"),
        }

    def _walk(self) -> None:
        """The mechanism walk on three inputs, through the command itself. Nothing here is typed: the hops, their
        marks and reasons, the rule that breaks one and all three exit codes are what `learn mechanism` returned.

        The group refuses to render rather than mislead. The video says one walk holds, one names a broken hop
        and one stops at a hop it cannot judge; if the command stops telling any of those three, the scene would
        be drawn from a different story than its caption, so each is checked and raises.
        """
        import yaml

        from kube_noob.learn import mechanism as mech

        walks = {name: self._walk_one(WALK_LESSON, path) for name, path in WALKS.items()}
        labels = self._labels(WALK_LESSON)
        done, broken, part = walks["complete"], walks["broken"], walks["fragment"]
        declared = mech.lessons()[WALK_LESSON]["steps"]
        states = [s["state"] for s in done["steps"]]
        holds, unchecked = states.count("holds"), states.count("not-observable")
        if done["exit"] != 0 or len(states) != len(declared) or holds + unchecked != len(states) or not unchecked:
            raise FactError(f"{WALKS['complete']} no longer holds on every hop a manifest can answer for")
        fails = [s for s in broken["steps"] if s["state"] == "fails" and s["finding"]]
        if broken["exit"] != 1 or not fails or broken["stoppedAt"]:
            raise FactError(f"{WALKS['broken']}: no hop is BROKEN with the walk reaching the end")
        unwalked = int(part["counts"]["notReached"])
        if part["exit"] != 5 or not part["stoppedAt"] or not unwalked or not part["note"]:
            raise FactError(f"{WALKS['fragment']} no longer stops at a hop it cannot judge")
        for w in walks.values():
            # Every declared hop is drawn, and one the walk stopped before is drawn as exactly that.
            w["steps"] += [
                {"id": str(d["id"]), "title": str(d["title"]), "state": NOT_WALKED[0], "mark": NOT_WALKED[1]}
                | {"why": "", "finding": "", "label": labels[str(d["id"])]}
                for d in declared[len(w["steps"]) :]
            ]
            if [s["id"] for s in w["steps"]] != [str(d["id"]) for d in declared]:
                raise FactError(f"`{w['command']}` walks hops the lesson does not declare, or in another order")
            w["focus"] = _focus(w["steps"])
            del w["counts"], w["stoppedAt"]
        rule = re.search(r"\bKN-[A-Z]+\d+\b", fails[0]["finding"])
        if not rule:
            raise FactError(f"{WALKS['broken']}: the broken hop names no rule")
        self._walks.update(walks)
        self._values.update(
            {
                "walk.hops": len(declared),
                "walk.holds": holds,
                "walk.unchecked": unchecked,
                "walk.judged": sum(s["state"] == "holds" for s in part["steps"]),
                "walk.unwalked": unwalked,
                "walk.broken_rule": rule.group(0),
                "walk.complete_exit": done["exit"],
                "walk.broken_exit": broken["exit"],
                "walk.fragment_exit": part["exit"],
            }
        )
        bundle = _product(f"{WALKS['complete']}/bundle.yaml")
        docs = [d for d in yaml.safe_load_all(bundle.read_text(encoding="utf-8")) if isinstance(d, dict)]
        width = max(len(str(d.get("kind"))) for d in docs)
        self._recordings["walk:bundle"] = [f"# {WALKS['complete']}/"] + [
            f"{d.get('kind')!s:<{width}}  {d['metadata'].get('namespace')}/{d['metadata']['name']}" for d in docs
        ]

    def _lessons(self) -> None:
        """The lessons video: each lesson of LESSON_WALKS walked on the two bundles it ships, through the command.
        Nothing here is typed: the hops, marks, labels, counts, rules and exit codes are what `learn mechanism`
        returned, and the bundles are the lesson's own `examples:`.

        The group refuses to render rather than mislead. Each pair of scenes says the first bundle holds on every
        hop a manifest can answer for and leaves the rest not checked, and that the second breaks hops with the
        rules that say so and still reaches the end; if the command stops telling either, it raises.
        """
        from kube_noob.learn import mechanism as mech

        lessons = mech.lessons()
        walks: dict[str, dict[str, Any]] = {}
        values: dict[str, Any] = {"lessons.count": len(LESSON_WALKS)}
        for key, lid in LESSON_WALKS.items():
            examples = mech.examples(lessons[lid])
            if len(examples) < len(LESSON_RUNS):
                raise FactError(f"{lid} no longer ships a bundle that holds and one that breaks (`examples:`)")
            ok, bad = (self._walk_one(lid, f"tests/fixtures/{ex}") for ex in examples[: len(LESSON_RUNS)])
            declared = [str(d["id"]) for d in lessons[lid]["steps"]]
            states = [s["state"] for s in ok["steps"]]
            holds, unchecked = states.count("holds"), states.count("not-observable")
            if ok["exit"] != 0 or ok["stoppedAt"] or holds + unchecked != len(states) or not holds or not unchecked:
                raise FactError(f"`{ok['command']}` no longer holds on every hop a manifest can answer for")
            fails = [s for s in bad["steps"] if s["state"] == "fails" and s["finding"]]
            if bad["exit"] != 1 or not fails or bad["stoppedAt"]:
                raise FactError(f"`{bad['command']}`: no hop is BROKEN with the walk reaching the end")
            for w in (ok, bad):
                if [s["id"] for s in w["steps"]] != declared:
                    raise FactError(f"`{w['command']}` walks hops the lesson does not declare, or in another order")
                w["focus"] = _focus(w["steps"])
                del w["counts"], w["stoppedAt"]
            rules = sorted({r for s in fails for r in re.findall(r"\bKN-[A-Z]+\d+\b", s["finding"])})
            if not rules:
                raise FactError(f"`{bad['command']}`: the broken hops name no rule")
            walks[f"{key}_{LESSON_RUNS[0]}"], walks[f"{key}_{LESSON_RUNS[1]}"] = ok, bad
            values.update(
                {
                    f"lessons.{key}.hops": len(declared),
                    f"lessons.{key}.holds": holds,
                    f"lessons.{key}.unchecked": unchecked,
                    f"lessons.{key}.broken": len(fails),
                    f"lessons.{key}.rules": ", ".join(rules),
                    f"lessons.{key}.holds_exit": ok["exit"],
                    f"lessons.{key}.broken_exit": bad["exit"],
                }
            )
        self._walks.update(walks)
        self._values.update(values)
        # The opening terminal: the bundles each lesson names, as the curriculum names them, each pair as one shell
        # brace line (`mechanism/rbac/{complete,broken}`). Three lines a lesson overflowed the terminal at four
        # lessons and cut its first lines under the title bar (G554); a pair in two directories is written out.
        self._recordings["lessons:examples"] = ["# examples: in curriculum.yaml, under tests/fixtures/"] + [
            line for lid in LESSON_WALKS.values() for line in (lid, *_paired(mech.examples(lessons[lid])))
        ]

    def _runtime(self) -> None:
        """The film (demos/film/): the commands on the recording in stage/runtime/, run again now. The group refuses to
        give them when they stop telling what the voice says: one program that was brought along, one connection that
        the policy denies and a password beside it, a program without a file, and what was not looked at."""

        def run(want: int, *args: str) -> str:
            r = subprocess.run(
                [sys.executable, "-m", "kube_noob", *args], cwd=RUNTIME, capture_output=True, text=True, check=False,
                timeout=600,
            )  # fmt: skip
            if r.returncode != want:
                raise FactError(f"`kube-noob {' '.join(args)}` exits {r.returncode}, not {want}: {r.stderr[:300]}")
            return r.stdout

        def told(text: str, *want: str) -> str:
            for w in want:
                if w not in text:
                    raise FactError(f"the runtime recording no longer gives {w!r}")
            return text

        files = ("-f", "shop.yaml", "-f", "pods.yaml")
        ways = {
            "investigate": ("posture", "investigate", "--events", "programs.log"),
            "packets": ("posture", "packets", "db.pcap", *files),
            "threads": ("posture", "threads", "node.txt", *files),
        }
        text = {k: run(1, *w, "--format", "text").splitlines() for k, w in ways.items()}
        raw = {k: run(1, *w, "--format", "json") for k, w in ways.items()}
        self._recordings["runtime:attack"] = (RUNTIME / "attack.txt").read_text(encoding="utf-8").splitlines()
        # What was written down, up to the questions it leaves open; how many lines were left out is said.
        held = text["investigate"]
        told("\n".join(held), "was written after the container began", "/memfd:cache")
        cut = next(i for i, x in enumerate(held) if x.lstrip().startswith("not answered"))
        self._recordings["runtime:programs"] = [
            f"$ kube-noob {' '.join(ways['investigate'])}", *(re.sub(r"(\d{4}-\d\d-\d\dT)", "", x) for x in held[:cut]),
            f"… and {sum('not answered' in x for x in held)} questions that this log cannot answer",
        ]  # fmt: skip
        held = text["threads"]
        first = next(i for i, x in enumerate(held) if x.startswith("HIGH"))
        told("\n".join(held), "a program runs from memory and from no file")
        self._recordings["runtime:memory"] = [
            f"$ kube-noob {' '.join(ways['threads'])}", held[0], "", *held[first : first + 3],
            "         " + "keep the pod for looking at and cut it off",
        ]  # fmt: skip
        if self._recordings["runtime:memory"][-1].strip() not in held[first + 4]:
            raise FactError("the advice for a program without a file reads otherwise now")
        said = (RUNTIME / "blocked" / "said.txt").read_text(encoding="utf-8").splitlines()
        self._recordings["runtime:blocked"] = [
            "$ kube-noob posture sensor --out programs.log --refuse shop",
            "",
            *(RUNTIME / "blocked" / "attack.txt").read_text(encoding="utf-8").splitlines(),
            "",
            told(said[0], "REFUSED", "/tmp/sysupdate"),  # noqa: S108
        ]
        found = json.loads(raw["packets"])["findings"]
        denied = next(x for x in found if "NetworkPolicies deny" in x["what"])
        secret = next(x for x in found if "password was sent in clear" in x["what"])
        self._runs["wire"] = {
            "kind": "wire", "command": f"kube-noob {' '.join(ways['packets'])}", "exit": 1,
            "from": denied["from"].removeprefix("pod "), "to": denied["to"].removeprefix("pod "),
            "policy": "redis-only-from-api", "denied": denied["what"], "secret": f"{secret['what']} ({secret['why']})",
        }  # fmt: skip
        told((RUNTIME / "shop.yaml").read_text(encoding="utf-8"), "redis-only-from-api")
        with tempfile.TemporaryDirectory() as tmp:
            args = ["vuln", "threat", "-f", "shop.yaml"]
            for k, body in raw.items():
                (Path(tmp) / f"{k}.json").write_text(body, encoding="utf-8")
                args += ["--evidence", f"{tmp}/{k}.json"]
            model = json.loads(run(1, *args, "--format", "json"))
        count = model["evidence"]["counts"]
        if not count["happened"] or not count["contradicted"] or not count["not looked at"]:
            raise FactError(f"the threat model says {count}, and the film tells of all three")
        order = ["happened", "contradicted", "not looked at", "shown", "watched", "a setting"]
        rows = [
            {"id": t["threat"], "of": t["element"]["ref"].replace("/shop/", "/"), "word": t["seen"]["word"],
             "title": t["title"]}
            for a in model["applications"] for t in a["threats"]
        ]  # fmt: skip
        self._runs["tally"] = {
            "kind": "tally",
            "command": "kube-noob vuln threat -f shop.yaml " + " ".join(f"--evidence {k}.json" for k in raw),
            "exit": 1,
            "rows": sorted(rows, key=lambda r: order.index(r["word"])),
            "counts": [[w, count[w]] for w in order if count[w]],
        }
        self._values.update(
            {
                "runtime.threats": len(rows),
                "runtime.happened": count["happened"],
                "runtime.contradicted": count["contradicted"],
                "runtime.unseen": count["not looked at"],
            }
        )

    def runtime(self, name: str) -> dict[str, Any]:
        """What one of the commands said of the recording of the film."""
        self._ensure("runtime")
        board: dict[str, Any] = json.loads(json.dumps(self._runs[name]))
        return board

    def _contain(self) -> None:
        """`posture contain` on the bundles the containment video shows, through the command itself.

        Nothing here is typed: every verdict, exit code, count, field and time a board draws is what the command
        returned on that bundle (`--format json`), and every objective's words are its title in `posture controls`;
        a board's one line of text is a line the command printed. The group refuses to render rather than mislead:
        each scene's caption tells one story (paths out proven through the pod, its node and its token; a contained
        pod made undetermined by the pod it may call; a contained pod made undetermined by what happened while it
        ran; a fix that closes some paths, leaves some open and only makes others undetermined), and if the command
        stops telling it, the caption would sit over a different one.
        """
        import shutil
        import tempfile

        root = PRODUCT / CONTAIN
        for name in ("stepup", "lateral", "runtime"):
            if not (root / name / "manifests.yaml").is_file():
                where = os.environ.get("KN_PRODUCT_ROOT", "")
                raise FactError(f"{root / name}/manifests.yaml not found (KN_PRODUCT_ROOT={where!r})")
        command = f"kube-noob {' '.join(CONTAIN_ARGS)}"
        controls = subprocess.run(
            [sys.executable, "-m", "kube_noob", "posture", "controls", "--format", "json"],
            cwd=PRODUCT,
            capture_output=True,
            text=True,
            check=False,
            timeout=600,
        )
        if controls.returncode != 0:
            raise FactError(
                f"`kube-noob posture controls` failed ({controls.returncode}): {controls.stderr.strip()[:300]}"
            )
        catalogue = json.loads(controls.stdout)
        titles = {c["id"]: c["title"] for c in catalogue["controls"] if c["family"] == "containment"}
        flags = {e["kind"]: e["flag"] for e in catalogue["evidence"]}
        boards: dict[str, dict[str, Any]] = {}

        # -- the step-up: privileged, the host's process namespace, escalation allowed, and a role that escalates
        text, rep = _contain_run(root / "stepup")
        (w,) = rep["workloads"]
        objectives = w["objectives"]
        if (
            rep["exitCode"] != 1
            or w["verdict"] != "not-contained"
            or any(objectives.get(rc) != "not-contained" for rc in ("RC-1", "RC-3", "RC-7"))
        ):
            raise FactError(
                f"{CONTAIN}/stepup no longer proves a step-up in the pod, through its token and to its node"
            )
        fields: dict[str, int] = {}
        for cut in w["ledger"]["cut"]:
            fields[cut["field"]] = fields.get(cut["field"], 0) + 1
            if cut["closes"] != sum(c["field"] == cut["field"] for c in w["ledger"]["cut"]):
                raise FactError(f"{CONTAIN}/stepup: the ledger's count for {cut['field']!r} is not its own lines")
        self._recordings["contain:pod"] = self._contain_pod(root / "stepup" / "manifests.yaml")
        lanes = _lanes(w, titles)
        boards["stepup"] = {
            "command": command,
            "workload": w["workload"],
            "verdict": w["verdict"],
            "exit": rep["exitCode"],
            "lanes": lanes,
            "line": "",
        }
        self._values.update(
            {
                "contain.stepup_exit": rep["exitCode"],
                "contain.stepup_paths": len(w["ledger"]["cut"]),
                "contain.stepup_fields": len(fields),
            }
        )

        # -- lateral movement: web is contained on its own, and may call db, which is not
        text, rep = _contain_run(root / "lateral")
        by = {x["workload"]: x for x in rep["workloads"]}
        web, db = by.get("Deployment/shop/web"), by.get("Deployment/shop/db")
        if (
            rep["exitCode"] != 1
            or not web
            or not db
            or db["verdict"] != "not-contained"
            or web["verdict"] != "undetermined"
            or [rc for rc, state in web["objectives"].items() if state != "contained"] != ["RC-4"]
            or not any(a.endswith("Deployment/shop/db") for a in web["ledger"]["accept"])
        ):
            raise FactError(
                f"{CONTAIN}/lateral: web is no longer undetermined only because it may call db, which is not contained"
            )
        edge = next(
            (
                m.group(1)
                for r in web["reasons"]
                if (m := re.search(r"peer:Deployment/shop/db, which is not contained \(([^)]+)\)", r))
            ),
            None,
        )
        vouch = next((ln for ln in text if ln.strip().startswith("accept in the profile") and "shop/db" in ln), None)
        if not edge or not vouch:
            raise FactError(
                f"{CONTAIN}/lateral: the command no longer says how web reaches db, or which pod to vouch for"
            )
        boards["lateral"] = {
            "command": command,
            "verdict": rep["verdict"],
            "exit": rep["exitCode"],
            "edge": edge,
            "vouch": vouch.strip(),
            "from": {"workload": web["workload"], "verdict": web["verdict"], "objectives": _objectives(web, titles)},
            "to": {
                "workload": db["workload"],
                "verdict": db["verdict"],
                "objectives": _objectives(db, titles),
                "fields": list(dict.fromkeys(short_field(c["field"]) for c in db["ledger"]["cut"])),
            },
        }
        self._values.update({"contain.lateral_exit": rep["exitCode"]})

        # -- runtime evidence: the same contained pod, and what happened while it ran
        _, before = _contain_run(root / "runtime")
        text, rep = _contain_run(root / "runtime", *CONTAIN_EVIDENCE)
        (w,) = rep["workloads"]
        taken = [r for r in w["reasons"] if any(t in r for t in CONTAIN_TAKEN)]
        files = rep["evidence"]["files"]
        if before["exitCode"] != 0 or before["verdict"] != "contained":
            raise FactError(f"{CONTAIN}/runtime is not contained on its own, so no evidence would take anything away")
        chains = rep["runtime"]["chains"]
        if (
            rep["exitCode"] != 1
            or rep["verdict"] != "not-contained"
            or w["verdict"] != "not-contained"
            or w["objectives"].get("RC-2") != "not-contained"
            or len(taken) != len(CONTAIN_TAKEN)
            or not all(any(t in r for r in taken) for t in CONTAIN_TAKEN)
            or rep["evidence"]["unrecognised"]
            or sorted(f["kind"] for f in files) != ["audit-log", "audit-policy", "cloud-events", "sensor-events"]
            or len(chains) != 1
            or not chains[0]["ordered"]
            or chains[0].get("proven") is not True
            or chains[0]["sequence"] != ["entered", "token away", "cloud"]
            or [s["step"] for s in chains[0]["steps"]] != ["entered", "entered", "token away", "cloud"]
        ):
            raise FactError(
                f"{CONTAIN}/runtime/evidence no longer makes the pod not contained (exit 1) by an exec, a token used "
                "elsewhere, a Falco alert and a CloudTrail exchange, each file read by its own reader, in one proven "
                "attack sequence"
            )
        found = {
            "audit-log": rep["runtime"]["events"],
            "sensor-events": len(rep["sensors"]["alerts"]),
            "cloud-events": len(rep["cloud"]["exchanges"]),
        }
        unit = {"audit-log": "event(s)", "sensor-events": "alert(s)", "cloud-events": "token exchange(s)"}
        verdicts = {
            "before": {"verdict": before["verdict"], "exit": before["exitCode"]},
            "after": {"verdict": rep["verdict"], "exit": rep["exitCode"]},
        }
        boards["files"] = {
            "command": f"{command} {' '.join(CONTAIN_EVIDENCE[:2])} …",
            "exit": rep["exitCode"],
            **verdicts,
            "files": [
                {
                    "path": f["path"],
                    "kind": f["kind"],
                    "flag": flags[f["kind"]],
                    "found": f"{found[f['kind']]} {unit[f['kind']]}" if f["kind"] in found else "read",
                }
                for f in files
            ],
            "note": rep["evidence"]["note"],
        }
        (chain,) = chains
        boards["sequence"] = {
            "command": f"{command} {' '.join(CONTAIN_EVIDENCE[:2])} …",
            "exit": rep["exitCode"],
            **verdicts,
            "pod": chain["pod"],
            "sequence": chain["sequence"],
            "steps": [
                {"step": s["step"], "time": re.search(r"T(\d\d:\d\d:\d\d)", s["at"]).group(1), "what": s["what"]}  # type: ignore[union-attr]
                for s in chain["steps"]
            ],
            "taken": [o for o in _objectives(w, titles) if o["state"] != "contained"],
            "note": rep["runtime"]["note"],
        }
        self._values.update(
            {
                "contain.runtime_clean_exit": before["exitCode"],
                "contain.runtime_exit": rep["exitCode"],
                "contain.evidence_files": len(files),
                "contain.taken": len(taken),
            }
        )

        # -- --fix: written to a file beside a copy of the step-up bundle, and read again with the same profile
        runs = []
        for _ in range(2):  # text and JSON each write their own file; neither may overwrite
            with tempfile.TemporaryDirectory(prefix="kn-contain-fix-") as tmp:
                for name in ("manifests.yaml", "profile.yaml"):
                    shutil.copyfile(root / "stepup" / name, Path(tmp) / name)
                runs.append(_contain_run(Path(tmp), "--fix", "fixed.yaml"))
        (text, _), (_, rep) = runs
        fix = rep.get("remediation") or {}
        (w,) = fix.get("workloads") or [{}]
        if not (w.get("closed") and w.get("stillOpen") and w.get("nowUndetermined")):
            raise FactError(
                f"`--fix` on {CONTAIN}/stepup no longer closes some paths, leaves some open and only makes others "
                "undetermined"
            )
        moved = {k: [_way(p) for p in w[k]] for k in ("closed", "stillOpen", "nowUndetermined", "newlyOpen")}
        if {p for ps in moved.values() for p in ps} - {ln["way"] for ln in lanes}:
            raise FactError(f"`--fix` on {CONTAIN}/stepup moves a path out of no lane the step-up board draws")
        after = []
        for ln in lanes:
            n = {k: v.count(ln["way"]) for k, v in moved.items()}
            still = n["stillOpen"] + n["newlyOpen"]
            # the words the command prints for where a path went: "5 closed, 2 still open, 16 now undetermined"
            mark = "still open" if still else "now undetermined" if n["nowUndetermined"] else "closed"
            after.append(
                {
                    **ln,
                    "was": ln["open"],
                    "wasState": ln["state"],
                    "mark": mark,
                    "state": "not-contained" if still else "undetermined" if n["nowUndetermined"] else "contained",
                    "closed": n["closed"],
                    "open": still,
                    "undetermined": n["nowUndetermined"],
                }
            )
        line = next((ln for ln in text if ln.startswith(f"  '{w['workload']}': ") and " closed, " in ln), None)
        if line is None or not all(f" {lane['mark']}" in line for lane in after):
            raise FactError(f"`--fix` on {CONTAIN}/stepup no longer prints what it closed for {w['workload']}")
        boards["fix"] = {
            "command": f"{command} --fix fixed.yaml",
            "workload": w["workload"],
            "verdict": fix["after"]["verdict"],
            "exit": fix["after"]["exitCode"],
            "lanes": after,
            "line": line.strip(),
        }
        if rep["exitCode"] != fix["after"]["exitCode"]:
            raise FactError(f"`--fix` on {CONTAIN}/stepup exits {rep['exitCode']} and reads the fix as {fix['after']}")
        for name, board in boards.items():
            board["kind"] = CONTAIN_BOARDS[name]
        self._boards = boards
        self._values.update(
            {
                "contain.fix_exit": rep["exitCode"],
                "contain.fix_closed": len(w["closed"]),
                "contain.fix_open": len(w["stillOpen"]),
                "contain.fix_undetermined": len(w["nowUndetermined"]),
            }
        )

    @staticmethod
    def _contain_pod(path: Path) -> list[str]:
        """The step-up bundle's own lines that make the step-up: each object that carries one, and its lines."""
        import yaml

        keys = ("hostPID:", "privileged:", "allowPrivilegeEscalation:", "resources:", "verbs:")
        out = [f"# {CONTAIN}/stepup/manifests.yaml"]
        text = path.read_text(encoding="utf-8")
        docs = [d for d in yaml.safe_load_all(text) if isinstance(d, dict)]
        for doc, chunk in zip(docs, [c for c in re.split(r"(?m)^---\n", text) if "kind:" in c], strict=True):
            lines = [ln.strip() for ln in chunk.splitlines() if ln.strip().startswith(keys)]
            if lines:
                out.append(f"{doc['kind']} {doc['metadata'].get('namespace')}/{doc['metadata']['name']}")
                out += [f"  {ln}" for ln in lines]
        if not any("privileged: true" in ln for ln in out) or not any("escalate" in ln for ln in out):
            raise FactError(f"{path} no longer holds the privileged container and the escalating role it is shown for")
        return out

    def _protocol(self) -> None:
        text = _cli("demo", "protocol")
        m = re.search(r"score (\d+(?:\.\d+)?)/100", text)
        n = re.search(r"\((\d+)-step protocol\)", text)
        if not m or not n:
            raise FactError(f"unexpected `kube-noob demo protocol` output: {text[:300]!r}")
        self._values["protocol.score"] = _num(float(m.group(1)))
        self._values["protocol.steps"] = int(n.group(1))

    def _sidecar(self) -> None:
        if not self.sidecar:
            raise FactError(
                "the sidecar facts come from the transcript scripts/demo_sidecar_kind.sh records in CI (artifact "
                "sidecar-transcript-4.22): pass --sidecar <file> or set KN_SIDECAR_TRANSCRIPT"
            )
        steps = parse_transcript(self.sidecar.read_text(encoding="utf-8"))
        text = "\n".join(line for s in steps for line in s["output"])
        conn = re.search(r"connected to kube_noob_mcp (\S+) at \S+: (\d+) tools", text)
        mem = re.search(r"current \d+ MiB; peak (\d+) MiB; limit (\d+) MiB", text)
        if not conn or not mem:
            raise FactError(
                f"{self.sidecar}: no 'connected to kube_noob_mcp' or memory line; is it a sidecar transcript?"
            )
        if "port 8080: closed" not in text:
            raise FactError(f"{self.sidecar}: the pod port is not shown closed; the video shows only a passing run")
        limit = _manifest_limit_mib()
        if int(mem.group(2)) != limit:
            raise FactError(
                f"{self.sidecar}: the kube-noob container's memory limit is {mem.group(2)} MiB there, {limit} MiB in "
                f"{SIDECAR_MANIFEST}; record the transcript again (scripts/demo_sidecar_kind.sh)"
            )
        self._values.update(
            {
                "sidecar.version": conn.group(1),
                "sidecar.tools": int(conn.group(2)),
                "sidecar.peak": int(mem.group(1)),
                "sidecar.limit": int(mem.group(2)),
            }
        )
        client = next(s for s in steps if "sidecar_client.py" in s["command"])
        port = next(s for s in steps if "port 8080" in s["caption"])
        self._recordings["sidecar:client"] = (
            [f"$ {client['command']}"]
            + [line for line in client["output"] if not line.startswith("cited:")]
            + [f"# {port['caption']}"]
            + port["output"]
        )

    def _ensure(self, name: str) -> None:
        group = re.split(r"[.:]", name, maxsplit=1)[0]
        if group not in self._groups:
            raise FactError(f"unknown fact {name!r}; see demos/video/facts.py")
        fn = self._groups[group]
        if fn.__name__ not in self._done:
            fn()
            self._done.add(fn.__name__)

    # ---------------------------------------------------------------- use

    def get(self, name: str) -> Any:
        self._ensure(name)
        if name not in self._values:
            raise FactError(f"unknown fact {name!r}; see demos/video/facts.py")
        return self._values[name]

    def payoff(self) -> dict[str, Any]:
        """The payoff scene: the example's YAML, its findings on their lines, the fix as a diff, and both scores."""
        self._ensure("audit")
        return json.loads(json.dumps(self._payoff))

    def walk(self, name: str) -> dict[str, Any]:
        """One hops scene: `learn mechanism` on one of WALKS or of the lessons video's walks (LESSON_WALKS), every
        declared hop with its mark and short title, and the exit code."""
        lesson_walks = {f"{k}_{r}" for k in LESSON_WALKS for r in LESSON_RUNS}
        if name not in WALKS and name not in lesson_walks:
            raise FactError(f"unknown walk {name!r}; see WALKS and LESSON_WALKS in demos/video/facts.py")
        self._ensure("walk" if name in WALKS else "lessons")
        return json.loads(json.dumps(self._walks[name]))

    def contain(self, name: str) -> dict[str, Any]:
        """One containment board (G535): what `posture contain --format json` returned on the bundle it names, as the
        scene of kind CONTAIN_BOARDS[name] draws it."""
        if name not in CONTAIN_BOARDS:
            raise FactError(f"unknown containment board {name!r}; see CONTAIN_BOARDS in demos/video/facts.py")
        self._ensure("contain")
        board: dict[str, Any] = json.loads(json.dumps(self._boards[name]))
        return board

    def recording(self, name: str) -> list[str]:
        self._ensure(name)
        if name not in self._recordings:
            raise FactError(f"unknown recording @{name}; see demos/video/facts.py")
        return list(self._recordings[name])

    def fill(self, text: str) -> str:
        def sub(m: re.Match[str]) -> str:
            value = self.get(m.group(1))
            return words(value) if m.group(2) else str(value)

        return PLACEHOLDER.sub(sub, text)

    def lines(self, lines: list[str]) -> list[str]:
        """Terminal lines: "@name" becomes that recording, every other line is filled."""
        out: list[str] = []
        for line in lines:
            m = RECORDING.match(line)
            out.extend(self.recording(m.group(1)) if m else [self.fill(line)])
        return out

    def all(self) -> dict[str, Any]:
        for name in ("version", "audit", "protocol", "cli", *(["sidecar"] if self.sidecar else [])):
            self._ensure(name)
        return {**self._values, "recordings": self._recordings}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", nargs="?", choices=["fill"])
    ap.add_argument("file", nargs="?", type=Path)
    ap.add_argument("--sidecar", type=Path)
    a = ap.parse_args(argv)
    facts = Facts(a.sidecar)
    try:
        if a.cmd == "fill":
            if not a.file:
                ap.error("fill needs a file")
            print(facts.fill(a.file.read_text(encoding="utf-8")), end="")
        else:
            print(json.dumps(facts.all(), indent=2, ensure_ascii=False))
    except FactError as e:
        print(f"facts: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
