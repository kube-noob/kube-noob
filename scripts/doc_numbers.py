#!/usr/bin/env python3
"""Generate the measured numbers the documents quote, from the code that produces them.

Four of these were wrong at once on 2026-11-05, all of them the same defect `docs/compliance.md` had before
`scripts/compliance_doc.py` (G206): a number somebody typed, beside code that moved. `docs/limits.md` published
"47 generated / 31 not generated" for Kubernetes and "54 / 24" for OpenShift -- both pairs summing to 78, the rule
count this project retired, because the generated column was updated and the other was not. `docs/use-cases.md`
sold the compact report as "105 findings over 19 rules ... 118 631 to 54 694 bytes" when it was 115 over 21 and
141 349 to 69 936.

It happened again on 2026-11-06, in the one file that measures the whole product: `docs/roadmap.md` said "91
rules" and "28 of NIST SP 800-53 Rev. 5's controls" the day the catalogue reached 92 and the thirtieth control
got a rule, and its "105 commands" matched no counting method at all. Those sentences are generated now too.

Four regions are rewritten and nothing else:

- the platform table in `docs/limits.md`, from `kube_noob.generate.policies.generate` for each platform the table
  lists, with its own `policy generate` header as the authority a reader can reproduce;
- the compaction sentence in `docs/use-cases.md`, from an actual audit of `examples/` and an actual compaction of
  that report;
- the "Measured <date>, not estimated" sentence in `docs/roadmap.md`, from the files and registries themselves;
- the control sentence under that file's "honest ceiling" heading, from `kube_noob.audit.controls`.

Every measurement is deterministic: fixed inputs, same bytes every run, which is what makes `--check` meaningful
rather than flaky. What each number counts, so a reader can reproduce it and a later change cannot quietly
redefine it:

- lines and modules: every `*.py` under `src/kube_noob` and under `tests`, counted as lines of text;
- rules: `audit.engine.list_rules`, the catalogue the audit actually runs;
- MCP tools: `Toolkit(load_settings()).specs()`, the same call `docs/website-updates.md` publishes;
- commands: every subcommand node in the CLI parser, at any depth (`posture` and `posture scan` are two), which
  is the only definition that does not change with how deeply a command is nested;
- chart templates: `*.yaml` under the chart's `templates/`;
- controls: the NIST controls at least one rule names (`RULE_CONTROLS`), out of the titled catalogue.

    python scripts/doc_numbers.py --check    # exit 1 when a document is stale
    python scripts/doc_numbers.py            # rewrite the two regions
"""

from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
LIMITS = ROOT / "docs" / "limits.md"
USE_CASES = ROOT / "docs" / "use-cases.md"
ROADMAP = ROOT / "docs" / "roadmap.md"

#: The platforms the limits table reports, with the version each row is measured at. A row is only honest with its
#: version, because a rule can generate on one minor and not another.
PLATFORMS: tuple[tuple[str, str, str | None], ...] = (
    ("kubernetes", "kubernetes", "1.35"),
    ("openshift 4.20", "openshift", "4.20"),
)

_TABLE = re.compile(
    r"^\| Platform \| Rules generated \| Not generated \|\n\|[ -|]+\|\n(?:\| [^|]+ \| \d+ \| \d+ \|\n)+", re.M
)
#: The measurements behind `posture contain`'s budgets (G524), from `bench/contain.json`, which
#: `scripts/bench_contain.py run --record` writes. Machine-bound, so recorded rather than measured here: this script
#: renders the record and holds the sentences that quote it to it, and never runs the benchmark.
BENCH = ROOT / "bench" / "contain.json"
_BENCH_TABLE = re.compile(r"<!-- bench:contain -->\n.*?<!-- /bench:contain -->", re.S)
_COMPACTION = re.compile(
    r"that is \d[\d   ]* findings over \d+ rules, and the JSON goes from [\d   ]+ to\n"
    r"[\d   ]+ bytes"
)

#: The roadmap's two measured sentences. The date is kept as written -- it says when somebody last looked at the
#: file, which is not something this script can measure -- and only the figures are rewritten. This file groups
#: thousands with a comma, unlike the two above, so it keeps its own convention rather than being normalised. The
#: two line counts are rounded to the nearest thousand deliberately: reported exactly, every commit that adds a
#: test would make the committed document stale and fail `--check`, which trains people to ignore the gate.
_MEASURED = re.compile(
    r"(The engine is\s+about )[\d,]+( lines across )\d+( modules with about )[\d,]+"
    r"( lines of tests \(both to the nearest thousand, because a[\s\S]{0,120}?and exactly )\d+"
    r"( rules,\s+)\d+( MCP tools,\s+)\d+( commands and )\d+( chart templates\.)"
)
_CEILING = re.compile(r"(kube-noob names )\d+( of NIST SP 800-53 Rev\. 5's controls across its )\d+( rules)")
_CEILING_EVIDENCE = re.compile(r"(bearing on these )\d+( controls)")


@dataclass(frozen=True)
class Row:
    label: str
    platform: str
    version: str | None
    generated: int
    not_generated: int


@dataclass(frozen=True)
class Measured:
    engine_lines: int
    modules: int
    test_lines: int
    rules: int
    mcp_tools: int
    commands: int
    chart_templates: int
    controls: int


@dataclass(frozen=True)
class Compaction:
    findings: int
    rules: int
    flat_bytes: int
    compact_bytes: int


def thousands(n: int) -> str:
    """A thin space between groups, as the documents already write these numbers (118 631, not 118,631)."""
    return f"{n:,}".replace(",", " ")


def policy_rows() -> list[Row]:
    from kube_noob.generate import policies

    rows = []
    for label, platform, version in PLATFORMS:
        g = policies.generate(platform=platform, platform_version=version, engines=policies.ENGINES, mode="audit")
        generated = {str(r["ruleId"]) for r in g.generated}
        # A rule generated for one engine and skipped for another (KN-S037: no Kyverno policy, G272) is a
        # generated rule; counting it in both columns made the two sum to more rules than exist.
        skipped = {str(r["ruleId"]) for r in g.skipped} - generated
        rows.append(Row(label, platform, version, len(generated), len(skipped)))
    return rows


def compaction() -> Compaction:
    """Run the command the document prints, both ways, and measure what it writes.

    Through the CLI rather than through `Toolkit.audit` in process, because the sentence is about the bytes
    `kube-noob --format json audit -f examples/ --compact` produces, and the CLI adds keys of its own (it reports
    `unreadable` on the file path). Reconstructing the shape in here gave a number 20 bytes off the command's, and
    a measurement a reader cannot reproduce from the paragraph above it is not worth printing.
    """
    import json
    import subprocess

    def run(*extra: str) -> bytes:
        cmd = [sys.executable, "-m", "kube_noob", "--format", "json", "audit", "-f", "examples/", *extra]
        out = subprocess.run(cmd, capture_output=True, cwd=ROOT, check=False)
        if not out.stdout:
            raise SystemExit(f"{' '.join(cmd)} wrote nothing: {out.stderr.decode()[:400]}")
        return out.stdout

    flat_bytes = run()
    compact_bytes = run("--compact")
    flat = json.loads(flat_bytes)
    return Compaction(
        findings=len(flat["findings"]),
        rules=len({str(f["ruleId"]) for f in flat["findings"]}),
        flat_bytes=len(flat_bytes),
        compact_bytes=len(compact_bytes),
    )


def _k(n: int) -> str:
    """To the nearest thousand, with the file's comma grouping: 59,573 -> "60,000"."""
    return f"{round(n, -3):,}"


def _lines(paths: list[Path]) -> int:
    return sum(len(p.read_text(encoding="utf-8").splitlines()) for p in paths)


def _command_nodes() -> int:
    """Every subcommand node in the CLI parser, at any depth.

    Built from the parser rather than from the help text, so a command that is added without a help string is
    still counted, and `posture` and `posture scan` count as two -- a reader can reproduce it with this function
    and nothing else.
    """
    import argparse as ap

    from kube_noob.cli import build_parser

    def walk(parser: ap.ArgumentParser) -> int:
        total = 0
        for action in parser._actions:
            if isinstance(action, ap._SubParsersAction):
                for sub in action.choices.values():
                    total += 1 + walk(sub)
        return total

    return walk(build_parser())


def measured() -> Measured:
    from kube_noob.audit.controls import RULE_CONTROLS
    from kube_noob.audit.engine import list_rules
    from kube_noob.config import load_settings
    from kube_noob.toolkit import Toolkit

    src = sorted((ROOT / "src" / "kube_noob").rglob("*.py"))
    tests = sorted((ROOT / "tests").rglob("*.py"))
    return Measured(
        engine_lines=_lines(src),
        modules=len(src),
        test_lines=_lines(tests),
        rules=len(list_rules()),
        mcp_tools=len(Toolkit(load_settings()).specs()),
        commands=_command_nodes(),
        chart_templates=len(sorted((ROOT / "deploy" / "helm" / "kube-noob" / "templates").glob("*.yaml"))),
        controls=len({c for cs in RULE_CONTROLS.values() for c in cs}),
    )


#: Countable claims somebody TYPED, each paired with the thing that measures it. These are not generated prose:
#: the sentence is the author's, and only the number in it is this script's. Written out because every one of
#: them is a claim a reader can check, which makes a stale one a defect rather than a cosmetic slip -- "the same
#: 92 rules" sat in a published document while the code had 93, which is how this table came to exist.
#:
#: Each entry: the file, a pattern whose group 1 is the number, what measures it, and why the claim matters. A
#: pattern that does not match EXACTLY once is itself a failure: a sentence somebody reworded has stopped being
#: guarded, and silently passing would be worse than the stale number.
GUARDS: tuple[tuple[Path, str, str, str], ...] = (
    (ROOT / "README.md", r"Also: (\d+) rules with strict schemas", "rules", "the headline rule count"),
    (ROOT / "README.md", r"schemas and (\d+) red-team scenarios", "scenarios", "the red-team scenarios"),
    (ROOT / "README.md", r"scenarios; (\d+) offline playbooks", "playbooks", "the debug playbooks"),
    (ROOT / "README.md", r"policies; (\d+) tracks, \d+ lessons", "tracks", "the curriculum's tracks"),
    (ROOT / "README.md", r"policies; \d+ tracks, (\d+) lessons", "lessons", "the curriculum's lessons"),
    (
        ROOT / "docs" / "use-cases.md",
        r"audit -f serving/            # the same (\d+) rules",
        "rules",
        "the rule count the CRD-reach example quotes",
    ),
    (
        ROOT / "docs" / "learning.md",
        r"The curriculum has (\d+) tracks",
        "tracks",
        "the curriculum's tracks",
    ),
    (ROOT / "docs" / "learning.md", r"tracks \([^)]*\), with (\d+) lessons", "lessons", "its lessons"),
    (ROOT / "docs" / "learning.md", r"with \d+ lessons, (\d+) graded", "graded", "its graded exercises"),
    (
        ROOT / "docs" / "architecture.md",
        r"\((\d+) findings per analyser, \d+ in all",
        "per_analyser",
        "the must-gather per-analyser cap",
    ),
    (
        ROOT / "docs" / "architecture.md",
        r"\(\d+ findings per analyser, (\d+) in all",
        "findings_cap",
        "the must-gather total cap",
    ),
    (
        ROOT / "docs" / "architecture.md",
        r"in all, (\d+) event reasons\)",
        "event_reasons",
        "the must-gather event-reason cap",
    ),
    (
        ROOT / "docs" / "compliance.md",
        r"(\d+) of the \d+ controls kube-noob maps are cited",
        "controls_cited",
        "the controls an indicator cites",
    ),
    (
        ROOT / "docs" / "compliance.md",
        r"\d+ of the (\d+) controls kube-noob maps are cited",
        "controls",
        "the controls kube-noob maps",
    ),
    (
        ROOT / "docs" / "compliance.md",
        r"and (\d+) of the \d+ indicators have no kube-noob rule",
        "indicators_bare",
        "the indicators with no rule behind them",
    ),
    (
        ROOT / "docs" / "compliance.md",
        r"and \d+ of the (\d+) indicators have no kube-noob rule",
        "indicators",
        "the KSI indicators",
    ),
    (
        ROOT / "docs" / "use-cases.md",
        r"backups at all. (\d+) of the \d+ indicators have no kube-noob rule",
        "indicators_bare",
        "the indicators with no rule behind them",
    ),
    (
        ROOT / "docs" / "use-cases.md",
        r"backups at all. \d+ of the (\d+) indicators have no kube-noob rule",
        "indicators",
        "the KSI indicators",
    ),
    (
        ROOT / "docs" / "compliance.md",
        r"Of its (\d+) checks, a kube-noob rule judges",
        "stig_rules",
        "the rules in the pinned Kubernetes STIG",
    ),
    (
        ROOT / "docs" / "compliance.md",
        r"a kube-noob rule judges (\d+) in full",
        "stig_covered",
        "the STIG rules a kube-noob rule covers",
    ),
    (
        ROOT / "docs" / "compliance.md",
        r"in full and (\d+) in part;",
        "stig_partly",
        "the STIG rules a kube-noob rule covers in part",
    ),
    (
        ROOT / "docs" / "compliance.md",
        r"(\d+) read a node's files, its kubelet",
        "stig_not_determinable",
        "the STIG rules no manifest can decide",
    ),
    (
        ROOT / "docs" / "compliance.md",
        r"and (\d+) could be decided from a manifest and have no rule yet",
        "stig_not_covered",
        "the STIG rules in the backlog",
    ),
    (
        ROOT / "docs" / "compliance.md",
        r"have no rule yet, (\d+) of those CAT I",
        "stig_not_covered_cat1",
        "the CAT I STIG rules in the backlog",
    ),
    # `posture contain`'s own budgets (G524), from `kube_noob.containment.budget`, quoted with thousands separators.
    (
        LIMITS,
        r"`posture contain` reads at most \*\*([\d,]+) objects\*\* by default",
        "contain_objects",
        "contain's default",
    ),
    (
        LIMITS,
        r"`--max-objects` sets anything from 1 to \*\*([\d,]+)\*\*",
        "contain_ceiling",
        "contain's object ceiling",
    ),
    (LIMITS, r"\| objects \(every item of every list\) \| ([\d,]+) \|", "contain_objects", "contain's default (table)"),
    (
        LIMITS,
        r"\| objects \(every item of every list\) \| [\d,]+ \| `--max-objects N` \| ([\d,]+) \|",
        "contain_ceiling",
        "contain's ceiling (table)",
    ),
    (
        LIMITS,
        r"\| YAML nodes \(anchors and aliases expanded\) \| ([\d,]+) per object",
        "contain_nodes",
        "contain's nodes per object",
    ),
    (LIMITS, r"\| `--max-objects` \| ([\d,]+) \|\n\| bytes", "contain_node_ceiling", "contain's node ceiling"),
    (LIMITS, r"\| seconds \| ([\d,]+) \|", "contain_seconds", "contain's default time budget"),
    (
        LIMITS,
        r"\| seconds \| [\d,]+ \| `--time-budget SECONDS` \| ([\d,]+) \|",
        "contain_seconds_ceiling",
        "contain's time ceiling",
    ),
    (LIMITS, r"\| seconds, with `--fix` \| ([\d,]+) \|", "contain_fix_seconds", "contain's --fix time budget (table)"),
    # What the benchmark recorded (bench/contain.json), as the prose under the table quotes it (rt30 L4).
    (LIMITS, r"2 GB:\n([\d,]+) objects, in", "contain_objects", "contain's default, as measured"),
    (LIMITS, r"objects, in ([\d,]+) seconds and [\d,]+ MB\. 10,000", "bench_default_seconds", "the default's time"),
    (LIMITS, r"objects, in [\d,]+ seconds and ([\d,]+) MB\. 10,000", "bench_default_rss", "the default's memory"),
    (LIMITS, r"MB\. 10,000 took ([\d,]+) seconds", "bench_10k_seconds", "10,000 objects' time"),
    (LIMITS, r"its own byte budget it took ([\d,]+) seconds and", "bench_20k_seconds", "20,000 objects' time"),
    (LIMITS, r"seconds and\n([\d,]+) MB\. With `--fix`", "bench_20k_rss", "20,000 objects' memory"),
    # contain's own byte budget (G528).
    (LIMITS, r"\| bytes of manifest text, every file together \| ([\d,]+) \|", "contain_bytes", "contain's bytes"),
    (LIMITS, r"\| `--max-bytes N` \| ([\d,]+) \|", "contain_bytes_ceiling", "contain's byte ceiling (table)"),
    (LIMITS, r"allows ([\d,]+) bytes an object", "contain_bytes_per_object", "contain's bytes per object"),
    (
        ROOT / "docs" / "runtime-security.md",
        r"([\d,]+) bytes of manifest text \(`--max-bytes`",
        "contain_bytes",
        "contain's bytes in the runtime guide",
    ),
    (
        ROOT / "docs" / "runtime-security.md",
        r"bytes of manifest text \(`--max-bytes` up to ([\d,]+);",
        "contain_bytes_ceiling",
        "contain's byte ceiling in the runtime guide",
    ),
    (LIMITS, r"5,000 objects took ([\d,]+) seconds: remediation", "bench_fix_seconds", "the default's time with --fix"),
    (
        ROOT / "docs" / "runtime-security.md",
        r"up to [\d,]+; ([\d,]+) with `--fix`, which re-reads",
        "contain_fix_seconds",
        "contain's --fix time budget in the runtime guide",
    ),
    (
        ROOT / "docs" / "runtime-security.md",
        r"every other command reads: ([\d,]+) objects by",
        "contain_objects",
        "contain's default in the runtime guide",
    ),
    (
        ROOT / "docs" / "runtime-security.md",
        r"`--max-objects` up to ([\d,]+)\)",
        "contain_ceiling",
        "contain's ceiling in the runtime guide",
    ),
    (
        ROOT / "docs" / "runtime-security.md",
        r"16,000,000\), and ([\d,]+) seconds \(`--time-budget`",
        "contain_seconds",
        "contain's time budget in the runtime guide",
    ),
)


def counted() -> dict[str, int]:
    """Every number GUARDS asserts, measured from the code and the data rather than from another document."""
    import yaml

    from kube_noob.audit.controls import TITLES
    from kube_noob.audit.fedramp import BY_CONTROL, INDICATORS, indicator_rules

    # The red team's scenarios, not the demo's: both modules name a tuple SCENARIOS, and this measured the demos, which
    # happened to number nine as well until a tenth demo turned "9 red-team scenarios" into a wrong 10 (G274).
    from kube_noob.audit.redteam import SCENARIOS
    from kube_noob.audit.rules import RULES
    from kube_noob.containment import budget
    from kube_noob.debug.playbooks import PLAYBOOKS
    from kube_noob.mustgather import analyse

    tracks = yaml.safe_load((ROOT / "src" / "kube_noob" / "data" / "curriculum.yaml").read_text())["tracks"]
    # The STIG crosswalk's counts come from its two data files, the ones scripts/stig_crosswalk.py validates and
    # renders docs/stig.md from, so the sentence in the compliance document cannot say something the page does not.
    stig_dir = ROOT / "src" / "kube_noob" / "data" / "stig"
    stig_rules = yaml.safe_load((stig_dir / "kubernetes-stig.yaml").read_text(encoding="utf-8"))["rules"]
    stig_rows = yaml.safe_load((stig_dir / "crosswalk.yaml").read_text(encoding="utf-8"))["rows"]
    stig_status = [stig_rows[r["id"]]["status"] for r in stig_rules]
    stig_cat1 = [stig_rows[r["id"]]["status"] for r in stig_rules if r["severity"] == "high"]
    # "Bare" is asked of the same function the crosswalk itself asks, `indicator_rules`, rather than worked out
    # here. The hand-rolled intersection looked right and answered 46 of 46: an indicator cites its controls in
    # lower case (`at-2`) and kube-noob names them in upper (`AT-2`), so it never matched, and the number it
    # produced -- every indicator unevidenced -- is one nobody would have questioned in a sentence of prose.
    return {
        "rules": len(RULES),
        "controls": len(TITLES),
        "controls_cited": sum(1 for cited in BY_CONTROL.values() if cited),
        "indicators": len(INDICATORS),
        "indicators_bare": sum(1 for i in INDICATORS if not indicator_rules(i)),
        "scenarios": len(SCENARIOS),
        "playbooks": len(PLAYBOOKS),
        "tracks": len(tracks),
        "lessons": sum(len(t["lessons"]) for t in tracks),
        "graded": sum(len(t.get("exercises") or []) for t in tracks),
        "per_analyser": analyse.MAX_PER_ANALYSER,
        "findings_cap": analyse.MAX_FINDINGS,
        "event_reasons": analyse.MAX_EVENT_REASONS,
        "stig_rules": len(stig_rules),
        "stig_covered": stig_status.count("covered"),
        "stig_partly": stig_status.count("partly"),
        "stig_not_determinable": stig_status.count("not determinable from manifests"),
        "stig_not_covered": stig_status.count("not covered"),
        "stig_not_covered_cat1": stig_cat1.count("not covered"),
        "contain_objects": budget.DEFAULT_MAX_OBJECTS,
        "contain_ceiling": budget.MAX_OBJECTS_CEILING,
        "contain_nodes": budget.NODES_PER_OBJECT,
        "contain_node_ceiling": budget.MAX_OBJECTS_CEILING * budget.NODES_PER_OBJECT,
        "contain_seconds": budget.DEFAULT_TIME_BUDGET,
        "contain_seconds_ceiling": budget.TIME_BUDGET_CEILING,
        "contain_fix_seconds": round(budget.default_seconds(fixing=True)),
        "bench_default_seconds": _whole(_bench("realistic", budget.DEFAULT_MAX_OBJECTS)["secondsMedian"]),
        "bench_default_rss": _bench("realistic", budget.DEFAULT_MAX_OBJECTS)["rssMedianMB"],
        "bench_10k_seconds": _whole(_bench("realistic", 10_000)["secondsMedian"]),
        "bench_20k_seconds": _whole(_bench("realistic", 20_000)["secondsMedian"]),
        "bench_20k_rss": _bench("realistic", 20_000)["rssMedianMB"],
        "contain_bytes": budget.DEFAULT_MAX_BYTES,
        "contain_bytes_ceiling": budget.MAX_BYTES_CEILING,
        "contain_bytes_per_object": budget.BYTES_PER_OBJECT,
        "bench_fix_seconds": round(
            _bench("realistic", budget.DEFAULT_MAX_OBJECTS, ("fix", "receipt"))["secondsMedian"]
        ),
    }


def rewrite(text: str, rx: re.Pattern[str], value: str) -> str:
    """``text`` with the first match of ``rx`` carrying ``value`` in its captured span -- the span itself, never the
    first equal text in the match: "5,000 objects took 0 seconds" with the 0 captured became "5,23400 objects took 0
    seconds" by replacing the first "0" (G524)."""
    return rx.sub(
        lambda m: m.group(0)[: m.start(1) - m.start(0)] + value + m.group(0)[m.end(1) - m.start(0) :], text, count=1
    )


def guarded(texts: dict[Path, str]) -> dict[Path, str]:
    """Rewrite each guarded number in place. ``texts`` carries whatever earlier passes already changed, so a
    file can be both generated and guarded without one pass undoing the other."""
    want = counted()
    out = dict(texts)
    for path, pattern, key, why in GUARDS:
        text = out.get(path) or path.read_text(encoding="utf-8")
        rx = re.compile(pattern)
        hits = rx.findall(text)
        if len(hits) != 1:
            raise SystemExit(
                f"{path.relative_to(ROOT)}: the sentence stating {why} was reworded or removed "
                f"({len(hits)} matches for the guard). Fix the pattern in scripts/doc_numbers.py GUARDS, or "
                "restore the sentence: a claim nobody checks is how the last four wrong numbers got published."
            )
        # A pattern that captures `[\d,]+` quotes the number with thousands separators (5,000), as the prose does.
        value = f"{want[key]:,}" if "[\\d,]+" in pattern else str(want[key])
        out[path] = rewrite(text, rx, value)
    return out


def _table() -> str:
    head = "| Platform | Rules generated | Not generated |\n| --- | --- | --- |\n"
    return head + "".join(f"| {r.label} | {r.generated} | {r.not_generated} |\n" for r in policy_rows())


def _whole(seconds: float) -> int:
    """Seconds as the prose quotes them: to the nearest whole second, a half rounded up (34.5 is 35)."""
    return int(seconds + 0.5)


def _bench_rows() -> list[dict[str, Any]]:
    import json

    rows: list[dict[str, Any]] = json.loads(BENCH.read_text(encoding="utf-8"))
    return rows


def _bench(shape: str, objects: int, flags: tuple[str, ...] = (), *, lifted: bool = False) -> dict[str, Any]:
    """The one recorded row of ``shape`` at ``objects`` with these flags; a missing row is an error, never a zero."""
    found = [
        r
        for r in _bench_rows()
        if r["shape"] == shape
        and r["objects"] == objects
        and tuple(r["flags"]) == flags
        and r["byteCapLifted"] == lifted
    ]
    if len(found) != 1:
        raise SystemExit(
            f"bench/contain.json: expected one {shape} row of {objects} objects {flags}, found {len(found)}"
        )
    return found[0]


def bench_table() -> str:
    head = (
        "<!-- bench:contain -->\n"
        "| Shape | Flags | Objects | Bytes | Runs | Seconds (median, max) | Peak RSS MB (median, max) | Exit |\n"
        "|---|---|---|---|---|---|---|---|\n"
    )
    body = ""
    for r in _bench_rows():
        shape = str(r["shape"]) + (", byte cap lifted for the measurement" if r["byteCapLifted"] else "")
        flags = " ".join(f"`--{f}`" for f in r["flags"]) or "-"
        refused = r["refusedBy"]
        if refused:
            secs = f"refused ({', '.join(refused)} budget) in {r['secondsMedian']}"
            rss = f"{r['rssMedianMB']}"
        else:
            secs = f"{r['secondsMedian']}, {r['secondsMax']}"
            rss = f"{int(r['rssMedianMB']):,}, {int(r['rssMaxMB']):,}"
        exits = ", ".join(str(c) for c in r["exitCodes"])
        body += (
            f"| {shape} | {flags} | {int(r['objects']):,} | {int(r['bytes']):,} | {r['runs']} | {secs} | {rss} "
            f"| {exits} |\n"
        )
    return head + body + "<!-- /bench:contain -->"


def render() -> dict[Path, str]:
    limits = LIMITS.read_text(encoding="utf-8")
    if len(_TABLE.findall(limits)) != 1:
        raise SystemExit("docs/limits.md: expected exactly one platform table; the document's shape changed")
    limits = _TABLE.sub(lambda _: _table(), limits, count=1)
    if len(_BENCH_TABLE.findall(limits)) != 1:
        raise SystemExit("docs/limits.md: expected exactly one bench:contain table; the document's shape changed")
    limits = _BENCH_TABLE.sub(lambda _: bench_table(), limits, count=1)

    cases = USE_CASES.read_text(encoding="utf-8")
    if len(_COMPACTION.findall(cases)) != 1:
        raise SystemExit("docs/use-cases.md: expected exactly one compaction measurement; the shape changed")
    m = compaction()
    cases = _COMPACTION.sub(
        f"that is {m.findings} findings over {m.rules} rules, and the JSON goes from {thousands(m.flat_bytes)} to\n"
        f"{thousands(m.compact_bytes)} bytes",
        cases,
        count=1,
    )
    road = ROADMAP.read_text(encoding="utf-8")
    for pattern, what in ((_MEASURED, "measured sentence"), (_CEILING, "control sentence")):
        if len(pattern.findall(road)) != 1:
            raise SystemExit(f"docs/roadmap.md: expected exactly one {what}; the document's shape changed")
    n = measured()
    road = _MEASURED.sub(
        lambda m: (
            f"{m[1]}{_k(n.engine_lines)}{m[2]}{n.modules}{m[3]}{_k(n.test_lines)}{m[4]}"
            f"{n.rules}{m[5]}{n.mcp_tools}{m[6]}{n.commands}{m[7]}{n.chart_templates}{m[8]}"
        ),
        road,
        count=1,
    )
    road = _CEILING.sub(lambda m: f"{m[1]}{n.controls}{m[2]}{n.rules}{m[3]}", road, count=1)
    road = _CEILING_EVIDENCE.sub(lambda m: f"{m[1]}{n.controls}{m[2]}", road)
    return guarded({LIMITS: limits, USE_CASES: cases, ROADMAP: road})


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="exit 1 when a committed document is stale")
    a = ap.parse_args(argv)
    rendered = render()
    stale = [p for p, text in rendered.items() if p.read_text(encoding="utf-8") != text]
    if a.check:
        if stale:
            for p in stale:
                print(f"{p.relative_to(ROOT)} is stale: run python scripts/doc_numbers.py", file=sys.stderr)
            return 1
        print(
            f"docs/limits.md, docs/use-cases.md and docs/roadmap.md state the measured numbers, and "
            f"{len(GUARDS)} typed claims across {len({p for p, *_ in GUARDS})} documents match the code"
        )
        return 0
    for p, text in rendered.items():
        p.write_text(text, encoding="utf-8")
    print("wrote " + ", ".join(str(p.relative_to(ROOT)) for p in rendered))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
