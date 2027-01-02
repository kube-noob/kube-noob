"""kube-noob command line.

Exit codes: 0 ok | 1 findings at/above --fail-on | 2 usage/config error | 3 clarification needed | 4 runtime error.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.util
import itertools
import json
import os
import re
import shlex
import sys
import time
from collections.abc import Callable, Iterable, Iterator, Sequence
from pathlib import Path
from typing import Any, BinaryIO

import yaml

from kube_noob import __version__, completion, limits, sanitize
from kube_noob import receipt as receipt_module

# Re-exported: they lived here, `gate.py` and `report_html.py` imported them FROM here, and following that
# import put the whole CLI -- the Jira client included -- in the plugin's hook closure (see audit/caveats.py).
from kube_noob.audit.caveats import (
    caveat_lines,
)
from kube_noob.config import Settings, load_settings
from kube_noob.containment import readers as contain_readers
from kube_noob.errors import ClarificationNeeded, ConfigError, KubeNoobError, ManifestError, refused_arguments
from kube_noob.server import tool_profiles
from kube_noob.yamlio import json_document

PLATFORMS = ["kubernetes", "openshift", "rosa-classic", "rosa-hcp"]


_DNS_LABEL = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?")


def _dns_label(value: str | None) -> str | None:
    """A namespace given with -n, checked as Kubernetes checks one (an RFC 1123 label); exit 2 otherwise."""
    if value is None:
        return None
    if not _DNS_LABEL.fullmatch(value):
        raise ConfigError(f"-n {value[:80]!r} is not a namespace name (lower-case letters, digits and '-', 1-63)")
    return value


def _read(path: str) -> str:
    if path == "-":
        # Waiting for whoever writes standard input is not the run's time (rt30 M3).
        with limits.not_counted():
            return sys.stdin.read()
    p = Path(path)
    if p.is_dir():
        ok, bad = _dir_yaml(p)
        if bad:
            # The files of a directory that could not be read used to be dropped here, without a word: every
            # command that reads a directory through this function (`posture scan|reach|snapshot`, `policy
            # reach`, `vuln threat`, `protocol`) answered about the files that were left, and
            # `posture scan -f k8s/ --fail-above 30 --require-complete` exited 0 beside a file YAML could not
            # parse. The same file named on its own is refused, so the directory is too (G350).
            raise _UnreadInput(path, bad)
        return "\n---\n".join(text for _, text in ok)
    return p.read_text(encoding="utf-8")


class _UnreadInput(Exception):
    """A directory given as input held a file that could not be read: no answer is attempted, exit 5."""

    def __init__(self, path: str, bad: list[dict[str, str]]) -> None:
        super().__init__(path)
        self.path, self.bad = path, bad


def _dir_yaml(d: Path) -> tuple[list[tuple[str, str]], list[dict[str, str]]]:
    """Every ``*.yaml``/``*.yml`` under ``d``, and the ones that could not be read.

    Read per file, because the files used to be concatenated before anything looked at them: one file that was not
    UTF-8 or not YAML then decided the outcome for every other file in the directory, and said so against a line of
    the combined text rather than against a path anyone could open.
    """
    from kube_noob.gate import (
        _identity,
        loads_as_manifest,
        not_opened_reason,
        unreadable_reason,
        unrendered_reason,
        walk,
    )

    ok: list[tuple[str, str]] = []
    bad: list[dict[str, str]] = []
    # The gate's own walk, so the two cannot answer differently about a link neither follows: `sub -> ../outside`
    # was in no list here, and `audit -f k8s/` scored 100.0 over the privileged Pod behind it (G444).
    every, gaps = walk(d)
    opened = {ident for f in every if f.suffix in {".yaml", ".yml"} and (ident := _identity(f)) is not None}
    total = 0
    for f in every:
        rel = str(f.relative_to(d))
        if not loads_as_manifest(f):
            # A manifest this walk does not open is a file nobody read, and it is named as one: `pod.json` beside
            # a clean `ok.yaml` used to leave `audit -f k8s/` at score 100.0, exit 0, with no word about it. The
            # decision is the gate's own, so the two walks cannot answer differently about one directory (G351).
            why = not_opened_reason(d, f, opened, reads_hidden=True)
            if why is not None:
                bad.append({"path": rel, "why": why})
            continue
        try:
            # Counted before the file is opened: the files are joined into one text for the audit, and a directory
            # that is too large in all is refused here rather than after every file in it has been parsed.
            total += f.stat().st_size
            if total > limits.local_bytes():
                raise limits.too_large_local(total, f"the manifests under {d}")
            text = f.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as exc:
            bad.append({"path": rel, "why": f"not readable as UTF-8 text: {exc}"})
            continue
        # Before YAML is asked: a chart template is not YAML yet, and "while constructing a mapping (line 4)" is
        # the parser's answer to a question nobody should have put to it. The gate's own decision, so `audit -f`
        # and `gate -f` say the same thing about a chart or a kustomization in a directory (G445, G446).
        why = unrendered_reason(f, text) or (unreadable_reason(text) if f.suffix in {".yaml", ".yml"} else None)
        if why:
            bad.append({"path": rel, "why": why})
        else:
            ok.append((rel, text))
    bad += [{"path": str(entry.relative_to(d)), "why": why} for entry, why in gaps]
    return ok, bad


def _manifest_input(a: argparse.Namespace) -> tuple[str, list[dict[str, str]]]:
    """The manifest text for the audit family, with the files in a directory that could not be read."""
    text, bad, _sources = _manifest_sources(a)
    return text, bad


def _manifest_sources(a: argparse.Namespace) -> tuple[str, list[dict[str, str]], list[tuple[str, int]]]:
    """The same text, plus where each file starts in it: (path, its first line of the combined text).

    The audit reads one string, so a directory is concatenated -- and every line number after the first file
    was then a line of a document nobody can open. `_locate` uses these ranges to put a finding back in the
    file it came from, which is what `_dir_yaml`'s own docstring says an unreadable file deserved (G251).
    """
    p = Path(a.file) if a.file != "-" else None
    if p is None or not p.is_dir():
        return limits.check(_read(a.file)), [], ([] if p is None else [(str(a.file), 1)])
    ok, bad = _dir_yaml(p)
    if not ok:
        named = "; ".join(f"{b['path']}: {b['why']}" for b in bad)
        raise ConfigError(
            f"{a.file}: no readable manifest here" + (f" ({named})" if named else " (no .yaml or .yml files)")
        )
    sep = "\n---\n"
    parts: list[str] = []
    sources: list[tuple[str, int]] = []
    for path, text in ok:
        # Counted off the text that will precede this file, separator included: whether a file ends with a
        # newline changes the arithmetic, and a line number that is right for most inputs is the defect this
        # replaces. `sep.join(parts)` alone is not that text -- joining one part inserts no separator.
        before = (sep.join(parts) + sep) if parts else ""
        sources.append((path, before.count("\n") + 1))
        parts.append(text)
    return sep.join(parts), bad, sources


def _locate(report: dict[str, Any], sources: Sequence[tuple[str, int]]) -> None:
    """Put every finding back in the file it came from, in place.

    `line` becomes the line of THAT file and `file` names it. Without this, `kube-noob audit -f dir/` reported
    a finding in the second file of a directory at a line of the concatenation -- often past the end of the
    file it was in, and against no path at all. A finding with no line keeps none, and with several files and
    no line nothing is claimed about which file it was in (G251).
    """
    if not sources:
        return
    for key in ("findings", "excepted", "notAudited"):
        for f in report.get(key) or []:
            if not isinstance(f, dict):
                continue
            line = f.get("line")
            if not isinstance(line, int) or line < 1:
                if len(sources) == 1:
                    f["file"] = sources[0][0]
                continue
            path, start = next((p, s) for p, s in reversed(sources) if s <= line)
            f["file"] = path
            f["line"] = line - start + 1


def _partial_input(a: argparse.Namespace) -> bool:
    """True when the caller named one file or stdin rather than a directory.

    A directory is taken to be the whole namespace, so rules that fire on an absent object are evaluated.
    One file is not: `audit -f deployment.yaml` cannot tell "this namespace has no NetworkPolicy" from
    "you did not pass it", and reporting the first would be a finding on every correct repository.
    """
    f = getattr(a, "file", None)
    return not (isinstance(f, str) and f != "-" and Path(f).is_dir())


def _refuse_unreadable(bad: list[dict[str, str]], flag: str = "--skip-unreadable") -> None:
    for b in bad:
        print(f"error: {b['path']}: {b['why']}", file=sys.stderr)
    print(
        f"error: {len(bad)} file(s) could not be read, so this is not a clean result; pass {flag} to audit the rest "
        "and list these in the report",
        file=sys.stderr,
    )


def _refuse_unread_input(exc: _UnreadInput) -> None:
    """The refusal for a command with no `--skip-unreadable`: the files, and the two ways to get an answer."""
    for b in exc.bad:
        print(_error_line(f"error: {exc.path}: {b['path']}: {b['why']}"), file=sys.stderr)
    print(
        f"error: {len(exc.bad)} file(s) under {_error_line(exc.path)} could not be read, so no answer was given "
        "about the rest; correct them, or name the files to read with -f",
        file=sys.stderr,
    )


_PATHLIKE = re.compile(r"[/\\]|\.[A-Za-z0-9]{1,5}$")


def _read_text_or_file(value: str, command: str = "diagnose") -> str:
    """For `diagnose`: '-' reads stdin, an existing path is read, anything else is the pasted text itself.

    A single token that looks like a missing file (``events.txt``, ``logs/pod.log``) is an error rather than text, so a
    typo in a file name is reported instead of being diagnosed as the words "events.txt".
    """
    if value == "-":
        if sys.stdin.isatty():
            print("Paste events, describe output or logs, then press Ctrl-D:", file=sys.stderr)
        return sys.stdin.read()
    try:
        is_path = "\n" not in value and Path(value).exists()
    except (OSError, ValueError):  # too long or not a valid path: it is text
        is_path = False
    if is_path:
        return _read(value)
    if not any(c.isspace() for c in value) and _PATHLIKE.search(value):
        raise ConfigError(
            f"no such file: {value}. To read text instead, pass it in quotes: kube-noob {command} '<text>'"
        )
    return value


# `KUBE_NOOB_FOR_MODEL=1`: the CLI's JSON and YAML are being read by a model (the directory plugin's skills run the
# CLI through Claude's Bash tool), so they get what the MCP server gives a model and the terminal does not need
# (G276): every string passes through `kube_noob.sanitize` (text from the input shaped like instructions is
# neutralised, the result flagged `untrusted`), `knowledgeAsOf` is stamped as `tool_runner` stamps it, and the keys
# that say what was NOT read or decided come first, because a reader that sees only the start of a long result (a
# tool output cap) must still see them. An environment variable rather than a flag so that a command line written
# for this mode still runs on a release that does not have it; such a release prints no `forModel` key, and the
# skills say so. Unset, output is byte-for-byte what it was.
FOR_MODEL_ENV = "KUBE_NOOB_FOR_MODEL"
FIRST_KEYS = (
    "verdict",
    "status",
    "undetermined",
    "undeterminedBy",
    "untrusted",
    "injectionSignals",
    "injectionSignalsTruncated",
    "knowledgeAsOf",
    "assumptions",
    "unreadable",
    "notEvaluated",
    "notRead",
    "notChecked",
    "unparsed",
    "coverage",
    "skipped",
    "limitations",
    "withheld",
    "excluded",
    "notShipped",
    "secretsIgnored",
    "openQuestions",
    "note",
    "notes",
    "causeNote",
    "summary",
    "redTeam",
)
# Set once per run in `main`, from the settings, when the mode is on.
_MODEL_KNOWLEDGE: dict[str, str] = {}


def _for_model() -> bool:
    return os.environ.get(FOR_MODEL_ENV, "").strip().lower() in ("1", "true", "yes")


def for_model(obj: Any) -> Any:
    """The document a model reads: sanitised, flagged, stamped, the not-evaluated keys first. Non-dicts are only
    sanitised."""
    from kube_noob import sanitize

    cleaned = sanitize.result(obj)
    if not isinstance(cleaned, dict):
        return cleaned
    if "line" in _MODEL_KNOWLEDGE:
        cleaned.setdefault("knowledgeAsOf", _MODEL_KNOWLEDGE["line"])
    out: dict[str, Any] = {"forModel": True}
    out.update({k: cleaned[k] for k in FIRST_KEYS if k in cleaned})
    out.update({k: v for k, v in cleaned.items() if k not in out})
    return out


def _debug() -> bool:
    return os.environ.get("KUBE_NOOB_DEBUG", "").lower() in ("1", "true", "yes")


def _is_validation_error(exc: BaseException) -> bool:
    from pydantic import ValidationError

    return isinstance(exc, ValidationError)


def _error_line(line: str) -> str:
    """An error message, cleaned like a result in the model mode: an error can quote the input (a file name, a field
    value), and the skills read it when the exit is not 0 or 1 (G276)."""
    if not _for_model():
        return line
    from kube_noob import sanitize

    cleaned, found = sanitize.clean(line, "error")
    return cleaned + (" [untrusted: text shaped like instructions was removed]" if found else "")


def _raw_stdout() -> Any:
    """The stream under the text boundary: a document goes here, byte for byte, so `cmd > f` equals `cmd -o f`."""
    return getattr(sys.stdout, "_inner", sys.stdout)


def _write_document(text: str) -> None:
    """A whole document to stdout, past the text boundary, in 64 KiB pieces and then flushed HERE, inside the
    command: a reader that went away mid-document (`| head -c 10`) raises BrokenPipeError where `_main` turns it
    into exit 141. Written in one piece, the rest of it waited in the buffer for the final flush, the error was
    lost there, and a truncated document exited 0 or 1 (G279, fourth review)."""
    out = _raw_stdout()
    for i in range(0, len(text), 65536):
        out.write(text[i : i + 65536])
    out.flush()


def _workflow_command(line: str) -> None:
    """A GitHub workflow command kube-noob builds on purpose (``gate --github-annotations``): the one kind of line
    the output boundary lets through as a command (G279)."""
    out = sys.stdout
    if isinstance(out, _VisibleStream):
        out.workflow_command(line)
    else:  # called outside main(): no boundary to pass
        print(line)


def _emit(obj: Any, fmt: str) -> None:
    """A document (JSON or YAML), written past the text sanitiser: JSON escapes every non-ASCII character
    (``ensure_ascii``), and the YAML dumper escapes any string holding a character that would not print, so both
    are terminal-safe and load back to exactly the data (G279)."""
    from kube_noob.yamlio import dump_yaml

    if _for_model():
        obj = for_model(obj)
    if fmt == "json":
        _write_document(json_document(obj, indent=2, default=str) + "\n")
    else:
        _write_document(dump_yaml(obj, sort_keys=False, width=120, allow_unicode=True))


_REMARK_LABELS = {"cause": "cause", "expected": "why closed", "fix": "fix note"}


def _known_issue_line(m: dict[str, Any], width: int = 300) -> str:
    """One reported issue on one line: the status whole (it carries the version advice and its caveats), the summary
    cut to what is left of ``width``."""
    head = f"known issue {m.get('id')} ({m.get('status') or ''})"
    summary = str(m.get("summary") or "")
    room = width - len(head) - 2
    if not summary or room < 8:
        return head
    return f"{head}: {summary if len(summary) <= room else summary[: room - 3].rstrip() + '...'}"


def _input_cut(total: int, kept: int) -> dict[str, Any] | None:
    """What a command says when it read only the end of its input: "No playbook matched" for a 1 MB paste was
    an answer about its last 400,000 characters, and nothing said so (G277)."""
    if total <= kept:
        return None
    return {
        "characters": total,
        "read": kept,
        "why": f"the input is {total:,} characters and only the last {kept:,} were read (failures are usually at "
        "the end), so nothing before them was diagnosed; pass the part that matters",
    }


def _print_insight(res: dict[str, Any]) -> None:
    _tprint("input: " + "; ".join(f"{k['kind']} ({k['evidence']})" for k in res["kinds"]))
    if res.get("inputTruncated"):
        _tprint(f"input cut: {res['inputTruncated']['why']}")
    if res.get("ran"):
        _tprint("ran: " + ", ".join(res["ran"]))
    from kube_noob.known_issues import coverage_line

    if res.get("versionConflict"):
        _tprint(f"version conflict: {res['versionConflict']}")
    listed = any(f.get("source") == "reported-issue" for f in res["findings"])
    if line := coverage_line(res.get("knownIssuesCoverage"), listed):
        _tprint(line)
    for f in res["findings"]:
        extra = f.get("verdict") or f.get("severity") or f.get("confidence") or f.get("cite") or ""
        source = "related doc" if f.get("related") else f["source"]
        _tprint(f"  {source:15} {f.get('id')!s:28} {str(f.get('title') or '')[:90]}  {extra}")
        if f.get("cause"):
            _tprint(f"  {'':15} cause: {f['cause'][:150]}")
        if f.get("fix"):
            _tprint(f"  {'':15} fix: {f['fix'][:150]}")
        if f.get("escalate"):
            _tprint(f"  {'':15} escalate: {f['escalate'][:400]}")
        for c in f.get("diagnosticCommands", [])[:2]:
            _tprint(f"  {'':15} in the toolbox (needs approval): {c['command']}")
    if res.get("answeredBy"):
        _tprint("kube-noob answers this directly:")
        for st in res["answeredBy"]:
            _tprint(f"  {st['command']}")
            _tprint(f"      {st['why']}")
    if res.get("readOnlyNextSteps"):
        _tprint("read-only next steps:")
        for st in res["readOnlyNextSteps"]:
            _tprint(f"  {st.get('command') or st.get('step') or st}")
    for sk in res.get("skipped", []):
        _tprint(f"not analysed ({sk['kind']}): {sk['why']}")
    if [k["kind"] for k in res["kinds"]] == ["unknown"]:
        _print_insight_hint()


def _print_insight_hint() -> None:
    """What insight reads, from the router's own table, and one bundled input that works: guessing at text that
    matched nothing would be a made-up answer, so this says what to paste instead (G277)."""
    from kube_noob.insight import KIND_DESCRIPTIONS, KINDS, UNRECOGNISED_EXAMPLE

    _tprint()
    _tprint("kube-noob recognises:")
    for kind in KINDS:
        _tprint(f"  {kind:15} {KIND_DESCRIPTIONS[kind]}")
    _tprint("Try it on a bundled sample:")
    _tprint("  kube-noob examples copy examples")
    _tprint(f"  kube-noob insight -f examples/{UNRECOGNISED_EXAMPLE}")


def _print_ticket_changes(res: dict[str, Any], opened: dict[str, Any]) -> None:
    counts = ", ".join(f"{n} {k}" for k, n in res["counts"].items()) or "none"
    _tprint(f"changes since {res['since']} (last sync {res['lastSync'] or 'never'}): {counts}")
    for c in res["changes"]:
        before = (c.get("from") or {}).get("verdict")
        after = (c.get("to") or {}).get("verdict")
        fix = ", ".join((c.get("to") or {}).get("fixVersions") or [])
        move = f"{before} -> {after}" if before else after
        _tprint(f"  {c['key']:16} {c['kind']:16} {move}{f' (fix {fix})' if fix else ''}  {c['title'][:70]}")
    if res.get("truncated"):
        _tprint(f"  ... {res['truncated']} more (--limit)")
    if res.get("note"):
        _tprint(res["note"])
    if opened.get("available"):
        per = "; ".join(
            f"{proj} " + ", ".join(f"{n} {v}" for v, n in sorted(vs.items()))
            for proj, vs in opened["byProject"].items()
        )
        _tprint(f"open tickets: {opened['open']} ({per or 'none'})")
        if opened["topComponents"]:
            _tprint("busiest components: " + ", ".join(f"{c} {n}" for c, n in opened["topComponents"][:5]))
    else:
        _tprint(opened["note"])


def _print_ticket_lines(m: dict[str, Any]) -> None:
    if m.get("workaround"):
        _tprint(f"  workaround: {m['workaround']}")
    for r in m.get("remarks") or []:
        if r["kind"] in _REMARK_LABELS:
            _tprint(f"  {_REMARK_LABELS[r['kind']]} ({r.get('date') or r['from']}): {r['text']}")


def _write_html(path: str | None, report: dict[str, Any]) -> None:
    """Write the self-contained HTML report, when one was asked for (U1)."""
    if not path:
        return
    from kube_noob import report_html

    Path(path).write_text(_html_without_commands(report_html.render(report)), encoding="utf-8", errors="replace")


#: In HTML, "##[" as "##&#91;" and a line-leading "::" as "&#58;:" render the same and are no workflow command
#: in a log that prints the file (G279). Entities do not decode inside <style>, which holds only kube-noob's CSS.
_HTML_COMMAND = re.compile(r"(##[A-Za-z]*)\[|^([^\S\n]*):(?=:)", re.MULTILINE)


def _html_without_commands(text: str) -> str:
    """``##[``, ``##vso[``, ``##teamcity[`` as ``...&#91;`` and a line-leading ``::`` as ``&#58;:``."""
    return _HTML_COMMAND.sub(lambda m: f"{m.group(1)}&#91;" if m.group(1) else f"{m.group(2)}&#58;", text)


def _ksi_markdown(out: dict[str, Any], audited: bool) -> str:
    """The KSI view as text. Every indicator keeps a row, including the ones kube-noob cannot see at all: a
    column of zeros reads as a pass, and an indicator with no rule behind it has passed nothing (G217)."""

    d = out["dataset"]
    lines = [
        f"FedRAMP 20x Key Security Indicators -- {d['name']} {d['version']} (updated {d['lastUpdated']})",
        "",
        out["note"],
        "",
        out["applicability"],
        "",
    ]
    if out.get("verdict") == "undetermined":
        rows = out.get("notAudited") or []
        lines += [
            f"verdict: undetermined ({out.get('verdictReason')}); the audit this page projects did not read: "
            + "; ".join(f"{r.get('object')} ({r.get('why')})" for r in rows[:5])
            + (f"; and {len(rows) - 5} more" if len(rows) > 5 else ""),
            "",
        ]
    if out.get("unmappedControls"):
        lines += [
            "Controls kube-noob maps that no indicator cites, so no finding reaches an indicator through them: "
            + ", ".join(out["unmappedControls"]),
            "",
        ]
    for note in out.get("assumptions") or []:
        lines += [f"assumed: {note}", ""]
    if limit := out.get("notCheckedBeyond"):
        # Before the rows, as `audit` does it: a reader has to see the limit before reading an empty finding
        # count as a clean result.
        lines += [f"not checked: {limit['why']}", ""]
    for bad in out.get("unreadable") or []:
        lines += [f"not read: {bad['path']}: {bad['why']}"]
    if out.get("unreadable"):
        lines += ["", "This is not a complete audit, so no row below is a clean result.", ""]
    for miss in out.get("findingsNotMapped") or []:
        lines += [f"{miss['findings']} finding(s) from {miss['ruleId']} reach no indicator: {miss['why']}"]
    if out.get("findingsNotMapped"):
        lines.append("")
    # The reasons behind every `not evaluated` column below, once, before the rows that count them (G281).
    if coverage := _coverage_lines(out):
        lines += [*coverage, ""]
    f = out.get("filtered")
    if f:
        lines += [
            f"showing {f['shown']} of {f['of']} indicators"
            + (f"; --evidenced-only hid {f['evidencedOnly']}" if f.get("evidencedOnly") else ""),
            "",
        ]
        if f.get("why"):
            lines += [f["why"], ""]
    lines += [out["sharedControlCaveat"], ""]
    # `excepted` only when an exception list was actually read. `ksi` takes none, so printing a column of zeros
    # asserted that nothing was excepted when nothing was even looked at (G199).
    excepted = any("excepted" in r for r in out["indicators"])
    counted = ""
    if audited:
        counted = "  findings" + ("  excepted" if excepted else "") + "  clean  not evaluated  withheld"
    lines.append(f"{'INDICATOR':<14}{'FAM':<5}{'NAME':<36}{counted}")
    for r in out["indicators"]:
        name = r["name"][:34]
        if not r["evidenced"]:
            lines.append(f"{r['id']:<14}{r['family']:<5}{name:<36}  -- {r['why']}")
            continue
        if audited:
            tail = f"  {r['findings']:>8}"
            if excepted:
                tail += f"  {r['excepted']:>8}"
            tail += f"  {r.get('clean', 0):>5}  {r.get('notEvaluated', 0):>13}  {r.get('withheld', 0):>8}"
        else:
            tail = f"  {r['rulesBehind']} rule(s), controls {', '.join(r['controls'])}"
        lines.append(f"{r['id']:<14}{r['family']:<5}{name:<36}{tail}")
        if r["variesByClass"]:
            lines.append(
                f"{'':<14}{'':<5}varies by service class {', '.join(r['variesByClass'])}"
                + (f"; optional for {', '.join(r['optionalFor'])}" if r["optionalFor"] else "")
            )
        if r.get("notEvaluatedRules"):
            more = f" and {r['moreNotEvaluated']} more" if r.get("moreNotEvaluated") else ""
            lines.append(f"{'':<19}not evaluated: {', '.join(r['notEvaluatedRules'])}{more}")
        if r.get("partlyEvaluatedRules"):
            more = f" and {r['morePartlyEvaluated']} more" if r.get("morePartlyEvaluated") else ""
            lines.append(f"{'':<19}partly evaluated: {', '.join(r['partlyEvaluatedRules'])}{more}")
        # From the row, not from EVIDENCE: one source, so the text and the JSON cannot drift apart.
        if r.get("warning"):
            lines.append(f"{'':<19}WARNING: {r['warning']}")
        ev = r.get("evidence")
        if ev:
            lines.append(f"{'':<19}shows: {ev['shows']}")
            lines.append(f"{'':<19}does NOT show: {ev['doesNotShow']}")
    return "\n".join(lines)


def _print_known_issues(out: dict[str, Any]) -> None:
    from kube_noob.known_issues import coverage_line

    if out.get("inputTruncated"):
        _tprint(f"input cut: {out['inputTruncated']['why']}")

    if line := coverage_line(out.get("versionCoverage"), listed=bool(out["matches"])):
        _tprint(line)
    for m in out["matches"]:
        _tprint(f"{m['id']}  {m['status']}")
        _tprint(f"  {m['summary']}")
        if m.get("kind") == "ticket":
            _print_ticket_lines(m)
            _tprint(f"  ticket: {m['url']}  ({m['source']})")
            continue
        if m.get("workaround"):
            _tprint(f"  workaround: {m['workaround']}")
        if m.get("ticket"):
            _tprint(f"  ticket now: {m['ticket']['status']}")
        _tprint(f"  issue: {m['url']}")
        _tprint(f"  release notes: {m['source']}")
    if out.get("note"):
        _tprint(out["note"])
    k = out["knowledge"]
    print(f"index: release-note issues as of {k['knownIssuesAsOf']} for OpenShift {', '.join(k['openshiftReleases'])}")
    if k.get("recordsRejected"):
        print(f"index: {k['recordsRejected']} record(s) left out as unusable: {'; '.join(k['rejectedRecords'])}")
    if k.get("localCopyNote"):
        print(f"index: {k['localCopyNote']}")
    jt = k.get("jiraTickets")
    if jt:
        names = ", ".join(jt["projects"][:6]) + ("..." if len(jt["projects"]) > 6 else "")
        print(f"index: {jt['tickets']} Red Hat Jira tickets ({names}) retrieved {jt['asOf']}")
    elif out.get("ticketsNote"):
        _tprint(f"index: no Red Hat Jira tickets: {out['ticketsNote']}")


def _print_upgrade_risks(out: dict[str, Any]) -> None:
    from kube_noob.upgrade_risks import CANNOT_EVALUATE

    edge, counts = out["edge"], out["counts"]
    arch = f" ({edge['architecture']})" if edge["architecture"] else ""
    summary = ", ".join(f"{n} {v}" for v, n in counts.items() if n) or "none"
    if out.get("covered") is False:
        # Not looked up is not zero risks (G527): the header must not read "0 declared risks (none)".
        _tprint(f"Update {edge['from']} -> {edge['to']}{arch}: NOT LOOKED UP -- outside the bundled snapshot")
    else:
        _tprint(f"Update {edge['from']} -> {edge['to']}{arch}: {len(out['risks'])} declared risks ({summary})")
    for r in out["risks"]:
        _tprint()
        _tprint(f"{r['verdict'].upper()}  {r['name']}")
        if r.get("message"):
            _tprint(f"  {' '.join(str(r['message']).split())}")
        if r.get("appliesWhen"):
            _tprint(f"  applies when: {r['appliesWhen']}")
            _tprint(f"  decided by: {r['decidedBy']}")
        for c in r.get("readOnlyCommands", []):
            _tprint(f"  check (read-only): {c}")
        for path in r.get("mustGather", []):
            _tprint(f"  in a must-gather: {path}")
        if r["verdict"] != "check" and r.get("reason") and r["reason"] != CANNOT_EVALUATE:
            _tprint(f"  why: {r['reason']}")
        if r.get("promql") and r["verdict"] != "check":
            _tprint("  promql:")
            for q in str(r["promql"]).splitlines():
                _tprint(f"    {q}")
        if r.get("architectures"):
            _tprint(f"  architectures: {', '.join(r['architectures'])}")
        if r.get("fixedIn"):
            _tprint(f"  fixed in: {r['fixedIn']}")
        _tprint(f"  link: {r['url']}")
        _tprint(f"  declared in: {r['source']}")
    _tprint()
    if any(r.get("reason") == CANNOT_EVALUATE for r in out["risks"]):
        _tprint(f"cannot evaluate offline: {CANNOT_EVALUATE}")
    if out.get("note"):
        _tprint(out["note"])
    _tprint(out["channelNote"])
    k = out["knowledge"]
    _tprint(
        f"index: update risks as of {k['upgradeRisksAsOf']} (cincinnati-graph-data {str(k['commit'] or '')[:12]}) "
        f"for targets {k['minTarget']} to {k['newestTarget']}"
    )


def not_audited_lines(rep: dict[str, Any]) -> list[str]:
    """The text view of `notAudited`: one line per refused object, and the verdict word (review 4, R1)."""
    rows = [r for r in rep.get("notAudited") or [] if isinstance(r, dict)]
    if not rows:
        return []
    from kube_noob import sanitize

    open_rows = [r for r in rows if not r.get("acceptedBy")]
    head = (
        f"not audited: {len(open_rows)} object(s) the rules did not read; the verdict is undetermined (exit 1)"
        if open_rows
        else f"not audited: {len(rows)} object(s) the rules did not read, every one accepted by the exception list"
    )
    lines = [head]
    for r in rows:
        tail = f" (accepted by {sanitize.visible(str(r['acceptedBy']))[:64]})" if r.get("acceptedBy") else ""
        obj, why = sanitize.visible(str(r.get("object")))[:120], sanitize.visible(str(r.get("why")))[:200]
        lines.append(f"  {obj}: {why}{tail}")
    return lines


def _coverage_lines(summary: dict[str, Any]) -> list[str]:
    """The text view of the coverage record: what ran, what did not and why, grouped by reason (G281).

    The JSON carries `rulesNotEvaluated` with one reason per rule; printed one per line, a Deployment-only
    file would show seventy lines of "no Service in the input". Grouped, the reader sees the kinds that were
    not there and the rules that waited for them. The count on the first line is the JSON's count, so the two
    views cannot say different numbers.
    """
    skipped = summary.get("rulesNotEvaluated")
    if not isinstance(skipped, list):
        return []
    from kube_noob.audit.controls import RULE_CONTROLS, grouped_reasons

    groups = grouped_reasons(summary)
    total = sum(len(ids) for _, ids in groups)
    # Rules that ran, whether clean, withheld or fired: every rule the record does not list as not evaluated.
    lines = [f"rules: {len(RULE_CONTROLS) - total} evaluated, {total} not evaluated"]
    for why, ids in groups:
        lines.append(f"  not evaluated, {why}: {', '.join(ids)}")
    for row in summary.get("rulesEvaluatedWithout") or []:
        if isinstance(row, dict) and row.get("ruleId"):
            lines.append(f"  evaluated without {', '.join(str(k) for k in row.get('absent') or [])}: {row['ruleId']}")
    return lines


#: How long one line of the audit's text view may be. A manifest-derived string (a container name, a flag value)
#: is the user's text, and a newline in it forged a line of the report; a 100,000-character one flooded it (G272).
MAX_TEXT_LINE = 2000


def _one_line(value: object) -> str:
    """One terminal line: `sanitize.visible`, then whitespace collapsed to single spaces, and capped."""
    from kube_noob.sanitize import visible

    text = " ".join(visible(str(value)).split())
    return text if len(text) <= MAX_TEXT_LINE else f"{text[:MAX_TEXT_LINE]}... ({len(text) - MAX_TEXT_LINE} more)"


def _print_report(rep: dict[str, Any]) -> None:
    s = rep["summary"]
    # The verdict word on the headline, in the score's place: a number beside "undetermined" further down was
    # two verdicts in one report (G281, review 5, item 3), and a number printed above "was not evaluated in
    # full" read as a verdict on what was not read (G272). The SHORT form of the reason -- the text before the
    # first colon -- because the rest of it is a list of objects and this is one line.
    score = (
        f"not determined ({_one_line(s.get('verdictReason')).partition(':')[0]})"
        if s.get("verdict") == "undetermined"
        else str(s["score"])
    )
    print(
        f"kube-noob audit | platform={rep['platform']} k8s={rep['kubernetesVersion']} | score={score} | "
        + " ".join(f"{k}={v}" for k, v in s["counts"].items() if v)
    )
    for a in rep.get("assumptions", []):
        print(f"  note: {_one_line(a)}")
    for line in caveat_lines(rep.get("controlSummary") or {}):
        print(f"  {line}")
    if limit := rep.get("notCheckedBeyond"):
        # Print it before the findings, not after: somebody reading a short report in a terminal has to see the
        # limit before they read an empty finding list as a clean one.
        print(f"  not checked: {limit['why']}")
    for f in rep["findings"]:
        # `file:line` when the caller gave files, `L<n>` when the input was stdin and there is nothing to
        # name. A bare line number against a directory audit was a line of the concatenation (G251).
        where = f"{f['file']}:{f['line']}" if f.get("file") and f.get("line") else ""
        if not where:
            where = f.get("file") or (f"L{f['line']}" if f.get("line") else "")
        # The path and the file name are the input's text too: a ConfigMap key with a newline in it is a path
        # (`data.<key>`), and it forged a whole finding line before the second review (G272).
        print(
            f"[{f['severity'].upper():8}] {f['ruleId']:9} {_one_line(f['resource'])} {_one_line(where)} "
            f"{_one_line(f['path'])}"
        )
        print(f"           {_one_line(f['message'])}")
        print(f"           fix: {_one_line(f['remediation'])}")
        if f.get("stackroxPolicies"):
            print(f"           RHACS: {', '.join(f['stackroxPolicies'])}")
    # `control_headlines` names only controls that HAVE findings on its first line, and the controls with a rule
    # not evaluated on its second: printing a clean or unevaluated control as "(0)" made a control no rule looked
    # at read exactly like a clean one (G272), which is the shared helper's whole reason for existing (G281,
    # review 3, N8). One helper, so every text view prints the same lists.
    from kube_noob.audit.controls import control_headlines

    for line in control_headlines(rep.get("controlSummary") or {}):
        print(line)
    for line in not_audited_lines(rep):
        print(line)
    for line in _coverage_lines(rep.get("controlSummary") or {}):
        print(line)
    if cov := rep.get("detectionCoverage"):
        from kube_noob.audit.detection import render_text

        print()
        print(render_text(cov), end="")
    for sc in rep.get("redTeam", []):
        if sc["verdict"] in ("exposed", "undecided"):
            # An undecided scenario could not read its input; printed so a terminal reader does not take it as clean.
            label = sc["severity"].upper() if sc["verdict"] == "exposed" else "UNDECIDED"
            print(f"[RED-TEAM {label}] {sc['scenarioId']}: {sc['question']}")
            for e in sc["evidence"][:4]:
                print(f"           - {_one_line(e)}")


#: Where the `fix` line of an audit's `next:` block writes. A new file in the current directory: the input is never
#: the output, so following the suggestion cannot change what was audited (G555).
FIXED_COPY = "kube-noob-fixed.yaml"


def _typed_back(path: str) -> str | None:
    """``path`` as a shell word a person can paste, or None when it cannot be shown as typed.

    A path is the caller's text. One that `sanitize.visible` would change holds a character that does not print, so
    the line shown would not be the path that exists, and printed raw it could rewrite the terminal (G272), so it is
    not offered as part of a command at all. Bounded for the same reason as every other line of the report.
    """
    from kube_noob.sanitize import visible

    if not path or path == "-" or len(path) > 512 or visible(path) != path or "\n" in path:
        return None
    return shlex.quote(path)


def audit_next_steps(rep: dict[str, Any], source: str, code: int) -> list[str]:
    """The `next:` block that ends the audit's text view: what to run after the verdict just printed (G555).

    Chosen from the report and nothing else. Findings listed: `explain` the first one, and `fix` the input into a new
    file. Exit 0: `gate` on the same input, which is this check in CI. Undetermined: the objects nobody read, and the
    two honest ways on -- no command, because none makes an object the rules cannot read into one they can. Every
    command is held to the real parser by `tests/test_audit_next_steps.py`.
    """
    steps: list[tuple[str, str | None]] = []
    undetermined = (rep.get("summary") or {}).get("verdict") == "undetermined"
    if undetermined:
        steps.append(
            (
                "the objects under 'not audited' were not read, so this is no pass: give them in a form the rules "
                "read, or accept each one with an owner and an expiry under notAudited: in an --exceptions file",
                None,
            )
        )
    findings = rep.get("findings") or []
    typed = _typed_back(source)
    if findings:
        rule = str(findings[0].get("ruleId") or "")
        if re.fullmatch(r"KN-[A-Z]{1,3}\d{3}", rule):
            steps.append(("why the first finding matters, and how to fix it", f"kube-noob explain {rule}"))
        if typed is not None:
            steps.append(
                (
                    f"write the fixes that are safe to make mechanically to {FIXED_COPY} (your file is not changed)",
                    f"kube-noob fix -f {typed} -o {FIXED_COPY}",
                )
            )
        elif source and source != "-":
            steps.append(("the input's path cannot be typed back as it is shown, so no fix command is printed", None))
    if code == 0 and not undetermined and typed is not None:
        steps.append(("the same check in CI, with SARIF and a summary", f"kube-noob gate -f {typed}"))
    if not steps:
        return []
    lines = ["", "next:"]
    for why, command in steps:
        lines.append(f"  {why}")
        if command is not None:
            lines.append(f"    {command}")
    return lines


def _print_exceptions(rep: dict[str, Any]) -> None:
    ex = rep.get("exceptions")
    if not ex:
        return
    c = ex["counts"]
    print(f"exceptions: {c['active']} active, {c['expired']} expired, {c['refused']} refused")
    for e in ex["entries"]:
        if e["status"] != "active":
            print(f"  [{e['status'].upper()}] {_one_line(e['id'])} ({_one_line(e['rule'])}): {_one_line(e['reason'])}")
    for f in rep.get("excepted", []):
        # The owner is the exception file's text: a newline in it forged a report line (G272).
        x = f["exception"]
        print(
            f"  excepted {f['ruleId']} {_one_line(f['resource'])} by {_one_line(x['id'])} "
            f"(owner {_one_line(x['owner'])}, until {x['expires']})"
        )
    undecided = set(ex.get("unusedNotEvaluated") or [])
    for eid in ex.get("unused", []):
        if eid in undecided:
            # Its rule declined on this input (an object it could not read, or none of its kind), so "covers no
            # finding" is not evidence the exception is stale (G272).
            print(f"  unused {_one_line(eid)}: covers no finding, but its rule was not evaluated in full on this input")
        else:
            print(f"  unused {_one_line(eid)}: covers no finding; delete it if the object is gone")
    if not ex["gate"]:
        print("gate: failed (an exception is expired or refused)")


def _exceptions_cmd(a: argparse.Namespace, fmt: str) -> int:
    import datetime as dt

    from kube_noob.audit import exceptions as exc

    try:
        today = dt.date.fromisoformat(a.today) if a.today else None
    except ValueError as err:
        raise ConfigError("--today must be a date: YYYY-MM-DD") from err
    try:
        rev = exc.review(_read(a.file), today)
    except exc.ExceptionsError as err:
        raise ConfigError(f"{a.file}: {err}") from err
    out = rev.summary()
    if a.format == "text":
        c = out["counts"]
        print(f"{a.file}: {c['active']} active, {c['expired']} expired, {c['refused']} refused")
        for e in out["entries"]:
            print(f"  [{e['status'].upper():7}] {e['id']} {e['rule']}: {e['reason']}")
    else:
        _emit(out, fmt)
    return 0 if out["gate"] else 1


def _check_cni(raw: str | None) -> None:
    """--cni is NAME or NAME:VERSION; anything else is a configuration error (exit 2) for gate and verify alike."""
    if raw:
        from kube_noob.debug.cni import parse_cni

        try:
            parse_cni(raw)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc


# Commands whose --version is the cluster's OpenShift version: read by kube_noob.versions here, once, so a value is
# taken or refused the same way on every one of them and by every tool (G277).
_OCP_VERSION_COMMANDS = frozenset({"known-issues", "diagnose", "insight", "ticket", "gate"})


def _takes_ocp_version(a: argparse.Namespace) -> bool:
    return (
        a.cmd in _OCP_VERSION_COMMANDS
        or (a.cmd == "build" and getattr(a, "build_cmd", None) == "diagnose")
        or (a.cmd == "memory" and getattr(a, "memory_cmd", None) == "match")
    )


def _version_flag(value: str, flag: str = "--version") -> str:
    """The version as every reader takes it (``kube_noob.versions``), or exit 2 with the one sentence every command
    and tool uses for a refused version (never a validation dump)."""
    from kube_noob.versions import is_version, refusal

    if not is_version(value):
        raise ConfigError(refusal(flag))
    return value


# --- verdict receipts ---------------------------------------------------------------------------------------------


def _receipt_target(a: argparse.Namespace) -> Path | None:
    """The path ``--receipt`` names, refused if it is the stream the report uses.

    A receipt and a report are two documents. Written to one stream they arrive as one file holding both, which no
    reader can split and `receipt verify` refuses -- so `--receipt -` is a configuration error with the reason,
    rather than a file somebody discovers is unusable later (exit 2).
    """
    target = getattr(a, "receipt", None)
    if target is None:
        return None
    if target == "-":
        raise ConfigError(
            "--receipt takes a path: a receipt is a second document and stdout already carries the report, so the "
            "two cannot share one stream"
        )
    return Path(target)


def _receipt_written(target: Path) -> None:
    """One line on stderr, where the other notices go, saying what the file is and what it does not prove.

    Said once at the only moment the user is certainly looking: a reader who meets "receipt" for the first time in
    a compliance pack will read it as a signature, and the caveat living only inside the JSON is the defect where
    a limitation exists in one format and not the one a person actually sees.
    """
    print(
        f"wrote {target}: a verdict receipt. SHA-256, unsigned -- it proves that the same inputs give the same "
        f"verdict and proves nothing about who produced it. Check it with `kube-noob receipt verify {target}`.",
        file=sys.stderr,
    )


def _control_roll_up(summary: Any) -> dict[str, int]:
    """Every control bucket summed, from whichever shape the caller's report carries.

    The per-rule coverage record is not on the audit document, so the receipt carries what the shipped report does
    publish rather than a number it would have to re-derive. ``controlSummary`` is a mapping with a ``controls``
    list; a caller that hands the list itself is accepted too, because this reader meeting a shape it does not
    recognise must produce a number it can defend or say nothing -- and silently returning five zeros is neither.
    """
    rows = summary.get("controls") if isinstance(summary, dict) else summary
    if not isinstance(rows, list):
        return {}
    out = {"findings": 0, "excepted": 0, "withheld": 0, "clean": 0, "notEvaluated": 0}
    for entry in rows:
        if not isinstance(entry, dict):
            continue
        for key in out:
            value = entry.get(key)
            if isinstance(value, int):
                out[key] += value
    return out


def _audit_inputs(
    a: argparse.Namespace, text: str, sources: Sequence[tuple[str, int]], bad: list[dict[str, str]]
) -> tuple[list[dict[str, Any]], str, list[tuple[str, str]]]:
    """Every file this audit read or could not read, bound by the digest of its bytes; the input mode; the set."""
    from kube_noob import receipt as rc

    base = Path(a.file) if isinstance(a.file, str) and a.file != "-" and Path(a.file).is_dir() else None
    mode = "stdin" if a.file == "-" else ("directory" if base is not None else "file")
    entries: list[dict[str, Any]] = []
    pairs: list[tuple[str, str]] = []
    if mode == "stdin":
        entries.append(
            rc.text_input(
                "-",
                text,
                order=0,
                role="manifest",
                not_retrievable="read from standard input: its bytes are not a file to read again",
            )
        )
        return entries, mode, [("-", str(entries[0]["sha256"]))]
    for order, (path, _line) in enumerate(sources):
        given = str(base / path) if base is not None else path
        entry = rc.file_input(given, order=order, role="manifest")
        entry["member"] = path
        entries.append(entry)
        pairs.append((path, str(entry.get("sha256"))))
    for order, b in enumerate(bad, start=len(sources)):
        given = str(base / b["path"]) if base is not None else b["path"]
        entry = rc.file_input(given, order=order, role="manifest-not-read")
        entry["member"] = b["path"]
        entries.append(entry)
        pairs.append((b["path"], str(entry.get("sha256"))))
    return entries, mode, pairs


def _write_audit_receipt(
    a: argparse.Namespace,
    s: Settings,
    target: Path,
    rep: dict[str, Any],
    text: str,
    sources: Sequence[tuple[str, int]],
    bad: list[dict[str, str]],
    exit_code: int,
    started: float,
) -> None:
    from kube_noob import receipt as rc

    inputs, mode, pairs = _audit_inputs(a, text, sources, bad)
    if a.exceptions:
        inputs.append(rc.file_input(a.exceptions, order=len(inputs), role="exceptions"))
    settings = {
        "platform": rep.get("platform"),
        "platformVersion": a.pversion,
        "cni": a.cni,
        "failOn": a.fail_on,
        "minSeverity": a.min_severity,
        "partialBundle": _partial_input(a),
        "allowedRegistries": sorted(s.audit.allowed_registries),
        "exceptions": a.exceptions,
        "skipUnreadable": bool(getattr(a, "skip_unreadable", False)),
        "inputMode": mode,
        "fileArgument": a.file,
    }
    resources, resources_withheld = rc.capped(list(rep.get("resources") or []))
    assumptions, assumptions_withheld = rc.capped(list(rep.get("assumptions") or []), 60)
    scope = {
        "inputsRead": len(sources),
        "inputsNotRead": [{"path": b["path"], "why": b["why"]} for b in bad],
        "inputsSkipped": [],
        "inputSetDigest": rc.input_set_digest(pairs),
        "documents": len(rep.get("resources") or []),
        "resources": resources,
        "resourcesWithheld": resources_withheld,
        "assumptions": assumptions,
        "assumptionsWithheld": assumptions_withheld,
        "notRun": [],
        "controlCoverage": _control_roll_up(rep.get("controlSummary")),
        "notCheckedBeyond": rep.get("notCheckedBeyond"),
        # The three records that make a report undetermined (G272), recorded whether or not any is present so a
        # reader cannot tell a receipt that withheld them from one written before they existed. `declined` is
        # rule -> why, `notEvaluated` rule -> why, `notAudited` the objects nothing read.
        "declinedRules": dict(sorted((rep.get("declined") or {}).items())),
        "notEvaluatedRules": dict(sorted((rep.get("notEvaluated") or {}).items())),
        "notAudited": list(rep.get("notAudited") or []),
    }
    verdict = rc.verdict(
        counts=dict(rep["summary"]["counts"]),
        score=rep["summary"].get("score"),
        undetermined=rc.audit_undetermined(rep),
        exit_code=exit_code,
        findings=list(rep.get("findings") or []),
        excepted=list(rep.get("excepted") or []),
    )
    rc.write(
        target,
        rc.build(
            command="audit",
            inputs=inputs,
            settings=settings,
            scope=scope,
            verdict=verdict,
            replay={"supported": True, "notSupportedBecause": None},
            duration_ms=int((time.monotonic() - started) * 1000),
        ),
    )


_GATE_UNREPLAYABLE = (
    ("chart", "a Helm chart was rendered by `helm template`; the rendered bytes are not a file this receipt binds"),
    ("containerfile", "a Containerfile was audited as a build, which reads its build context"),
    (
        "scanner_report",
        "a vulnerability scanner report was read, and its verdict also rests on the local advisory "
        "and KEV data in kube-noob's data directory, which is not an input this receipt binds",
    ),
    ("sarif_report", "a SARIF report was read, and whether its findings ship rests on the build context"),
    ("vex", "a VEX document was read"),
    ("kev", "a KEV catalogue was read"),
)


def _write_gate_receipt(
    a: argparse.Namespace,
    s: Settings,
    target: Path,
    report: dict[str, Any],
    sources: list[Any],
    exit_code: int,
    started: float,
) -> None:
    from kube_noob import receipt as rc
    from kube_noob.gate import verdict_word as gate_verdict_word

    inputs: list[dict[str, Any]] = []
    pairs: list[tuple[str, str]] = []
    for order, src in enumerate(sources):
        if src.chart is not None:
            entry = rc.text_input(
                src.uri,
                src.text,
                order=order,
                role="rendered-chart",
                not_retrievable=f"rendered from {src.chart} by `helm template`: the bytes are not a file",
            )
        elif src.uri == "stdin":
            entry = rc.text_input(
                "-",
                src.text,
                order=order,
                role="manifest",
                not_retrievable="read from standard input: its bytes are not a file to read again",
            )
        else:
            entry = rc.file_input(src.uri, order=order, role="manifest" if not src.skip else "manifest-skipped")
        inputs.append(entry)
        if src.chart is None and src.uri != "stdin":
            pairs.append((str(entry["path"]), str(entry.get("sha256"))))
    for order, path in enumerate(a.containerfile, start=len(inputs)):
        inputs.append(rc.file_input(path.split("=")[0].split(",")[0], order=order, role="containerfile"))
    if a.exceptions:
        inputs.append(rc.file_input(a.exceptions, order=len(inputs), role="exceptions"))
    reasons = [
        why
        for flag, why in _GATE_UNREPLAYABLE
        if getattr(a, flag, None) or (flag == "chart" and any(x.chart for x in sources))
    ]
    settings = {
        "platform": report.get("platform"),
        "platformVersion": report.get("version"),
        "cni": a.cni,
        "failOn": report.get("failOn"),
        "minSeverity": None,
        "partialBundle": False,
        "allowedRegistries": [],
        "exceptions": a.exceptions,
        "skipUnreadable": bool(getattr(a, "skip_unreadable", False)),
        "inputMode": "gate",
        "fileArguments": list(a.file),
        "namespace": a.namespace,
        "chartPath": a.chart_path,
    }
    scope = {
        "inputsRead": len(report.get("files") or []),
        "inputsNotRead": [{"path": u["file"], "why": u["why"]} for u in report.get("unreadable") or []],
        "inputsSkipped": [{"path": u["file"], "why": u["why"]} for u in report.get("skipped") or []],
        "inputSetDigest": rc.input_set_digest(pairs),
        "documents": len(report.get("resources") or []),
        "resources": rc.capped(list(report.get("resources") or []))[0],
        "resourcesWithheld": rc.capped(list(report.get("resources") or []))[1],
        # The gate report carries the audit's assumptions and how many findings an exception removed; a receipt
        # that wrote `[]` and nothing was recording "none" for a thing it had not looked at (G359).
        "assumptions": rc.capped(list(report.get("assumptions") or []), 60)[0],
        "assumptionsWithheld": rc.capped(list(report.get("assumptions") or []), 60)[1],
        "exceptedFindings": report.get("excepted"),
        "notRun": list(report.get("notRun") or []),
        "controlCoverage": _control_roll_up(report.get("controlSummary")),
        "notCheckedBeyond": None,
        "declinedRules": dict(sorted((report.get("declined") or {}).items())),
        "notEvaluatedRules": dict(sorted((report.get("notEvaluated") or {}).items())),
        "notAudited": list(report.get("notAudited") or []),
        # The gate's own headline word, which is `incomplete` and never `passed` while the audit under it reached
        # no verdict (G272). Recorded beside the exit code so the two cannot be read apart.
        "gateVerdict": gate_verdict_word(report),
    }
    verdict = rc.verdict(
        counts=dict(report.get("counts") or {}),
        score=None,
        undetermined=rc.gate_undetermined(report),
        exit_code=exit_code,
        findings=list(report.get("findings") or []),
    )
    rc.write(
        target,
        rc.build(
            command="gate",
            inputs=inputs,
            settings=settings,
            scope=scope,
            verdict=verdict,
            replay={
                "supported": not reasons,
                "notSupportedBecause": "; ".join(reasons) or None,
            },
            duration_ms=int((time.monotonic() - started) * 1000),
        ),
    )


def _replay_audit(payload: dict[str, Any], s: Settings, base: Path | None) -> dict[str, Any]:
    from kube_noob import receipt as rc
    from kube_noob import toolkit as tk

    settings = payload["settings"]
    given = settings.get("fileArgument")
    if settings.get("inputMode") == "stdin" or not isinstance(given, str):
        raise rc.CannotCheck("replay", given, "the input was standard input: its bytes are not a file to read again")
    args = argparse.Namespace(file=str(base / given) if base is not None and not Path(given).is_absolute() else given)
    try:
        text, bad, sources = _manifest_sources(args)
    except (ConfigError, OSError) as exc:
        raise rc.CannotCheck("replay", given, f"the input could not be read again: {exc}") from exc
    root = Path(args.file) if Path(args.file).is_dir() else None

    def _pair(member: str) -> tuple[str, str]:
        path = root / member if root is not None else Path(member)
        return (member if root is not None else str(given), rc.sha256_bytes(path.read_bytes()))

    try:
        pairs = [_pair(p) for p, _ in sources] + [_pair(b["path"]) for b in bad]
    except OSError as exc:
        raise rc.CannotCheck("replay", given, f"an input could not be read again: {exc}") from exc
    if rc.input_set_digest(pairs) != payload["scope"].get("inputSetDigest"):
        raise rc.CannotCheck(
            "replay",
            given,
            f"the set of files under {given} is not the set this receipt binds: it read "
            f"{payload['scope'].get('inputsRead')} file(s) and {len(sources)} are there now, or one of them is not "
            "the file it was. A receipt binds the files it read; it cannot answer for a file added since.",
        )
    exceptions = None
    for entry in payload.get("inputs") or []:
        if entry.get("role") == "exceptions":
            exceptions = Path(str(entry.get("resolvedPath") or entry.get("path"))).read_text(encoding="utf-8")
    registries = list(settings.get("allowedRegistries") or [])
    live = s.model_copy(update={"audit": s.audit.model_copy(update={"allowed_registries": registries})})
    kit = tk.Toolkit(live)
    try:
        rep = kit.audit(
            tk.AuditIn(
                manifests=text,
                platform=str(settings.get("platform") or "kubernetes"),
                version=settings.get("platformVersion"),
                min_severity=str(settings.get("minSeverity") or "low"),
                exceptions=exceptions,
                partial_bundle=bool(settings.get("partialBundle")),
                cni=settings.get("cni"),
            )
        )
    except (KubeNoobError, ValueError) as exc:
        raise rc.CannotCheck("replay", given, f"re-running the audit was refused: {exc}") from exc
    rep["unreadable"] = bad
    exit_code = rc.audit_exit_code(rep, str(settings.get("failOn") or "high"))
    if bad and not settings.get("skipUnreadable"):
        exit_code = 5
    return rc.verdict(
        counts=dict(rep["summary"]["counts"]),
        score=rep["summary"].get("score"),
        undetermined=rc.audit_undetermined(rep),
        exit_code=exit_code,
        findings=list(rep.get("findings") or []),
        excepted=list(rep.get("excepted") or []),
    )


def _replay_gate(payload: dict[str, Any], s: Settings, base: Path | None) -> dict[str, Any]:
    from kube_noob import gate
    from kube_noob import receipt as rc
    from kube_noob.audit.exceptions import ExceptionsError

    settings = payload["settings"]
    files = [str(f) for f in settings.get("fileArguments") or []]
    if base is not None:
        files = [str(base / f) if not Path(f).is_absolute() else f for f in files]
    try:
        sources = gate.collect(files, _read)
    except (gate.GateError, OSError) as exc:
        raise rc.CannotCheck("replay", files, f"the inputs could not be read again: {exc}") from exc
    try:
        pairs = [
            (s_.uri, rc.sha256_bytes(Path(s_.uri).read_bytes()))
            for s_ in sources
            if s_.chart is None and s_.uri != "stdin"
        ]
    except OSError as exc:
        raise rc.CannotCheck("replay", files, f"an input could not be read again: {exc}") from exc
    if rc.input_set_digest(pairs) != payload["scope"].get("inputSetDigest"):
        raise rc.CannotCheck(
            "replay",
            files,
            "the set of files the gate would read now is not the set this receipt binds, so the same question is "
            "not being asked",
        )
    exceptions = None
    for entry in payload.get("inputs") or []:
        if entry.get("role") == "exceptions":
            exceptions = Path(str(entry.get("resolvedPath") or entry.get("path"))).read_text(encoding="utf-8")
    try:
        report = gate.run(
            sources,
            platform=str(settings.get("platform") or "kubernetes"),
            version=settings.get("platformVersion"),
            exceptions=exceptions,
            fail_on=str(settings.get("failOn") or "high"),
            chart_path=settings.get("chartPath"),
            data_dir=s.data_dir,
            cni=settings.get("cni"),
            default_namespace=settings.get("namespace"),
            repo=Path.cwd(),
            # The waiver is part of the question: `gate.run` marks an unread file `acceptedBy` when the caller
            # passed the flag, and `incomplete` and the exit code are read from that row (G340, G359).
            skip_unreadable=bool(settings.get("skipUnreadable")),
        )
    except (gate.GateError, ExceptionsError) as exc:
        raise rc.CannotCheck("replay", files, f"re-running the gate was refused: {exc}") from exc
    return rc.verdict(
        counts=dict(report.get("counts") or {}),
        score=None,
        undetermined=rc.gate_undetermined(report),
        exit_code=rc.gate_exit_code(report),
        findings=list(report.get("findings") or []),
    )


def _receipt_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob import receipt as rc

    # Named rather than assumed: argparse requires a subcommand today, and a second one added later must not fall
    # through to `verify` and report a different question's answer under its exit code.
    if a.receipt_cmd != "verify":
        raise ConfigError(f"unknown receipt command {a.receipt_cmd!r}; this kube-noob has `receipt verify`")
    doc = rc.load(Path(a.path))
    base = Path(a.base) if getattr(a, "base", None) else None
    command = str((doc["payload"] or {}).get("command") or "")
    replays = {"audit": _replay_audit, "gate": _replay_gate}

    def replay(payload: dict[str, Any]) -> dict[str, Any]:
        fn = replays.get(command)
        if fn is None:
            raise rc.CannotCheck(
                "replay",
                command or "(unstated)",
                f"this kube-noob ({__version__}) replays {', '.join(sorted(replays))}; it has no replay for "
                f"{command!r}, so the verdict cannot be checked here",
            )
        return fn(payload, s, base)

    answer = rc.verify(doc, replay=replay, base=base)
    if a.format == "text":
        _tprint(rc.summary_line(answer))
        for entry in answer["cannotCheck"]:
            _tprint(f"  cannot check the {entry['what']} {entry['which']}: {entry['why']}")
        for entry in answer["differs"]:
            _tprint(f"  {entry['field']}: the receipt says {entry['receipt']!r}, re-running gives {entry['rerun']!r}")
        _tprint(f"integrity: SHA-256, unsigned. This checks {rc.PROVES}.")
    else:
        _emit(answer, fmt)
    return rc.STATUS_EXIT[answer["status"]]


def _gate_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    _check_cni(getattr(a, "cni", None))
    from kube_noob import gate
    from kube_noob.audit.exceptions import ExceptionsError
    from kube_noob.audit.model import blocked_manifests, open_unread
    from kube_noob.code import builds as cb

    receipt_target = _receipt_target(a)
    started = time.monotonic()
    repo = Path.cwd()
    containerfiles: list[tuple[str, str]] = []
    code_builds = []
    unknown: list[str] = []
    for spec in a.containerfile:
        try:
            b = cb.load_one(spec, repo)
        except cb.BuildSpecError as err:  # still audited; code shipping through it is unknown
            try:
                path = cb.parse_spec(spec, repo).path
            except cb.BuildSpecError:
                path = spec
            containerfiles.append((path, _read(path)))
            unknown.append(str(err))
            continue
        containerfiles.append((b.containerfile, b.text))
        code_builds.append(b)
    try:
        sources = gate.collect(a.file, _read) + gate.render(
            a.chart,
            a.values,
            a.namespace or "default",
            platform=a.platform or s.default_platform,
            version=a.pversion,
        )
        report = gate.run(
            sources,
            containerfiles=containerfiles,
            code_builds=code_builds,
            unknown_builds=unknown,
            repo=repo,
            platform=a.platform or s.default_platform,
            version=a.pversion,
            exceptions=_read(a.exceptions) if a.exceptions else None,
            exceptions_file=gate.uri_of(a.exceptions) if a.exceptions and a.exceptions != "-" else None,
            fail_on=a.fail_on,
            chart_path=a.chart_path,
            data_dir=s.data_dir,
            scanner_reports=[(p, _read(p)) for p in a.scanner_report],
            vex_paths=[Path(v) for v in a.vex],
            kev_path=Path(a.kev) if a.kev else None,
            trust_report_vex=a.trust_report_vex,
            sarif_reports=[(p, _read(p)) for p in a.sarif_report],
            source_roots=[str(Path.cwd().resolve()), *(r.rstrip("/") for r in a.source_root if r.startswith("/"))],
            cni=a.cni,
            default_namespace=_dns_label(a.namespace),
            skip_unreadable=a.skip_unreadable,
        )
    except gate.Unrendered as exc:
        # Not a usage error: there was something to check and it was not read, which is 5 (G445).
        print(_error_line(f"error: {exc}"), file=sys.stderr)
        return 5
    except (gate.GateError, ExceptionsError) as exc:
        raise ConfigError(str(exc)) from exc
    gate.write(report, sarif_path=a.sarif, summary=a.summary, quality=a.codequality)
    _write_html(a.html, report)
    if getattr(a, "github_annotations", False):
        # Before the report, and on stdout: Actions reads workflow commands from the step's output, and a caller
        # parsing --format json filters the `::` lines (the test does exactly that).
        for line in gate.github_annotations(report):
            _workflow_command(line)
    quiet_pass = getattr(a, "quiet", False) and report["passed"]
    if getattr(a, "oscal", False):
        from kube_noob.oscal import assessment_results, check_import_ap

        # The flag REPLACES the gate report, the same way it does for `audit`. SARIF and the Markdown summary
        # are still written to their files, because those are paths the caller asked for.
        check_import_ap(a.oscal_import_ap)
        if not quiet_pass:
            _emit(assessment_results(report, import_ap=a.oscal_import_ap), "json" if a.format == "text" else fmt)
    elif a.format == "text":
        if not quiet_pass:
            _tprint(gate.markdown(report, top=50))
    elif not quiet_pass:
        _emit(report, fmt)
    # Decided once, before the receipt is written, by the one rule a replay also reads (`receipt.gate_exit_code`):
    # the receipt records the code this function returns, including the 5 for a file the walk declined (G359).
    rc = receipt_module.gate_exit_code(report)
    if receipt_target is not None:
        _write_gate_receipt(a, s, receipt_target, report, sources, rc, started)
        _receipt_written(receipt_target)
    unread = open_unread(report)
    if unread:
        _refuse_unreadable([{"path": u["path"], "why": u["why"]} for u in unread])
        return rc
    # Beside the `unreadable` branch, and with no flag that waves it through: a file the walk declined to read is
    # not a policy violation (1) and not a clean result (0), and the fix for a key spelled wrong is to spell it
    # right, not to pass a flag. `--skip-unreadable` answers a different question (G126, G325).
    blocked = blocked_manifests(report)
    if blocked:
        for entry in blocked:
            print(f"error: {entry['file']}: {entry['why']}", file=sys.stderr)
        print(
            f"error: {len(blocked)} file(s) were not read as manifests, so this is not a clean result; each line "
            "above says what to correct or what to pass instead",
            file=sys.stderr,
        )
    return rc


def _verify_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob import gate, verify
    from kube_noob.audit.exceptions import ExceptionsError
    from kube_noob.hook import tolerant_streams

    tolerant_streams()
    if bool(a.file) == (a.change_command is not None):
        raise ConfigError("pass the change as manifests (-f) or as a command line (--command), one of the two")
    platform = a.platform or s.default_platform
    common: dict[str, Any] = {
        "platform": platform,
        "version": a.pversion,
        "fail_on": a.fail_on,
        "exceptions": _read(a.exceptions) if a.exceptions else None,
        "cni": a.cni,
    }
    _check_cni(a.cni)
    try:
        # /dev/null is the empty baseline: every finding of the change is new.
        named = [p for p in a.against if p != os.devnull]
        against = verify.collect(named, _read) if named else ([] if a.against else None)
        if a.change_command is not None:
            plan = verify.plan(a.change_command, cwd=Path.cwd(), platform=platform, version=a.pversion)
            result = verify.evaluate(plan.sources, against=against, command=plan, from_command=True, **common)
        else:
            result = verify.evaluate(verify.collect(a.file, _read), against=against, **common)
    except gate.Unrendered as exc:
        print(_error_line(f"error: {exc}"), file=sys.stderr)
        return 5
    except (gate.GateError, verify.VerifyError, ExceptionsError) as exc:
        raise ConfigError(str(exc)) from exc
    if a.format == "text":
        _tprint(verify.text(result))
    else:
        _emit(result, fmt)
    return verify.exit_code(result, a.allow_undetermined)


def _seconds_apart(text: str) -> float:
    try:
        n = float(text)
    except ValueError:
        n = -1.0
    if not 0 <= n <= 600:
        raise argparse.ArgumentTypeError("a number of seconds from 0 to 600")
    return n


def _hook_unseen(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob hook unseen` (G627)."""
    from kube_noob import proof, unseen

    ran = unseen.of_cluster(unseen.commands(proof.Book(_settings(a).data_dir).dir), a.cluster)
    log = unseen.read(line for f in a.audit_log for line in _read(f).split("\n"))
    account = a.account or unseen.the_account(ran, log, a.skew)
    result = unseen.compare(ran, log, account, a.skew)
    if a.format == "text":
        _tprint(unseen.text(result))
    else:
        _emit(result, fmt)
    return unseen.exit_code(result)


def _hook_proof(a: argparse.Namespace) -> int:
    """`kube-noob hook before` and `hook after` (G617). Exit 0 whatever happens, and words only for a wrong prediction:
    an error is shown with KUBE_NOOB_DEBUG set, since an agent would take it for an answer."""
    said = ""
    try:
        from kube_noob import hook, hook_proof, proof

        if os.environ.get(hook.OFF_ENV, "").strip().lower() != "off":
            _global_defaults(a)
            raw = sys.stdin.buffer.read(hook_proof.MAX_INPUT + 1)
            s = _settings(a)
            if not s.cluster.enabled:
                raise ConfigError("it reads the cluster (read-only): pass --cluster-enabled")
            book = proof.Book(s.data_dir)
            if a.hook_cmd == "before":
                hook_proof.before(raw, book, lambda context: _live_world(s, context), _files_of)
            else:
                said = hook_proof.after(raw, book, lambda context: _live_world(s, context)[0])
    except Exception as exc:  # noqa: BLE001 - it keeps a record and must not disturb the agent's command
        if _debug():
            with contextlib.suppress(Exception):
                print(f"kube-noob hook {a.hook_cmd}: {_error_line(f'{type(exc).__name__}: {exc}')}", file=sys.stderr)
    with contextlib.suppress(Exception):
        sys.stdout.write(said)  # one JSON document of kube-noob's own making; every name in it went through one_line
        sys.stdout.flush()
    return 0


def _hook_install(a: argparse.Namespace, fmt: str) -> int:
    from kube_noob import hook

    named = [n for n, on in (("claude-code", a.claude_code), ("codex", a.codex)) if on]
    try:
        agents = named or hook.installed_agents(Path.home(), os.environ)
    except hook.InstallError as exc:
        raise ConfigError(str(exc)) from exc
    if not agents:
        raise ConfigError("no Claude Code or Codex folder in your home folder: name one with --claude-code or --codex")
    scope = a.scope or ("project" if named else "user")
    results: list[dict[str, Any]] = []
    failed: list[str] = []
    for agent in agents:
        try:
            results.append(_hook_install_one(a, agent, scope))
        except (hook.InstallError, OSError, UnicodeError) as exc:
            failed.append(f"{hook.AGENTS[agent]}: {exc}" if len(agents) > 1 else str(exc))
    for r in results:
        if a.format == "text":
            _hook_install_text(r)
    if a.format != "text" and results:
        docs = [{k: v for k, v in r.items() if len(agents) > 1 or k != "agent"} for r in results]
        _emit(docs[0] if len(agents) == 1 else {"agents": docs}, fmt)
    if failed:
        # One agent's broken file does not stop the other's install, and is never read as done.
        raise ConfigError("not installed for " + "; ".join(failed) if len(agents) > 1 else failed[0])
    return 0


def _hook_install_one(a: argparse.Namespace, agent: str, scope: str) -> dict[str, Any]:
    from kube_noob import hook

    path = hook.settings_path(scope, Path.cwd(), Path.home(), agent, os.environ)
    options = hook.Options(
        platform=a.platform,
        version=a.pversion,
        fail_on=a.fail_on,
        executable=hook.current_executable(),
        agent=agent,
        prove=a.prove,
    )
    flags = options.args() + (" --prove" if a.prove else "")
    proves = {"prove": True} if a.prove else {}
    exe = Path(options.executable)
    if a.write and agent == "codex" and not exe.is_absolute():
        # Codex runs the command when a hook cannot start, or when PATH finds another program of that name.
        raise hook.InstallError("the path of this kube-noob was not found; run the installed `kube-noob` command")
    if exe.is_absolute() and Path.cwd().resolve() in exe.parents:
        print(
            f"note: {exe} is inside this project, so an agent working here can change it; install kube-noob outside "
            "it (pipx install kube-noob) and run this again",
            file=sys.stderr,
        )
    if a.write:
        return {"agent": agent, "file": str(path), "changed": hook.write_settings(path, options), **proves}
    return {
        "agent": agent,
        "file": str(path),
        "merge": hook.whole_snippet(options),
        "write": f"kube-noob hook install --{agent} --{scope}{flags} --write",
        **proves,
    }


def _hook_install_text(r: dict[str, Any]) -> None:
    codex = r["agent"] == "codex"
    if "changed" in r:
        done = f"added the kube-noob PreToolUse hook to {r['file']}"
        _tprint(done if r["changed"] else f"{r['file']} already has the hook; unchanged")
    else:
        _tprint(f"Merge this into {r['file']} (keep any hooks already there), or let kube-noob merge it:")
        _tprint(f"  {r['write']}")
        sys.stdout.flush()
        _emit(r["merge"], "json")  # a document: past the text boundary, so it pastes into settings as it is
    if r.get("prove"):
        _tprint(
            "Each change plan models is also predicted and checked: this reads the cluster (read-only) and keeps a "
            "record on this machine. See it with kube-noob prove --record."
        )
    if codex:
        _tprint("Codex skips a new hook until you trust it: run /hooks in Codex. Until then nothing is checked.")
    elif "merge" in r:
        _tprint("Needs Claude Code v2.1.295 or later for onFailure; the hook itself blocks with exit 2 on error.")


def _build_cmd(a: argparse.Namespace, kit: Any, fmt: str) -> int:
    from kube_noob import toolkit as tk
    from kube_noob.build import containerfile as cf
    from kube_noob.build import image, oci

    if a.build_cmd == "diagnose":
        text = _read(a.file)
        out = kit.build_diagnose(
            tk.BuildDiagnoseIn(log=text[-tk.MAX_BUILD_LOG :], platform=a.platform, version=a.pversion)
        )
        if a.format == "text":
            step = out["failingStep"]
            cause = out["cause"]
            _tprint(f"system: {out['system']}, {out['steps']} steps")
            _tprint(f"failing step: {step['name']} ({step['why']})" if step else f"failing step: {out.get('note')}")
            if step and step.get("command"):
                _tprint(f"  command: {step['command']}")
            if cause:
                _tprint(f"cause: {cause['class']} ({cause['confidence']}): {cause['meaning']}")
            else:
                _tprint(f"cause: not recognised. {out.get('causeNote', '')}")
            for e in out["evidence"]:
                _tprint(f"  line {e['line']}: {e['text']}")
            if out["errorTemplate"]:
                _tprint(f"error template {out['errorTemplate']['id']}: {out['errorTemplate']['text'][:200]}")
            for m in out.get("knownIssues", []):
                _tprint(f"reported issue {m.get('id')}: {m.get('title') or m.get('summary')}")
                if m.get("status"):
                    _tprint(f"  {m['status']}")
            from kube_noob.known_issues import coverage_line

            if ki_line := coverage_line(out.get("knownIssuesCoverage"), listed=bool(out.get("knownIssues"))):
                _tprint(ki_line)
            if note := out.get("knownIssuesNote"):
                # The release notes are searched only when the text says it is OpenShift. Without that, the
                # search did not happen -- and printing nothing said it found nothing. Same wording as the
                # must-gather report, which already carried this (G390).
                _tprint(f"known issues: not determined: {_one_line(note)}")
            for m in out.get("memory", []):
                _tprint(f"team memory {m.get('citation') or m.get('id')}: {m.get('symptom')}")
            for f in out["fix"]:
                _tprint(f"fix: {f}")
            for r in out["readOnlyNextSteps"]:
                _tprint(f"read-only: {r}")
        else:
            _emit(out, fmt)
        return 0
    if a.build_cmd == "contents":
        from kube_noob.build import contents

        try:
            held = contents.report(Path(a.image_layout), a.image_platform, a.accept, packages=a.packages)
        except oci.LayoutError as exc:
            raise ConfigError(str(exc)) from exc
        _tprint(contents.text(held)) if a.format == "text" else _emit(held, fmt)
        return contents.exit_code(held)
    if a.build_cmd == "diff":
        from kube_noob.build import diff

        try:
            under = Path(a.base) if a.base else None
            held = diff.report(Path(a.before), Path(a.after), under, a.image_platform, a.accept)
        except oci.LayoutError as exc:
            raise ConfigError(str(exc)) from exc
        _tprint(diff.text(held)) if a.format == "text" else _emit(held, fmt)
        return diff.exit_code(held)
    if a.build_cmd == "fits":
        from kube_noob.build import fits
        from kube_noob.yamlio import load_documents

        with _whole_cluster("build fits"):
            pods = [d.data for _, text in _yaml_files(a.file) for d in load_documents(text) if isinstance(d.data, dict)]
            try:
                held = fits.report(Path(a.image_layout), pods, a.image, a.image_platform, a.accept)
            except oci.LayoutError as exc:
                raise ConfigError(str(exc)) from exc
        _tprint(fits.text(held)) if a.format == "text" else _emit(held, fmt)
        return fits.exit_code(held)
    if a.build_cmd == "analytics":
        from kube_noob.build import analytics

        if not 1 <= a.top <= 200:
            raise ConfigError("--top must be 1-200")
        try:
            out = analytics.analyse(analytics.load_history(Path(a.history)), top=a.top)
        except analytics.HistoryError as exc:
            raise ConfigError(str(exc)) from exc
        if a.format == "text":
            _tprint(
                f"{out['runs']} runs of {out['commits']} commits, {out['from'][:10]} to {out['to'][:10]}: "
                + ", ".join(f"{n} {k}" for k, n in sorted(out["conclusions"].items()))
            )
            _tprint(f"flaky tests ({len(out['flakyTests'])}):")
            for f in out["flakyTests"]:
                how = "rerun within a run" if f["rerunInRun"] and not f["commits"] else f"{len(f['commits'])} commit(s)"
                _tprint(f"  {f['test']}  ({how}, {f['failures']} failures)")
            for f in out["failingTests"]:
                _tprint(f"failing, not flaky: {f['test']} ({f['failures']} failures)")
            if out["flakyRuns"]:
                _tprint(f"commits with a failed and a successful run: {len(out['flakyRuns'])}")
            _tprint("slowest steps (mean, p90, trend):")
            for r in out["slowestSteps"]:
                trend = f"{r['trendPercent']:+.1f}%" if r["trendPercent"] is not None else "n/a"
                _tprint(f"  {r['job']} / {r['step']}: {r['meanSeconds']} s, p90 {r['p90Seconds']} s, {trend}")
            for week, counts in out["failureClasses"].items():
                _tprint(f"failures {week}: " + ", ".join(f"{n} {c}" for c, n in counts.items()))
        else:
            _emit(out, fmt)
        return 0
    if a.build_cmd == "history":
        from kube_noob.build import github_history

        try:
            done = github_history.fetch(
                kit.settings, a.github, Path(a.output), workflow=a.workflow, branch=a.branch, max_runs=a.max_runs
            )
        except github_history.HistoryFetchError as exc:
            raise ConfigError(str(exc)) from exc
        _emit(done, fmt) if a.format != "text" else _tprint(
            f"wrote {done['attempts']} run attempts of {done['runs']} runs to {done['folder']} ({done['requests']} "
            "requests)"
        )
        return 0
    if not a.file and not a.image_layout:
        raise ConfigError("pass the Containerfile with -f, an image with --image-layout, or both")
    try:
        rep = image.audit(
            _read(a.file) if a.file else None,
            context=Path(a.context) if a.context else None,
            manifests=_read(a.manifests) if a.manifests else None,
            layout=Path(a.image_layout) if a.image_layout else None,
            platform=a.image_platform,
        )
    except (cf.ContainerfileError, oci.LayoutError) as exc:
        raise ConfigError(str(exc)) from exc
    if a.format == "text":
        c = rep["counts"]
        _tprint(", ".join(f"{n} {sev}" for sev, n in c.items() if n) or "no findings")
        for f in rep["findings"]:
            where = f"line {f['line']}" if f.get("line") else (f"layer {f['layer']}" if f.get("layer") else "image")
            _tprint(f"  [{f['severity'].upper():8}] {f['ruleId']} {where}: {f['message']}")
            _tprint(f"      fix: {f['fix']}")
        for n in rep["notChecked"]:
            _tprint(f"not checked: {n}")
        for n in (rep.get("image") or {}).get("notRead", []):
            _tprint(f"not read: {n}")
    else:
        _emit(rep, fmt)
    return 1 if cf.failed(rep, a.fail_on) else 0


def _rhacs_asked(a: argparse.Namespace) -> tuple[Any, list[Any], list[tuple[str, str]]]:
    """The policies and the objects that `rhacs check` and `rhacs runtime` are given (G691), and what of the files
    cannot be read as one object."""
    from kube_noob import rhacs, rhacs_run

    try:
        raw = rhacs_run.raw_policies(_yaml_or_json_files(a.policies)) if a.policies else rhacs_run.bundled()
        policies = rhacs_run.read_policies(raw, a.policy, a.skip, a.disabled)
    except rhacs.RhacsError as exc:
        raise ConfigError(f"rhacs: {exc}") from exc
    if not a.file:
        return policies, [], []
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import fmt_path, load_documents

    objects, twice = [], []
    found = [(name, d) for name, text in _yaml_files(a.file) for d in load_documents(text, as_kubectl=True)]
    refuse_if_no_objects([d for _, d in found])
    for name, d in found:
        if d.duplicate_keys:
            path, line = d.duplicate_keys[0]
            twice.append((f"{name} line {line}", f"the key {fmt_path(path)} is there twice, and the two may differ"))
        objects.append(d.data)
    return policies, objects, twice


def _yaml_or_json_files(paths: list[str]) -> list[tuple[str, str]]:
    """The files of :func:`_yaml_files`, with the JSON ones of a directory, which is what an export is."""
    out = []
    for f in paths:
        if f != "-" and Path(f).is_dir():
            inside = sorted(Path(f).glob("*.json"))
            try:
                out += _yaml_files([f])
            except (ConfigError, ManifestError):
                if not inside:
                    raise
            out += [(str(p), p.read_text(encoding="utf-8")) for p in inside]
        else:
            out += _yaml_files([f])
    return out


def _rhacs_images(a: argparse.Namespace) -> list[Any]:
    """What the scanners' reports of `rhacs check`, `image` and `runtime` say of each image (G726)."""
    from datetime import UTC, datetime

    from kube_noob import rhacs_image
    from kube_noob.vuln import kev

    if a.kev and not a.report:
        raise ConfigError("--kev is held to the reports of images (-r)")
    try:
        exploited = kev.load(Path(a.kev)) if a.kev else None
        now = datetime.now(UTC)
        return [rhacs_image.read(_read(f), f, now, exploited) for f in a.report]
    except (rhacs_image.ImageError, kev.KevError) as exc:
        raise ConfigError(f"rhacs: {exc}") from exc


def _rhacs_run(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob rhacs check`, `rhacs image` and `rhacs runtime` (G691, G726)."""
    from kube_noob import rhacs_run

    if [*getattr(a, "file", []), *a.policies, *a.report].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    if a.rhacs_cmd == "image":
        a.file = []
        policies, _, twice = _rhacs_asked(a)
        report = rhacs_run.images(policies, _rhacs_images(a))
    elif a.rhacs_cmd == "check":
        if a.no_image and a.report:
            raise ConfigError("--no-image leaves out what a report of an image (-r) answers")
        policies, objects, twice = _rhacs_asked(a)
        report = rhacs_run.check(policies, objects, complete=a.complete, cluster=a.cluster, image=not a.no_image,
                                 facts=_rhacs_images(a))  # fmt: skip
    else:
        if not a.events and not a.audit_log and not a.flows:
            raise ConfigError(
                "give Tetragon's export with --events, the API server's audit log with --audit-log, or Hubble's flows "
                "with --flows"
            )
        if a.learned_flows and not a.flows:
            raise ConfigError("--learned-flows is an earlier export that --flows is held to")
        if a.learned and not a.events:
            raise ConfigError("--learned is an earlier export that --events is held to")
        if a.complete and not a.file:
            raise ConfigError("--complete is about manifests (-f)")
        given = [*a.events, *a.audit_log, *a.learned, *a.flows, *a.learned_flows, *a.file, *a.policies, *a.report]
        if given.count("-") > 1:
            raise ConfigError("only one input can come from stdin")
        policies, objects, twice = _rhacs_asked(a)

        def lines(paths: list[str]) -> Iterable[str] | None:
            return (line for f in paths for line in _lines(f)) if paths else None

        report = rhacs_run.runtime(policies, objects, lines(a.events), lines(a.audit_log), learned=lines(a.learned),
                                   complete=a.complete, cluster=a.cluster, facts=_rhacs_images(a), flows=lines(a.flows),
                                   learned_flows=lines(a.learned_flows))  # fmt: skip
    report["notRead"] += [{"object": where, "why": why} for where, why in twice]
    _tprint(rhacs_run.text(report)) if a.format == "text" else _emit(report, fmt)
    return rhacs_run.exit_code(report)


def _rhacs_risk(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob rhacs risk` (G730)."""
    from kube_noob import rhacs_risk

    if a.learned and not a.events:
        raise ConfigError("--learned is an earlier export that --events is held to")
    if [*a.file, *a.policies, *a.report, *a.events, *a.learned].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    policies, objects, twice = _rhacs_asked(a)

    def lines(paths: list[str]) -> Iterable[str] | None:
        return (line for f in paths for line in _lines(f)) if paths else None

    report = rhacs_risk.report(policies, objects, _rhacs_images(a), events=lines(a.events), learned=lines(a.learned),
                               complete=a.complete, cluster=a.cluster)  # fmt: skip
    report["notRead"] += [{"object": where, "why": why} for where, why in twice]
    _tprint(rhacs_risk.text(report)) if a.format == "text" else _emit(report, fmt)
    return rhacs_risk.exit_code(report)


def _rhacs_bypasses(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob rhacs bypasses` (G693)."""
    from kube_noob import re2, rhacs_bypass

    if not a.file and not a.audit_log:
        raise ConfigError("give manifests or an export with -f, the API server's audit log with --audit-log, or both")
    if [*a.file, *a.policies, *a.audit_log].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    try:
        re2.compiled(a.ticket)
    except (re2.Re2Error, re2.Re2Unsupported) as exc:
        raise ConfigError(f"--ticket is a regular expression: {exc}") from exc
    policies, objects, twice = _rhacs_asked(a)
    log = (line for f in a.audit_log for line in _lines(f)) if a.audit_log else None
    report = rhacs_bypass.report(policies, objects, log, ticket=a.ticket, cluster=a.cluster)
    report["notRead"] += [{"object": where, "why": why} for where, why in twice]
    _tprint(rhacs_bypass.text(report)) if a.format == "text" else _emit(report, fmt)
    return rhacs_bypass.exit_code(report)


def _rhacs_report(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob rhacs report` (G695)."""
    from kube_noob import __version__, re2, rhacs_report
    from kube_noob.vuln import layers

    if [*a.file, *a.policies, *a.audit_log, *a.report, a.base].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    try:
        re2.compiled(a.ticket)
        base = layers.read(_read(a.base), a.base) if a.base else None
        images = [layers.report(layers.read(_read(f), f), base) for f in a.report]
    except (re2.Re2Error, re2.Re2Unsupported) as exc:
        raise ConfigError(f"--ticket is a regular expression: {exc}") from exc
    except layers.LayerError as exc:
        raise ConfigError(str(exc)) from exc
    policies, objects, twice = _rhacs_asked(a)
    log = (line for f in a.audit_log for line in _lines(f)) if a.audit_log else None
    report = rhacs_report.build(policies, objects, images, log, ticket=a.ticket, complete=a.complete, cluster=a.cluster)
    report["policies"]["notRead"] += [{"object": where, "why": why} for where, why in twice]
    written = []
    try:
        if a.csv:
            written = [str(Path(a.csv) / n) for n in rhacs_report.write_tables(report, a.csv)]
        if a.output:
            Path(a.output).write_bytes(rhacs_report.html(report, __version__).encode("utf-8"))
            written.insert(0, a.output)
    except OSError as exc:
        raise ConfigError(str(exc)) from exc
    if a.format == "text":
        _tprint(rhacs_report.text(report))
        for name in written:
            _tprint(f"wrote {name}")
    else:
        _emit({**report, "written": written}, fmt)
    return rhacs_report.exit_code(report)


def _exported(files: list[tuple[str, str]]) -> tuple[list[Any], list[str], Any]:
    """The objects of an export, what it lacks, and when the oldest file with a pod in it was written. A bare list, as
    `jq .items` writes it, is opened."""
    from datetime import UTC, datetime

    from kube_noob.yamlio import load_documents

    objects: list[Any] = []
    gaps: list[str] = []
    seen = None
    for name, text in files:
        pods = False
        for d in load_documents(text, as_kubectl=True):
            if d.continues:
                gaps.append(f"{name}: the list is one page of a longer one ({d.continues})")
            for o in d.data if isinstance(d.data, list) else [d.data]:
                if isinstance(o, dict):
                    objects.append(o)
                    pods = pods or (o.get("kind") == "Pod" and "status" in o)
                else:
                    gaps.append(f"{name}: a part of it is no object and was not looked at")
        if pods and name != "-":
            at = datetime.fromtimestamp(Path(name).stat().st_mtime, UTC)
            seen = at if seen is None or at < seen else seen
    return objects, list(dict.fromkeys(gaps)), seen


def _credentials(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob credentials` (G739, G740)."""
    from datetime import UTC, datetime

    from kube_noob import credentials, rotation
    from kube_noob.build.oci import LayoutError
    from kube_noob.containment import runtime
    from kube_noob.vuln.layers import LayerError

    if a.credentials_cmd == "rotate":
        space, slash, name = a.name.rpartition("/")
        if slash and a.namespace and space != a.namespace:
            raise ConfigError(f"{a.name} names another namespace than -n {a.namespace}")
        objects, gaps, seen = _exported(_yaml_or_json_files(a.file))
        r = rotation.study(
            objects, name, space or a.namespace or "default", now=datetime.now(UTC), seen=seen, gaps=gaps,
            changed=runtime.parse_time(a.changed) if a.changed else None, before=a.before, rereads=a.rereads,
        )  # fmt: skip
        _tprint(rotation.text(r)) if a.format == "text" else _emit(r, fmt)
        return rotation.exit_code(r)
    if not (a.file or a.image or a.report):
        raise ConfigError("give something to look at: manifests (-f), an image (--image) or a scanner's report (-r)")
    found = credentials.Found()
    try:
        for f in a.file:
            if f != "-" and Path(f).is_dir():
                credentials.folder(Path(f), found)
            elif f == "-":
                credentials.text_or_objects("stdin", sys.stdin.read(), found)
            elif not Path(f).is_file():
                raise ConfigError(f"{f}: there is no such file")
            else:
                credentials.one_file(Path(f), found)
        for path in a.image:
            credentials.image(Path(path), path, found, a.platform)
        for file in a.report:
            credentials.scanned(_read(file), "stdin" if file == "-" else file, found)
    except (LayoutError, LayerError) as exc:
        raise ConfigError(str(exc)) from exc
    r = credentials.report(found, a.accept)
    _tprint(credentials.text(r)) if a.format == "text" else _emit(r, fmt)
    return credentials.exit_code(r)


def _findings(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob findings` (G733)."""
    import datetime as dt

    from kube_noob import __version__, findings, findings_page, findings_read
    from kube_noob.audit.exceptions import ExceptionsError

    now = dt.datetime.now(dt.UTC)
    within = findings.days(a.within)
    place = Path(a.store)
    given_files = [g.partition("=")[2] if "=" in g and not Path(g).exists() else g for g in a.report]
    taken = {p.resolve() for p in (place, *map(Path, given_files), *([Path(a.accept)] if a.accept else []))}
    for out in (x for x in (a.csv, a.html) if x):
        if Path(out).resolve() in taken:
            raise ConfigError(f"{out} is read by this command or written already: give another name for it")
        taken.add(Path(out).resolve())
    store = findings.Store.load(place)
    if not a.report and not place.exists():
        raise ConfigError(f"{a.store} is not there yet: give a report with -r to begin it")
    looks = []
    for given in a.report:
        name, sep, file = given.partition("=")
        # A file with a = in its own name is that file
        if not sep or Path(given).exists():
            name, file = "", given
        elif not name or not file:
            raise ConfigError(f"-r is a report or NAME=REPORT, and not {given!r}")
        try:
            looks += findings_read.read(_read(file), "stdin" if file == "-" else file, name)
        except UnicodeDecodeError as exc:
            raise ConfigError(f"{file}: no text in UTF-8") from exc
    try:
        entries = findings.accepted(_read(a.accept), now.date()) if a.accept else []
    except ExceptionsError as exc:
        raise ConfigError(f"{a.accept}: {exc}") from exc
    run = findings.update(store, looks, now, a.complete, a.unfiltered) if looks else None
    report = findings.report(
        store, run, now, entries=entries, within=within, fail_on=a.fail_on, only_new=a.only_new
    )  # fmt: skip
    written = []
    try:
        for out, made in ((a.html, findings_page.html), (a.csv, findings_page.table)):
            if out:
                body = made(report, __version__) if made is findings_page.html else findings_page.table(report)
                Path(out).write_bytes(body.encode("utf-8"))
                written.append(out)
        if run and not a.dry_run:
            store.save(place)
    except OSError as exc:
        raise ConfigError(str(exc)) from exc
    if a.format == "text":
        _tprint(findings.text(report))
        for out in written:
            _tprint(f"wrote {out}")
    else:
        _emit({**report, "written": written}, fmt)
    return findings.exit_code(report)


def _vuln_layers(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob vuln layers` (G694)."""
    from kube_noob.vuln import layers

    if [*a.report, a.base].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    try:
        base = layers.read(_read(a.base), a.base) if a.base else None
        found = [layers.report(layers.read(_read(f), f), base) for f in a.report]
    except layers.LayerError as exc:
        raise ConfigError(str(exc)) from exc
    if a.format == "text":
        _tprint("\n\n".join(layers.text(r) for r in found))
    else:
        _emit(found[0] if len(found) == 1 else {"command": "vuln layers", "images": found}, fmt)
    codes = {layers.exit_code(r) for r in found}
    return 1 if 1 in codes else 5 if 5 in codes else 0


def _vuln_db(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob vuln db` (G697)."""
    from kube_noob.vuln import osv

    try:
        told = osv.build([Path(p) for p in a.source], Path(a.output), a.only)
    except (osv.OsvError, OSError) as exc:
        raise ConfigError(str(exc)) from exc
    if a.format == "text":
        for name, at in sorted(told["newest"].items()):
            n = sum(v for k, v in told["ecosystems"].items() if k.partition(":")[0] == name)
            _tprint(f"{name}: {n} packages with advisories, the newest from {at[:10]}")
        if told["unread"]:
            _tprint(f"not read: {told['unread']} files, such as {told['unreadFiles'][0]}")
    else:
        _emit(told, fmt)
    return 5 if told["unread"] else 0


def _vuln_scan(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob vuln scan` (G697)."""
    import json as _j
    from datetime import UTC, datetime, timedelta

    from kube_noob.build.oci import LayoutError
    from kube_noob.vuln import exports, kev, osv, scan

    now = datetime.now(UTC)
    try:
        data = osv.Data.open(Path(a.db))
        try:
            known = kev.load(Path(a.kev)) if a.kev else None
            results = scan.scan(
                Path(a.image), data, name=a.name, platform=a.platform, now=now,
                max_age=timedelta(days=a.max_age), accept=a.accept, kev=known,
            )  # fmt: skip
        finally:
            data.close()
    except (osv.OsvError, scan.ScanError, LayoutError, kev.KevError, OSError) as exc:
        raise ConfigError(str(exc)) from exc

    def write(at: Path, what: dict[str, Any]) -> None:
        at.write_text(_j.dumps(what, indent=1, sort_keys=False) + "\n", encoding="utf-8")
        print(f"wrote {at}", file=sys.stderr)

    for wanted, made in ((a.output, scan.trivy), (a.cyclonedx, lambda r, t: exports.cyclonedx(r, __version__, t))):
        for n, r in enumerate(results if wanted else ()):
            base = Path(wanted)
            tail = r.image.fs.platform.replace("/", "-") or str(n + 1)
            write(base if len(results) == 1 else base.with_name(f"{base.stem}-{tail}{base.suffix}"), made(r, now))
    if a.sarif:
        write(Path(a.sarif), exports.sarif(results, __version__, a.fail_on))
    told = scan.report(results, data, a.fail_on)
    _tprint(scan.text(told)) if a.format == "text" else _emit(told, fmt)
    return scan.exit_code(told)


def _policy_images(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob policy images` (G698)."""
    from datetime import UTC, datetime, timedelta

    from kube_noob import image_gate as gate
    from kube_noob.vuln import coverage, kev
    from kube_noob.vuln import reports as rep
    from kube_noob.yamlio import dump_documents, load_documents

    now, rules = datetime.now(UTC), a.refuse or ["exploited", "critical-fixable"]
    if min(a.grace, a.max_scan_age) < 0 or max(a.grace, a.max_scan_age, a.max_days) > 3650 or a.max_days < 1:
        raise ConfigError("--grace, --max-scan-age and --max-days are numbers of days, up to 3650")
    if [*a.report, *(a.running or [])].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    try:
        found = []
        for path in a.report:
            if path != "-" and Path(path).is_file() and Path(path).stat().st_size > rep.MAX_BYTES:
                raise ConfigError(f"{path}: larger than {rep.MAX_BYTES} bytes")
            found.append(rep.parse(_read(path), path, sanitize.MAX_JSON_DEPTH_FILE))
        known = frozenset(kev.load(Path(a.kev)).entries) if a.kev else frozenset()
        exempt: list[gate.Exemption] = []
        over: list[str] = []
        if a.exemptions:
            exempt, over = gate.exemptions([d.data for d in load_documents(_read(a.exemptions))], now, a.max_days)
        objects = None
        if a.running:
            with _whole_cluster("policy images"):
                read = [d.data for _, text in _yaml_files(a.running) for d in load_documents(text)]
                objects = [o for o in read if isinstance(o, dict)]
        plan = gate.plan(
            found, rules=rules, now=now, exempt=exempt, over=over, exploited=known,
            ages=[coverage.moment(r.says.get("made")) for r in found],
            max_age=timedelta(days=a.max_scan_age) if a.max_scan_age else None, only_scanned=a.only_scanned,
            tags=a.allow_tags, objects=objects, grace=timedelta(days=a.grace), spare=a.exclude_namespace,
            openshift=a.openshift, deny=a.deny,
        )  # fmt: skip
    except (gate.GateError, rep.ReportError, kev.KevError) as exc:
        raise ConfigError(str(exc)) from exc
    if a.output:
        Path(a.output).write_text(dump_documents(plan.documents), encoding="utf-8")
        print(f"wrote {a.output}", file=sys.stderr)
    told = gate.report(plan, rules, a.only_scanned, a.allow_tags, timedelta(days=a.grace))
    _tprint(gate.text(told)) if a.format == "text" else _emit(told, fmt)
    return gate.exit_code(told)


def _programs_of(paths: list[str], named: list[tuple[str, Any]]) -> tuple[list[tuple[str, Any]], list[Any]]:
    """The images given as such, each beside its report where there is one (`kube-noob vuln early --image`)."""
    import json as _j
    from datetime import UTC, datetime

    from kube_noob.build import oci
    from kube_noob.vuln import reports as rep
    from kube_noob.vuln import scan

    out = list(named)
    programs: list[Any] = [None] * len(named)
    for path in paths:
        with scan.layout(Path(path)) as root:
            for fs in oci.each(root, keep=scan._keep, platform=None, absent=[]):
                image = scan.read(fs, fs.annotations.get("io.containerd.image.name") or Path(path).name)
                mine = [
                    i for i, (_, r) in enumerate(named) if {x.rpartition("@")[2] for x in r.image.digests} & fs.digests
                ]
                for i in mine:
                    programs[i] = image.languages
                if not mine:
                    listed = scan.trivy(scan.Result(image, [], image.gaps, [], {}, {}), datetime.now(UTC))
                    one = rep.parse(_j.dumps(listed), path)
                    one.sbom = True  # its packages were read, and no scanner was asked
                    out.append((path, one))
                    programs.append(image.languages)
    return out, programs


def _vuln_act(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob vuln act` (G701)."""
    from datetime import UTC, datetime, timedelta

    from kube_noob import image_gate, rhacs_run
    from kube_noob.vuln import act, early, layers
    from kube_noob.vuln import reports as rep
    from kube_noob.yamlio import dump_documents, load_documents

    if [*a.report, a.base, a.events, *(a.running or [])].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    if not 0 <= a.grace <= 3650:
        raise ConfigError("--grace is a number of days, up to 3650")
    try:
        cve = a.id.upper()
        record, source = None, early.Records()
        for path in a.cve_list:
            for _, raw in source.of(Path(path)):
                doc = early.record(raw)
                if doc and doc["cveMetadata"]["cveId"] == cve:
                    if doc["cveMetadata"]["state"] == "REJECTED":
                        raise act.ActError(f"{cve} was withdrawn")
                    record = doc
        if a.cve_list and record is None:
            raise act.ActError(f"{cve} is not in the records that were given")
        found = []
        for path in a.report:
            text = _read(path)
            r = rep.parse(text, path, sanitize.MAX_JSON_DEPTH_FILE)
            image = None
            with contextlib.suppress(layers.LayerError):
                image = layers.read(text, path)
            found.append((path, r, image))
        objects = None
        if a.running:
            with _whole_cluster("vuln act"):
                read = [d.data for _, text in _yaml_files(a.running) for d in load_documents(text)]
                objects = [o for o in read if isinstance(o, dict)]
        asked = act.Asked(
            cve, record, found, layers.read(_read(a.base), a.base) if a.base else None, objects,
            rhacs_run.read_processes(_read(a.events).splitlines()) if a.events else None,
            [act.shape(s) for s in a.request], timedelta(days=a.grace), a.deny,
        )  # fmt: skip
        told, files = act.act(asked, datetime.now(UTC))
    except (act.ActError, early.EarlyError, rep.ReportError, layers.LayerError, image_gate.GateError) as exc:
        raise ConfigError(str(exc)) from exc
    if a.output:
        folder = Path(a.output)
        folder.mkdir(parents=True, exist_ok=True)
        for name, body in files.items():
            text = body if isinstance(body, str) else dump_documents(body)
            (folder / name).write_text(text, encoding="utf-8")
    else:
        told["files"] = []
    _tprint(act.text(told)) if a.format == "text" else _emit(told, fmt)
    return act.exit_code(told)


def _portal(a: argparse.Namespace) -> int:
    """`kube-noob portal` (G721)."""
    import getpass

    from kube_noob.portal import app
    from kube_noob.portal.store import Store, StoreError

    if bool(a.tls_cert) != bool(a.tls_key):
        raise ConfigError("--tls-cert and --tls-key go together")
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    folder = Path(a.data) if a.data else Path(base) / "kube-noob" / "portal"
    try:
        store = Store(folder)
        if a.reset_password is not None:
            user = store.user(a.reset_password)
            if user is None:
                raise StoreError(f"there is no user {a.reset_password[:64]!r}")
            store.set_password(user.id, getpass.getpass(f"New password for {user.name}: "))
            store.note("the command line", f"set a new password for {user.name}")
            print(f"{user.name} has a new password, and is signed out everywhere.")
            return 0
        app.serve(store, host=a.host, port=a.port, names=a.name, cert=a.tls_cert, key=a.tls_key, proxy=a.behind_proxy)
    except (StoreError, OSError) as exc:
        raise ConfigError(str(exc)) from exc
    return 0


def _live_lists(a: argparse.Namespace) -> tuple[list[Path], list[dict[str, Any]], Any]:
    """The lists of `vuln early --live`: the records, what was fetched and when, and CISA's catalogue (G720)."""
    from kube_noob.sources import live
    from kube_noob.vuln import kev

    with live.client(_settings(a)) as http:
        lists = live.Live(http)
        changed = lists.changed(a.fresh)
        used = lists.exploited(a.fresh)
    return [f.path for f in changed], [f.told(lists.now) for f in (*changed, used)], kev.load(used.path)


def _vuln_early(a: argparse.Namespace, found: list[Any], fmt: str) -> int:
    """`kube-noob vuln early` (G696)."""
    from kube_noob import running as running_
    from kube_noob.build.oci import LayoutError
    from kube_noob.vuln import coverage, early, scan
    from kube_noob.vuln.ledger import Ledger, LedgerError
    from kube_noob.yamlio import load_documents

    if [*a.report, *(a.running or [])].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    if not (a.report or a.image or a.running):
        raise ConfigError("give an image: its report or SBOM (-r), the image itself (--image), or the pods (--running)")
    if a.live == bool(a.cve_list):
        raise ConfigError("give the records (--cve-list), or have them fetched (--live), and not both")
    if a.fresh and not a.live:
        raise ConfigError("--fresh goes with --live")
    after = None
    if a.published_since:
        day = a.published_since if len(a.published_since) > 10 else f"{a.published_since}T00:00:00Z"
        if (after := coverage.moment(day)) is None:
            raise ConfigError("--published-since: give a day (2026-12-20) or a time (2026-12-20T14:00:00Z)")
    try:
        named = list(zip(a.report, found, strict=True))
        ledger = Ledger.open(Path(a.ledger)) if a.ledger else None
        read, programs = _programs_of(a.image, named)
        running = []
        if a.running:
            with _whole_cluster("vuln early"):
                docs = [d.data for _, text in _yaml_files(a.running) for d in load_documents(text)]
                refs = running_.boxes([o for o in docs if isinstance(o, dict)], running_._Report())[0]
                running = [(b.asked, b.ran, b.where) for b in refs]
        euvd = early.euvd_ids(_read(a.euvd).splitlines()) if a.euvd else None
        if euvd is not None and not euvd:
            raise ConfigError(f"{a.euvd}: no line has a CVE id and an EUVD id")
        lists = [Path(p) for p in a.cve_list]
        feeds: list[Any] = []
        exploited = None
        if a.live:
            lists, feeds, exploited = _live_lists(a)
        told = early.report(read, lists, after, programs=programs, running=running, euvd=euvd, ledger=ledger)
        if exploited is not None:
            early.hold_to_kev(told, exploited, feeds)
        if ledger is not None:
            ledger.save(Path(a.ledger))
    except (early.EarlyError, LedgerError, LayoutError, scan.ScanError, OSError) as exc:
        raise ConfigError(str(exc)) from exc
    _tprint(early.text(told)) if a.format == "text" else _emit(told, fmt)
    return early.exit_code(told)


def _rhacs_enforce(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob rhacs enforce` (G692)."""
    from kube_noob import rhacs_enforce, rhacs_kill
    from kube_noob.yamlio import dump_yaml, unshared

    if a.partly and not a.tetragon:
        raise ConfigError("--partly is about the tracing policies of --tetragon")
    if [*a.policies, *a.report].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    a.file = []
    policies, _, _ = _rhacs_asked(a)
    traced = [p for p in policies.held if a.tetragon and rhacs_kill.is_runtime(p)]
    done, left = rhacs_enforce.compile_all(
        [p for p in policies.held if p not in traced], cluster=a.cluster, action=a.action or "",
        pods=a.exclude_by_pod_name, facts=_rhacs_images(a), spare=not a.everywhere, break_glass=a.break_glass,
    )  # fmt: skip
    more, rest = rhacs_kill.compile_all(traced, action=a.action or "", partly=a.partly)
    done, left = [*done, *more], [*left, *rest]
    left += policies.refused
    text = "".join("---\n" + dump_yaml(unshared(d)) for c in done for d in c.documents)
    if a.output and done:
        Path(a.output).write_bytes(text.encode("utf-8"))
    if a.format != "text":
        rows = [{"policy": c.policy, "name": c.name, "action": c.action, "notes": c.notes,
                 **({} if a.output else {"documents": c.documents})} for c in done]  # fmt: skip
        _emit({"command": "rhacs enforce", "compiled": rows, "notCarried": left, "disabled": policies.disabled,
               "output": a.output, "applied": False}, fmt)  # fmt: skip
    else:
        if not a.output:
            _tprint(text.rstrip("\n"))
        said = [f"{c.action}: {c.policy} as {c.name}" for c in done]
        said += [f"not carried: {x['policy']}: {x['why']}" for x in left]
        said += [f"note: {n}" for n in dict.fromkeys(n for c in done for n in c.notes)]
        counts = f"{len(done)} policies written, {len(left)} not carried, {len(policies.disabled)} disabled"
        said.append(f"{counts}; nothing is applied")
        for line in said:
            print(sanitize.one_line(line), file=sys.stdout if a.output else sys.stderr)
    return 5 if left or not done else 0


def _rhacs_break_glass(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob rhacs break-glass` (G742)."""
    from kube_noob import breakglass, re2
    from kube_noob.yamlio import dump_yaml

    try:
        re2.compiled(a.ticket)
    except (re2.Re2Error, re2.Re2Unsupported) as exc:
        raise ConfigError(f"--ticket is a regular expression: {exc}") from exc
    made = breakglass.documents(a.ticket, a.hours, a.group, a.action)
    if a.format not in ("text", "yaml"):
        _emit({"command": "rhacs break-glass", "documents": made, "applied": False}, fmt)
    elif a.output:
        Path(a.output).write_text("".join("---\n" + dump_yaml(d) for d in made), encoding="utf-8")
    else:
        _tprint("".join("---\n" + dump_yaml(d) for d in made).rstrip("\n"))
    return 0


def _rhacs_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob import rhacs

    if a.rhacs_cmd == "report":
        return _rhacs_report(a, fmt)
    if a.rhacs_cmd == "bypasses":
        return _rhacs_bypasses(a, fmt)
    if a.rhacs_cmd == "break-glass":
        return _rhacs_break_glass(a, fmt)
    if a.rhacs_cmd == "enforce":
        return _rhacs_enforce(a, fmt)
    if a.rhacs_cmd == "risk":
        return _rhacs_risk(a, fmt)
    if a.rhacs_cmd == "coverage":
        from kube_noob import rhacs_cover

        a.file = []
        policies, _, _ = _rhacs_asked(a)
        report = rhacs_cover.report(policies, a.cluster)
        _tprint(rhacs_cover.text(report)) if a.format == "text" else _emit(report, fmt)
        return rhacs_cover.exit_code(report)
    if a.rhacs_cmd in ("check", "image", "runtime"):
        return _rhacs_run(a, fmt)
    try:
        if a.live:
            if a.file:
                raise ConfigError("pass -f with an export or --live, not both")
            from kube_noob import rhacs_central

            policies, source = rhacs_central.read_central(s)
        else:
            if not a.file:
                raise ConfigError(
                    "pass the policy export with -f (the portal's Export policy to JSON, or POST "
                    "/v1/policies/export), or --live"
                )
            if a.file != "-" and Path(a.file).is_file() and Path(a.file).stat().st_size > rhacs.MAX_BYTES:
                raise ConfigError(f"{a.file}: larger than {rhacs.MAX_BYTES} bytes")
            policies, source = rhacs.load(_read(a.file)), {"file": a.file}
    except rhacs.RhacsError as exc:
        raise ConfigError(f"rhacs: {exc}") from exc
    out = {"source": source, **rhacs.compare(policies)}
    if a.format == "text":
        c = out["counts"]
        _tprint(
            f"{out['total']} RHACS policies: {c['overlap']} overlap, {c['related']} related, {c['gap']} gap, "
            f"{c['outside']} outside kube-noob's scope, {c['unexplained']} unexplained"
        )
        for row in out["policies"]:
            if a.outcome and row["outcome"] not in a.outcome:
                continue
            rules = f" -> {', '.join(row['rules'])}" if row["rules"] else ""
            off = " (disabled in RHACS)" if row["disabled"] else ""
            _tprint(f"  [{row['outcome']:11}] {row['name']}{rules}{off}")
            _tprint(f"      {row['reason']}")
            for n in row.get("notes", []):
                _tprint(f"      note: {n}")
        if out["disagreements"]:
            _tprint("disagree: " + "; ".join(out["disagreements"]))
        if out["disabledButCheckedByKubeNoob"]:
            _tprint("disabled in RHACS, checked by kube-noob: " + "; ".join(out["disabledButCheckedByKubeNoob"]))
        _tprint(
            f"kube-noob rules no imported policy covers ({len(out['kubeNoobOnly'])}): " + ", ".join(out["kubeNoobOnly"])
        )
    else:
        _emit(out, fmt)
    return 1 if out["unexplained"] else 0


def _vuln_verdict(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    """One report of the image a change would run, and whether that change is allowed."""
    from datetime import UTC, datetime, timedelta

    from kube_noob.attack_paths import Inventory as PathInventory
    from kube_noob.attack_paths import workload_reach
    from kube_noob.vuln import kev as kevmod
    from kube_noob.vuln import reports as rep
    from kube_noob.vuln import verdict as verdictmod
    from kube_noob.vuln import vex as vexmod
    from kube_noob.yamlio import load_documents

    if len(a.report) != 1:
        raise ConfigError("vuln verdict reads one report of the image you are about to run (-r)")
    if not 1 <= a.max_db_age <= 3650:
        raise ConfigError("--max-db-age is a number of days, from 1 to 3650")
    if a.exposure and a.exposure not in {"internet", "node", "internal", "none"}:
        raise ConfigError("--exposure is internet, node, internal or none")
    if a.baseline_exposure and a.baseline_exposure not in {"internet", "node", "internal", "none"}:
        raise ConfigError("--baseline-exposure is internet, node, internal or none")
    if a.blast is not None and not 0 <= a.blast <= 10:
        raise ConfigError("--blast is from 0 to 10")
    try:
        expect = verdictmod.parse_digest(a.expect_digest, "--expect-digest") if a.expect_digest else ""
        running = verdictmod.parse_digest(a.running_digest, "--running-digest") if a.running_digest else ""
        before = verdictmod.parse_digest(a.baseline_digest, "--baseline-digest") if a.baseline_digest else ""
        db_built = verdictmod.parse_time(a.db_built, "--db-built") if a.db_built else None
        clock = verdictmod.parse_time(a.at, "--at") if a.at else datetime.now(UTC)
        grants: tuple[verdictmod.Grant, ...] = ()
        for path in a.exception:
            grants += verdictmod.load_grants(_read(path), path)
        raw = _read(a.report[0])
        try:
            doc = sanitize.loads_bounded(raw, sanitize.MAX_JSON_DEPTH_FILE)
        except (sanitize.JsonTooDeep, RecursionError, ValueError):
            doc = None
        secrets, needles = verdictmod.secret_hits(doc)
        try:
            report = rep.parse(raw, a.report[0], sanitize.MAX_JSON_DEPTH_FILE)
        except rep.ReportError:
            out = verdictmod.unreadable("the scanner output could not be read as a report")
            out = verdictmod.scrub_obj(out, needles)
            _tprint(verdictmod.scrub(verdictmod.text(out), needles)) if a.format == "text" else _emit(out, fmt)
            return verdictmod.exit_code(out)
        baseline = None
        if a.baseline:
            try:
                baseline = rep.parse(_read(a.baseline), a.baseline, sanitize.MAX_JSON_DEPTH_FILE)
            except rep.ReportError as exc:
                raise ConfigError(f"--baseline: {exc}") from exc
        kev = kevmod.load(Path(a.kev)) if a.kev else None
        index = None
        if a.vex:
            index = vexmod.load(s.data_dir, [Path(v) for v in a.vex], products=list(a.product), use_corpus=False)
        placed = None
        if a.manifests:
            text = "\n---\n".join(_read(m) for m in a.manifests)
            placed = dict(
                workload_reach(
                    PathInventory.from_documents(
                        (d.data for d in load_documents(text)), default_namespace=_dns_label(a.default_namespace)
                    )
                )
            )
        out = verdictmod.decide(
            report,
            baseline,
            verdictmod.Asked(
                expect,
                running,
                a.image_platform or "",
                a.exposure or "",
                a.blast,
                a.baseline_exposure or "",
                db_built,
                timedelta(days=a.max_db_age),
                clock,
                a.offline,
                a.db_fetch_attempted,
                tuple(a.require_ecosystem),
                grants,
                secrets,
                placed,
                kev,
                before,
                verdictmod.oddities(raw, doc),
            ),
            vex=index,
            products=tuple(a.product),
        )
    except (verdictmod.VerdictError, vexmod.VexError, kevmod.KevError) as exc:
        raise ConfigError(str(exc)) from exc
    out = verdictmod.scrub_obj(out, needles)
    if a.format == "text":
        _tprint(verdictmod.scrub(verdictmod.text(out), needles))
    else:
        _emit(out, fmt)
    return verdictmod.exit_code(out)


def _vuln_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob.attack_paths import Inventory as PathInventory
    from kube_noob.attack_paths import workload_reach
    from kube_noob.vuln import assess, threat
    from kube_noob.vuln import kev as kevmod
    from kube_noob.vuln import reports as rep
    from kube_noob.vuln import vex as vexmod
    from kube_noob.yamlio import load_documents

    def parse_reports(paths: list[str]) -> list[rep.ScanReport]:
        out = []
        for path in paths:
            if path != "-" and Path(path).is_file() and Path(path).stat().st_size > rep.MAX_BYTES:
                raise ConfigError(f"{path}: larger than {rep.MAX_BYTES} bytes")
            out.append(rep.parse(_read(path), path, sanitize.MAX_JSON_DEPTH_FILE))
        return out

    try:
        if a.vuln_cmd == "layers":
            return _vuln_layers(a, fmt)
        if a.vuln_cmd == "act":
            return _vuln_act(a, fmt)
        if a.vuln_cmd == "patch":
            from kube_noob.vuln import patch

            if [*a.report, *a.file].count("-") > 1:
                raise ConfigError("only one input can come from stdin")
            try:
                with _whole_cluster("vuln patch"):
                    exported = "\n---\n".join(text for _, text in _yaml_files(a.file))
                    fix = patch.report(a.id.upper(), a.to, exported, a.complete, parse_reports(a.report))
            except patch.PatchError as exc:
                raise ConfigError(str(exc)) from exc
            _tprint(patch.text(fix)) if a.format == "text" else _emit(fix, fmt)
            return patch.exit_code(fix)
        if a.vuln_cmd == "rebuild":
            from kube_noob.vuln import layers, rebuild

            if [*a.report, a.old, a.new].count("-") > 1:
                raise ConfigError("only one input can come from stdin")
            try:
                images = [layers.read(_read(f), f) for f in a.report]
                built = rebuild.report(images, layers.read(_read(a.old), a.old), layers.read(_read(a.new), a.new))
            except layers.LayerError as exc:
                raise ConfigError(str(exc)) from exc
            _tprint(rebuild.text(built)) if a.format == "text" else _emit(built, fmt)
            return rebuild.exit_code(built)
        if a.vuln_cmd == "db":
            return _vuln_db(a, fmt)
        if a.vuln_cmd == "scan":
            return _vuln_scan(a, fmt)
        if a.vuln_cmd == "verdict":
            return _vuln_verdict(a, s, fmt)
        if a.vuln_cmd == "early":
            return _vuln_early(a, parse_reports(a.report), fmt)
        if a.vuln_cmd == "compare":
            from kube_noob.vuln import compare

            told = compare.compare(zip(a.report, parse_reports(a.report), strict=True), a.same_image)
            _tprint(compare.text(told)) if a.format == "text" else _emit(told, fmt)
            return compare.exit_code(told)
        if a.vuln_cmd == "sbom-diff":
            from kube_noob.vuln import sbom_diff

            sides = []
            for path in (a.old, a.new):
                if path != "-" and Path(path).is_file() and Path(path).stat().st_size > rep.MAX_BYTES:
                    raise ConfigError(f"{path}: larger than {rep.MAX_BYTES} bytes")
                sides.append(sbom_diff.read(path, _read(path)))
            differs = sbom_diff.report(sides[0], sides[1], a.accept, (a.old, a.new))
            _tprint(sbom_diff.text(differs)) if a.format == "text" else _emit(differs, fmt)
            return sbom_diff.exit_code(differs)
        if a.vuln_cmd == "coverage":
            from kube_noob.attack_paths import refuse_if_no_objects
            from kube_noob.vuln import coverage

            if not 1 <= a.max_age <= 3650:
                raise ConfigError("--max-age is a number of days, from 1 to 3650")
            scans = _scan_files(a.report, lambda name: parse_reports([name])[0])
            with _whole_cluster("vuln coverage"):
                read = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
                refuse_if_no_objects([d for _, docs in read for d in docs])
                covered = coverage.report(read, scans, a.accept, a.max_age)
            _tprint(coverage.text(covered)) if a.format == "text" else _emit(covered, fmt)
            return coverage.exit_code(covered)
        if a.vuln_cmd == "affected":
            from kube_noob.attack_paths import refuse_if_no_objects
            from kube_noob.vuln import affected

            if not a.id and not a.package:
                raise ConfigError("name a hole (CVE-2026-1234), a package (--package log4j-core), or both")
            if a.id and not rep._VULN_ID.match(a.id):
                raise ConfigError(f"{a.id[:60]!r} is no id of a hole, such as CVE-2026-1234")
            if a.known_since and not a.id:
                raise ConfigError("--known-since goes with the id of a hole")
            if (a.below or a.ecosystem) and not a.package:
                raise ConfigError("--below and --ecosystem go with --package")
            if a.ecosystem in ("deb", "rpm", "apk"):
                raise ConfigError("--ecosystem distribution is for deb, rpm and apk together")
            try:
                known_since = affected.since(a.known_since) if a.known_since else None
            except ValueError as exc:
                raise ConfigError(f"--known-since: {exc}") from exc
            question = affected.Asked(
                (a.id or "").upper(), known_since, a.package, tuple(a.below), a.unfiltered, a.ecosystem.lower()
            )
            scans = _scan_files(a.report, lambda name: parse_reports([name])[0])
            with _whole_cluster("vuln affected"):
                read = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
                refuse_if_no_objects([d for _, docs in read for d in docs])
                answer = affected.report(read, scans, question, a.accept)
            _tprint(affected.text(answer)) if a.format == "text" else _emit(answer, fmt)
            return affected.exit_code(answer)
        if a.vuln_cmd == "rollback":
            from kube_noob.attack_paths import refuse_if_no_objects
            from kube_noob.vuln import rollback

            if not 1 <= a.max_age <= 3650:
                raise ConfigError("--max-age is a number of days, from 1 to 3650")
            scans = _scan_files(a.report, lambda name: parse_reports([name])[0])
            with _whole_cluster("vuln rollback"):
                read = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
                refuse_if_no_objects([d for _, docs in read for d in docs])
                back = rollback.report(read, scans, rollback.Asked(a.fixed_tags, a.unfiltered, a.max_age), a.accept)
            _tprint(rollback.text(back)) if a.format == "text" else _emit(back, fmt)
            return rollback.exit_code(back)
        if a.vuln_cmd == "threat":
            text = "\n---\n".join(_read(f) for f in a.file)
            vulnerable = None
            if a.report:
                index = vexmod.load(s.data_dir)
                reach = workload_reach(
                    PathInventory.from_documents(
                        (d.data for d in load_documents(text)), default_namespace=_dns_label(a.threat_namespace)
                    )
                )
                vulnerable = assess.summary_for_workloads(
                    assess.assess(parse_reports(a.report), vex=index, reach=reach)
                )
            out = threat.model(
                text,
                platform=a.platform or s.default_platform,
                version=a.pversion,
                vulnerable_images=vulnerable,
                default_namespace=_dns_label(a.threat_namespace),
            )
            if a.evidence:
                from kube_noob.vuln import held

                try:
                    held.hold(out, [(name, _read(name)) for name in a.evidence])
                except held.NotEvidence as exc:
                    raise ConfigError(str(exc)) from None
            if a.format == "text":
                _tprint(held.text(out) if a.evidence else threat.render_markdown(out))
            else:
                _emit(out, fmt)
            return held.exit_code(out) if a.evidence else 0
        if not 1 <= a.top <= 200:
            raise ConfigError("--top must be 1-200")
        reports = parse_reports(a.report)
        if a.rhacs_image:
            from kube_noob import rhacs, rhacs_central

            try:
                docs, _source = rhacs_central.read_images(s, list(a.rhacs_image))
            except rhacs.RhacsError as exc:
                raise ConfigError(f"rhacs: {exc}") from exc
            reports += [rep.parse(json.dumps(d), f"RHACS {d.get('id', '')}") for d in docs]
        if not reports:
            raise ConfigError(
                "pass scanner output with -r (Trivy, Grype, CycloneDX, SPDX, RHACS JSON) or --rhacs-image"
            )
        index = vexmod.load(
            s.data_dir, [Path(v) for v in a.vex], products=list(a.product), use_corpus=not a.no_corpus_vex
        )
        kev = kevmod.load(Path(a.kev)) if a.kev else None
        placed: dict[str, Any] | None = None
        if a.manifests:
            text = "\n---\n".join(_read(m) for m in a.manifests)
            placed = dict(
                workload_reach(
                    PathInventory.from_documents(
                        (d.data for d in load_documents(text)), default_namespace=_dns_label(a.default_namespace)
                    )
                )
            )
        out = assess.assess(
            reports,
            vex=index,
            kev=kev,
            reach=placed,
            products=tuple(a.product),
            image=a.image,
            top=a.top,
            trust_report_vex=a.trust_report_vex,
        )
    except (rep.ReportError, vexmod.VexError, kevmod.KevError, assess.AssessError, threat.ThreatError) as exc:
        raise ConfigError(str(exc)) from exc
    if a.format == "text":
        _tprint(assess.render_text(out, top=a.top))
    else:
        _emit(out, fmt)
    # An inventory its own author calls incomplete is not a clean one at any threshold, so --fail-on cannot lower
    # this, as it cannot for an undetermined audit (G466).
    open_ = out.get("incomplete") or []
    for w in open_:
        print(f"undetermined: {sanitize.one_line(w)}", file=sys.stderr)
    if open_:
        return 1
    if a.fail_on == "never":
        return 0
    from kube_noob.vuln.reports import SEVERITY_RANK, gating_severity

    floor = SEVERITY_RANK[a.fail_on]
    bad = [
        f
        for f in out["findings"]
        if SEVERITY_RANK[gating_severity(f["severity"], f["cvss"], f["knownExploited"])] >= floor
        and (f["fixVersion"] or f["knownExploited"])
    ]
    return 1 if bad else 0


def _code_builds(specs: list[str], repo: Path) -> list[Any]:
    from kube_noob.code import builds

    try:
        return builds.load(specs, repo)
    except builds.BuildSpecError as exc:
        raise ConfigError(f"-c {exc}") from exc


def _dependency_files(repo: Path) -> dict[str, str]:
    import os

    from kube_noob.code import deps

    out: dict[str, str] = {}
    root = repo.resolve()
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in deps.SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            if not deps.is_dependency_file(fn):
                continue
            f = Path(dirpath) / fn
            if f.is_symlink() or f.stat().st_size > deps.MAX_FILE_BYTES:
                continue
            out[f.relative_to(root).as_posix()] = f.read_text(encoding="utf-8", errors="replace")
            if len(out) >= deps.MAX_FILES:
                return out
    return out


def _code_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob.attack_paths import Inventory as PathInventory
    from kube_noob.attack_paths import workload_reach
    from kube_noob.code import assess, sarif
    from kube_noob.vuln import reports as vr
    from kube_noob.yamlio import load_documents

    if not a.sarif and not a.scanner_report:
        raise ConfigError("pass SARIF with -s (Semgrep, Bandit, SpotBugs, ESLint, CodeQL) or scanner reports with -r")
    if not 1 <= a.top <= 200:
        raise ConfigError("--top must be 1-200")
    repo = Path(a.repo)
    if not repo.is_dir():
        raise ConfigError(f"--repo {a.repo}: not a directory")
    roots = [str(repo.resolve()), *(r.rstrip("/") for r in a.source_root)]
    bad = [r for r in roots if not r.startswith("/")]
    if bad:
        raise ConfigError(f"--source-root must be absolute: {', '.join(bad)}")
    try:
        sarifs = []
        for path in a.sarif:
            if path != "-" and Path(path).is_file() and Path(path).stat().st_size > sarif.MAX_BYTES:
                raise ConfigError(f"{path}: larger than {sarif.MAX_BYTES} bytes")
            sarifs.append(sarif.parse(_read(path), path, roots=roots, max_depth=sanitize.MAX_JSON_DEPTH_FILE))
        builds = _code_builds(list(a.containerfile), repo)
        reach = None
        if a.manifests:
            text = "\n---\n".join(_read(m) for m in a.manifests)
            reach = dict(
                workload_reach(
                    PathInventory.from_documents(
                        (d.data for d in load_documents(text)), default_namespace=_dns_label(a.default_namespace)
                    )
                )
            )
        scans = []
        for path in a.scanner_report:
            if Path(path).is_file() and Path(path).stat().st_size > vr.MAX_BYTES:
                raise ConfigError(f"{path}: larger than {vr.MAX_BYTES} bytes")
            scans.append(vr.parse(_read(path), path))
        files = _dependency_files(repo) if scans else None
        root = repo.resolve()
        out = assess.assess(
            sarifs,
            builds,
            reach,
            scans,
            files,
            top=a.top,
            include_quality=a.include_quality,
            exists=lambda rel: (root / rel).is_file() and root in (root / rel).resolve().parents,
        )
    except (sarif.SarifError, vr.ReportError) as exc:
        raise ConfigError(str(exc)) from exc
    if a.format == "text":
        _tprint(assess.render_text(out, top=a.top))
    else:
        _emit(out, fmt)
    why = assess.failing(out, a.fail_on)
    for w in why:
        print(f"fail: {w}", file=sys.stderr)
    open_ = assess.undetermined(out)
    for w in open_:
        print(f"undetermined: {sanitize.one_line(w)}", file=sys.stderr)
    return 1 if why or open_ else 0


def _admission_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob import admission

    ad = s.admission
    try:
        cfg = admission.Config.build(
            enforce=list(a.enforce) if getattr(a, "enforce", None) is not None else list(ad.enforce),
            excluded=list(ad.excluded_namespaces),
            platform=s.default_platform,
            version=ad.version,
            max_warnings=ad.max_warnings,
            exceptions_text=ad.exceptions_file.read_text(encoding="utf-8") if ad.exceptions_file else None,
            lookups=ad.lookups,
            # KN-S036's allowlist lives with the audit's, in one place: the webhook and `kube-noob audit` read
            # the same configuration file and must give the same verdict (R3c, G243).
            allowed_registries=tuple(s.audit.allowed_registries),
            timeout_seconds=ad.timeout_seconds,
            openshift_reserved=ad.openshift_namespaces_reserved,
        )
    except (admission.AdmissionConfigError, OSError, ValueError) as exc:
        raise ConfigError(str(exc)) from exc
    if a.admission_cmd == "review":
        out = admission.review_bytes(_read(a.file).encode("utf-8"), cfg)
        if a.format == "yaml":
            _emit(out, fmt)
        else:  # the AdmissionReview the API server would receive: a document, so past the text boundary (G279)
            _write_document(json_document(out, indent=1) + "\n")
        return 0 if out["response"]["allowed"] else 1
    context = None
    if ad.lookups:
        if not s.cluster.enabled:
            raise ConfigError("admission.lookups reads the namespace's other objects: set cluster.enabled (read-only)")
        from kube_noob.debug.cluster import get_backend

        lookups = admission.Lookups(get_backend(s))
        lookups.start()
        context = lookups
    import os
    import signal

    import uvicorn

    for path in (a.tls_cert, a.tls_key):
        if not Path(path).is_file():
            raise ConfigError(f"{path}: no such file (mount the serving certificate Secret)")
    admission.watch_certificate([a.tls_cert, a.tls_key], lambda: os.kill(os.getpid(), signal.SIGTERM))
    mode = f"enforcing {', '.join(sorted(cfg.enforce))}" if cfg.enforce else "warn mode (nothing is denied)"
    print(f"kube-noob-admission: {mode}; lookups {'on' if context else 'off'}", file=sys.stderr)
    uvicorn.run(
        admission.app(cfg, context),
        host=a.host,
        port=a.port,
        ssl_certfile=a.tls_cert,
        ssl_keyfile=a.tls_key,
        log_level="warning",
        proxy_headers=False,
        server_header=False,
        limit_concurrency=200,
        timeout_keep_alive=30,
    )
    return 0


def _blueprint_file(path: str) -> Any:
    try:
        return sanitize.safe_load_bounded(_read(path))
    except (yaml.YAMLError, sanitize.YamlTooDeep) as exc:
        raise ManifestError(f"the blueprint cannot be read: {exc}") from None


def _blueprint_from_args(a: argparse.Namespace) -> dict[str, Any]:
    if a.blueprint:
        data = _blueprint_file(a.blueprint) or {}
        if not isinstance(data, dict):
            raise ConfigError("blueprint file must contain a mapping")
        return data
    if not (a.name and a.namespace and a.image):
        raise ConfigError("provide --blueprint FILE or at least --name, --namespace and --image")
    bp: dict[str, Any] = {
        "name": a.name,
        "namespace": a.namespace,
        "image": a.image,
        "platform": a.platform,
        "replicas": a.replicas,
        "port": a.port,
        "workload": a.workload,
    }
    if a.platform_version:
        bp["platformVersion"] = a.platform_version
    if a.expose != "none":
        bp["exposure"] = {"type": a.expose, **({"host": a.host} if a.host else {})}
    if a.storage_size:
        bp["storage"] = {
            "size": a.storage_size,
            "accessMode": a.access_mode,
            **({"storageClass": a.storage_class} if a.storage_class else {}),
        }
    return bp


def _patch(subparsers: Any, common: argparse.ArgumentParser) -> None:
    original = subparsers.add_parser

    def add_parser(name: str, **kw: Any) -> argparse.ArgumentParser:
        return original(name, parents=[common], **kw)  # type: ignore[no-any-return]

    subparsers.add_parser = add_parser


_RECEIPT_HELP = (
    "write a reproducible verdict receipt to PATH: one self-describing JSON document binding every input by "
    "SHA-256, this kube-noob's version, the meaning of every rule, the settings that changed the verdict, the "
    "scope actually read and the verdict itself. Check it with `kube-noob receipt verify PATH`. SHA-256 only: it "
    "proves that the same inputs give the same verdict and proves nothing about who produced it"
)

GLOBAL_DEFAULTS: dict[str, Any] = {"config": None, "web_enabled": False, "cluster_enabled": False, "format": "text"}


class _OneFile(argparse._StoreAction):
    """A single-value `-f` that refuses a second one (G461).

    argparse keeps the last of a repeated store option, so `audit -f app.yaml -f cm.yaml` read cm.yaml alone and
    exited 0 on a privileged Pod in app.yaml. A command that reads one file must say so, not drop the first.
    """

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any,
                 option_string: str | None = None) -> None:  # fmt: skip
        if getattr(namespace, self.dest, None) not in (None, self.default):
            parser.error(
                f"{'/'.join(self.option_strings)} given more than once; this command reads one input "
                "(a directory reads every file in it)"
            )
        super().__call__(parser, namespace, values, option_string)


def _exception_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--exception",
        dest="exceptions",
        action="append",
        default=[],
        metavar="FILE",
        help="a file of Kyverno PolicyExceptions to follow in the legacy policies; repeat. One that lies among the "
        "policies is named and not used, since it takes a guard away",
    )


def _one_file_each(parser: argparse.ArgumentParser) -> None:
    """Make every single-value `-f` in the tree a `_OneFile`, subcommands of subcommands included."""
    for action in parser._actions:
        if "-f" in action.option_strings and type(action) is argparse._StoreAction:
            action.__class__ = _OneFile
        if isinstance(action, argparse._SubParsersAction):
            for sub in dict.fromkeys(action.choices.values()):
                _one_file_each(sub)


#: The end of `kube-noob --help` (G545): what a first-time user came to do, one command each, and the exit codes.
#: tests/test_cli_start_here.py parses every command line with the real parser; no prompt sign, so a line pastes.
START_HERE = """`kube-noob --help-all` lists every command.

start here (offline: nothing is run in a cluster, nothing is sent):
  try it on the bundled examples
    kube-noob demo --list
  check a change before it is applied
    kube-noob verify -f k8s/
  make a coding agent pass that check before it changes a cluster (Claude Code, Codex)
    kube-noob hook install --write
  what would this command break? (reads the cluster it names, read-only; -f reads an export instead)
    kube-noob --cluster-enabled plan 'kubectl delete ns shop'
  gate a pipeline (SARIF and a summary)
    kube-noob gate -f k8s/
  is a workload contained? write the read-only export script, read it, run it with sh, then read the export
    kube-noob collect --platform openshift --out export > collect.sh
    kube-noob posture contain -f export/manifests --evidence export/evidence --collected-at "$(cat export/collected-at)"
  would it catch an attack on your own evidence?
    kube-noob drill -f export/manifests --audit-log audit.log --collected-at 2026-12-08T10:00:00Z

exit codes: 0 pass or contained; 1 a finding, not contained, or an audit that could not decide; 5 undetermined: the
evidence was not enough to decide (never a pass); 2 a usage error; 4 refused input. `kube-noob <command> --help` says
more."""


#: What `kube-noob --help` lists; `--help-all` lists every command (G611). A list of 55 hides the few a person needs.
FIRST_COMMANDS = ("verify", "plan", "prove", "hook", "audit", "gate", "fix", "insight", "doctor")


class _HelpAll(argparse.Action):
    """`--help-all`: the same help with every command in it."""

    def __call__(self, parser: argparse.ArgumentParser, *_: Any) -> None:
        build_parser(every_command=True).print_help()
        parser.exit()


def _seconds(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        value = -1.0
    if not 0 <= value <= 3600:
        raise argparse.ArgumentTypeError("give a number of seconds from 0 to 3600")
    return value


def build_parser(every_command: bool = False) -> argparse.ArgumentParser:
    # The help names contain's budgets from the constants, so it cannot drift from them (G524); the module is small.
    from kube_noob.containment import budget as contain_budget

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--config", default=argparse.SUPPRESS, help="Path to kube-noob.yaml (default: lookup chain, see docs)"
    )
    common.add_argument(
        "--web-enabled",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Override webEnabled: true for this invocation",
    )
    common.add_argument(
        "--cluster-enabled",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Override cluster.enabled: true (read-only)",
    )
    common.add_argument(
        "--format",
        choices=["text", "json", "yaml", "sarif", "mermaid", "html"],
        default=argparse.SUPPRESS,
        help="output format. `sarif` (SARIF 2.1.0) is for `audit`, `posture contain` and `posture netpol` only: it "
        "is a format for "
        "findings, and a command with none to put in it refuses rather than print something else under that name "
        "(`posture contain` writes one error result per workload objective that is not contained, an undetermined "
        "one included). `mermaid` is for "
        "`posture reach` only, for the same reason: it draws a graph. `html` is for `learn mechanism` and "
        "`posture contain` only: one self-contained page (the walk hop by hop, or the containment verdict)",
    )
    p = argparse.ArgumentParser(
        prog="kube-noob",
        description="Kubernetes/OpenShift/ROSA/Helm/RHACS audit, debugging and learning tools. No AI inside.",
        parents=[common],
        epilog=START_HERE,
        # The start-here commands are copied and pasted: argparse must not rewrap them.
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # No set_defaults here: the global options' actions are shared with every subcommand (parents=[common]), so a
    # parser-level default would reset a value given before the subcommand (`kube-noob --config X doctor`).
    # Defaults are filled in after parsing (GLOBAL_DEFAULTS).
    p.add_argument("--version", action="version", version=f"kube-noob {__version__}")
    p.add_argument("--help-all", action=_HelpAll, nargs=0, help="this help with every command in it")
    sub = p.add_subparsers(
        dest="cmd",
        required=True,
        metavar="COMMAND",
        title="commands" if every_command else "the commands to know first",
    )
    _add = sub.add_parser

    def add_parser(name: str, **kw: Any) -> argparse.ArgumentParser:
        return _add(name, parents=[common], **kw)

    sub.add_parser = add_parser  # type: ignore[method-assign]

    def manifests_cmd(name: str, help_: str) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("-f", "--file", required=True, help="YAML file, directory or '-' for stdin")
        sp.add_argument("--platform", choices=PLATFORMS, default=None)
        sp.add_argument("--version", dest="pversion", help="OpenShift (4.22) or Kubernetes (1.35) version")
        return sp

    a = manifests_cmd("audit", "Validate + audit + calibrate + red-team manifests")
    a.add_argument("--min-severity", default="low", choices=["info", "low", "medium", "high", "critical"])
    a.add_argument(
        "--skip-unreadable",
        action="store_true",
        help="audit the files that could be read and list the rest under 'unreadable' in the report; without it a "
        "directory holding a file that is not UTF-8 or not YAML exits 5, so a gate never reads a partial audit as a "
        "clean one (exit 1 stays findings at or above --fail-on)",
    )
    a.add_argument(
        "--compact",
        action="store_true",
        help="in json/yaml output, collect each rule's constant fields (title, severity, remediation, citations, "
        "controls and the rest) once into a 'ruleInfo' map keyed by rule id instead of repeating them on every "
        "finding: the same report, losslessly, about a third smaller where a rule fires more than once. The exit "
        "code is unchanged, so a gate reads the same verdict either way",
    )
    a.add_argument(
        "--cni",
        default=None,
        help="the cluster's CNI as NAME or NAME:VERSION (calico:3.32, ovn-kubernetes, cilium:1.18). No manifest "
        "states it, so KN-N014 -- an AdminNetworkPolicy or BaselineAdminNetworkPolicy the CNI stopped enforcing, "
        "which Calico did in 3.32 without reporting an error -- is reported as NOT EVALUATED until you name it, "
        "rather than counted clean",
    )
    a.add_argument("--fail-on", default="high", choices=["info", "low", "medium", "high", "critical", "never"])
    a.add_argument(
        "--exceptions",
        default=None,
        help="exception list (kube-noob.io/v1 ExceptionList): active entries hide the findings they cover; an expired "
        "or refused entry fails the gate (exit 1)",
    )
    a.add_argument(
        "--oscal",
        action="store_true",
        help="emit an OSCAL 1.2.3 assessment-results document instead of the report: the findings as observations, "
        "and one finding per control, satisfied only where that control's rules actually ran and found nothing. A "
        "control no rule evaluated is named under exclude-controls and never reported satisfied. Every uuid is a v5 "
        "uuid over the input, so two runs over the same bundle produce the same document and CI can diff it. The "
        "exit code is unchanged, so a gate reads the same verdict with the flag as without",
    )
    a.add_argument(
        "--oscal-import-ap",
        default=None,
        metavar="HREF",
        help="the assessment plan this document is assessed against. OSCAL requires the field; without it the "
        "document points at a local fragment and says plainly that no plan was imported",
    )
    a.add_argument("--receipt", default=None, metavar="PATH", help=_RECEIPT_HELP)
    rcp = sub.add_parser(
        "receipt",
        help="Check a verdict receipt: re-run its inputs and say whether the verdict is reproduced",
        description="A receipt written by `audit --receipt` or `gate --receipt` binds its inputs by SHA-256 and "
        "carries the verdict. `receipt verify` re-runs those inputs and answers one of three things: identical "
        "(exit 0), differs and names the fields (exit 1), or CANNOT BE CHECKED (exit 5) because an input is "
        "missing, an input's digest differs, the receipt was written by another kube-noob, the rule set has "
        "changed, or the run is not replayable from the files the receipt binds. Exit 5 is not a pass. SHA-256 "
        "only: a receipt proves that the same inputs give the same verdict and proves nothing about who produced "
        "it. Example: kube-noob receipt verify audit.receipt.json",
    )
    rcpsub = rcp.add_subparsers(dest="receipt_cmd", required=True)
    _patch(rcpsub, common)
    rv = rcpsub.add_parser("verify", help="Re-run a receipt's inputs and say whether its verdict is reproduced")
    rv.add_argument("path", help="the receipt (JSON) written by `audit --receipt` or `gate --receipt`")
    rv.add_argument(
        "--base",
        default=None,
        metavar="DIR",
        help="resolve each input's recorded path under DIR, for a receipt checked in a different checkout of the "
        "same files (the digests still have to match; a path that resolves nowhere is still exit 5)",
    )
    blob = sub.add_parser(
        "blob",
        help="Sign a file, or check an Ed25519 signature offline (no Fulcio, no Rekor)",
        description="kube-noob ships one public key and no private key. `blob verify --pinned` checks a signature "
        "against that key. `blob sign` reads a private key you pass with --key, which must be outside the package "
        "and mode 600. A missing signature is exit 5, not a pass. A signature that does not match is exit 1. "
        "Example: kube-noob blob verify dist/kube_noob.whl --signature dist/kube_noob.whl.sig --pinned",
    )
    blobsub = blob.add_subparsers(dest="blob_cmd", required=True)
    _patch(blobsub, common)
    blobsub.add_parser("key", help="Print the pinned public key's fingerprint. The private key is not in the package")
    blobs = blobsub.add_parser("sign", help="Sign a file with an Ed25519 private key you hold")
    blobs.add_argument("path", help="the file to sign")
    blobs.add_argument("--key", required=True, help="PKCS8 Ed25519 private key, mode 600, outside the package")
    blobs.add_argument("-o", "--output", required=True, help="where to write the signature document")
    blobv = blobsub.add_parser("verify", help="Check a signature. Exit 5 when there is nothing to check, never 0")
    blobv.add_argument("path", help="the file the signature claims to cover")
    blobv.add_argument("--signature", required=True, help="the signature document `blob sign` wrote")
    blobv.add_argument("--public-key", default=None, help="a PEM Ed25519 public key. Not a private key")
    blobv.add_argument(
        "--pinned",
        action="store_true",
        help="use the public key shipped in this package instead of --public-key",
    )
    exc_p = sub.add_parser(
        "exceptions",
        help="Check an exception list: owner, reason, expiry and scope of every entry",
        description="Refuses entries with no owner or reason, an unknown rule, a scope wider than a namespace (or a "
        "named cluster-scoped object), or an expiry more than 400 days ahead; reports expired ones. Exit 1 when any "
        "entry is refused or expired. Example: kube-noob exceptions check kube-noob-exceptions.yaml",
    )
    exc_sub = exc_p.add_subparsers(dest="exceptions_cmd", required=True)
    _patch(exc_sub, common)
    exc_chk = exc_sub.add_parser("check", help="Check every entry and say why one is refused or expired")
    exc_chk.add_argument("file", help="the exception list (YAML)")
    exc_chk.add_argument("--today", default=None, help="check as of this date (YYYY-MM-DD), for planning renewals")
    cre = sub.add_parser(
        "credentials",
        help="Every credential that lies open, and who still has the old one after you changed a Secret",
    )
    cre_sub = cre.add_subparsers(dest="credentials_cmd", required=True)
    _patch(cre_sub, common)
    crl = cre_sub.add_parser(
        "list",
        help="One list of what lies open in manifests, ConfigMaps, images and scanner reports",
        description="Looks for passwords, tokens and keys in variables, arguments, ConfigMaps and annotations, in "
        "every layer and the configuration of an image, and in the secrets that Trivy found. One value in "
        "several places is one entry. No value is shown or kept, and the values of Secrets are not read. "
        "Exit 0 nothing found, 1 something lies open, 5 not determined. "
        "Example: kube-noob credentials list -f k8s/ --image web.tar",
    )
    crl.add_argument("-f", "--file", action="append", default=[],
                     help="a manifest, any other text, a folder with all that is below it, or -; repeat")  # fmt: skip
    crl.add_argument("--image", action="append", default=[], metavar="PATH",
                     help="an image as an OCI layout, or an archive of docker save or skopeo copy; repeat")  # fmt: skip
    crl.add_argument("--platform", default=None, metavar="OS/ARCH", help="which image, where the layout has several")
    crl.add_argument("-r", "--report", action="append", default=[],
                     help="a report of trivy image --scanners secret -f json; repeat")  # fmt: skip
    crl.add_argument("--accept", action="append", default=[], metavar="ID",
                     help="one that is no credential or is meant to be there, by its id; repeat")  # fmt: skip
    crr = cre_sub.add_parser(
        "rotate",
        help="Who has a Secret and how, who still runs with its old value, and whether that may be revoked",
        description="A changed Secret breaks nothing until the old value is revoked: then every program stops that "
        "started before the change. This reads how each container has it (a variable, a file, subPath, a pull) and "
        "when it started, and says who still has the old one and what to start again. Before the change, --before says "
        "what it takes. The values are not read. Exit 0 the old value may be revoked (--before: the plan is known), 1 "
        "it may not, 5 not determined. Example: kubectl get deploy,sts,ds,rs,cronjob,job,pod,sa,ingress -n shop -o "
        "yaml > shop.yaml; kube-noob credentials rotate shop/db -f shop.yaml --changed 2027-01-02T09:00:00Z",
    )
    crr.add_argument("name", help="the Secret, as NAME or NAMESPACE/NAME")
    crr.add_argument("-n", "--namespace", default=None)
    crr.add_argument("-f", "--file", action="append", required=True,
                     help="workloads and pods of the namespace (kubectl get ... -o yaml); repeat")  # fmt: skip
    crr.add_argument("--changed", default=None, metavar="TIME",
                     help="when it was changed (default: from the Secret's managedFields, if given)")  # fmt: skip
    crr.add_argument("--before", action="store_true", help="it is not changed yet: say what it takes")
    crr.add_argument("--rereads", action="append", default=[], metavar="KIND/NAME",
                     help="a workload whose program reads the mounted file again when it changes; repeat")  # fmt: skip
    fi = sub.add_parser(
        "findings",
        help="What is new, fixed, back or accepted, over all your scanners and from run to run, in one file",
        description="Reads reports of Trivy, Grype and RHACS, SARIF of any tool, PolicyReports and RHACS alerts into "
        "one file and says what changed since the last time. A finding is fixed only when the tool that told of it "
        "looked again and could have listed it: an empty, cut or failed report closes nothing. Nothing is sent. Exit "
        "1: something open at --fail-on, something late, or an acceptance that is expired or wrong; 5: a report that "
        "was not whole or not read; 0 otherwise. Example: kube-noob findings -s findings.json -r trivy.json -r "
        "prod=policyreports.json --accept accepted.yaml --csv findings.csv",
    )
    fi.add_argument(
        "-s", "--store", required=True, help="the file that is kept between runs; made when it is not there"
    )
    fi.add_argument(
        "-r", "--report", action="append", default=[], metavar="[NAME=]FILE",
        help="a report, with the name of its image, cluster or run when it does not say; repeat. None: only show",
    )  # fmt: skip
    fi.add_argument("--accept", default=None, help="what you decided to live with (kind AcceptedFindings, YAML)")
    fi.add_argument(
        "--complete", action="store_true",
        help="these are all the reports there are of each tool: what none is about is gone",
    )  # fmt: skip
    fi.add_argument(
        "--unfiltered", action="store_true",
        help="you ran the scanners without a filter: a report without a part for a class of packages found none of it",
    )  # fmt: skip
    fi.add_argument(
        "--within", action="append", default=[], metavar="SEVERITY=DAYS",
        help="how long one may stay open (critical=7); repeat",
    )  # fmt: skip
    fi.add_argument("--fail-on", choices=["low", "medium", "high", "critical", "never"], default="high")
    fi.add_argument("--only-new", action="store_true", help="--fail-on goes by what is new or back, not by all")
    fi.add_argument("--csv", default=None, metavar="FILE", help="write every finding here, one to a row")
    fi.add_argument("--html", default=None, metavar="FILE", help="write one page to send around")
    fi.add_argument("--dry-run", action="store_true", help="say what would change and leave the store as it is")
    gt = sub.add_parser(
        "gate",
        help="CI gate before deploy: audit, admission policy, reported issues and Containerfiles; SARIF and a summary",
        description="Audits manifests and rendered charts (with an exception list when given), says which findings the "
        "generated admission policies would refuse, lists open reported issues in the target OpenShift release that "
        "name a deployed kind, audits Containerfiles, and exits 1 at --fail-on. Writes SARIF 2.1.0, a Markdown "
        "summary and GitLab code quality JSON. Offline. Example: helm template app chart/ > rendered.yaml && "
        "kube-noob gate -f rendered.yaml --chart-path chart --platform openshift --version 4.20 --sarif out.sarif",
    )
    gt.add_argument("-f", "--file", action="append", default=[], help="manifests: a file, a directory, or -; repeat")
    gt.add_argument("--chart", action="append", default=[], help="a Helm chart directory to render; repeat")
    gt.add_argument("--values", action="append", default=[], help="values file for --chart; repeat")
    gt.add_argument(
        "-n",
        "--namespace",
        default=None,
        help="namespace to render charts into (default: default), and where manifests without one are placed for "
        "--scanner-report ranking, as kubectl apply -n does",
    )
    gt.add_argument(
        "--containerfile",
        action="append",
        default=[],
        metavar="PATH[=IMAGE][,context=DIR][,target=STAGE]",
        help="a Containerfile to audit and, with --sarif-report, the build that ships code (context defaults to "
        "its directory: context=. for docker build -f deploy/Containerfile .); repeat",
    )
    gt.add_argument("--platform", choices=PLATFORMS)
    gt.add_argument("--version", dest="pversion", help="OpenShift (4.20) or Kubernetes (1.33) version")
    gt.add_argument("--exceptions", default=None, help="exception list (kube-noob.io/v1 ExceptionList)")
    gt.add_argument("--receipt", default=None, metavar="PATH", help=_RECEIPT_HELP)
    gt.add_argument(
        "--github-annotations",
        action="store_true",
        help="also print the findings as GitHub Actions workflow commands, so they appear on the pull request "
        "instead of in a log. GitHub shows ten of each kind per step, so the tenth says how many are not shown",
    )
    gt.add_argument(
        "--cni",
        default=None,
        help="the cluster's CNI as NAME or NAME:VERSION (calico:3.32, ovn-kubernetes, cilium:1.18). No manifest "
        "states it, so KN-N014 -- an AdminNetworkPolicy or BaselineAdminNetworkPolicy the CNI stopped enforcing, "
        "which Calico did in 3.32 without reporting an error -- is reported as NOT EVALUATED until you name it, "
        "rather than counted clean",
    )
    gt.add_argument(
        "--oscal",
        action="store_true",
        help="emit an OSCAL 1.2.3 assessment-results document instead of the gate report: the same document "
        "`kube-noob audit --oscal` writes, from the gate's own coverage record. The exit code is unchanged, so "
        "the gate verdict is the same with the flag as without",
    )
    gt.add_argument(
        "--oscal-import-ap",
        default=None,
        metavar="HREF",
        help="the assessment plan this document is assessed against; without it the document says plainly that "
        "no plan was imported",
    )
    gt.add_argument("--fail-on", default="high", choices=["info", "low", "medium", "high", "critical", "never"])
    gt.add_argument(
        "--quiet",
        action="store_true",
        help="print nothing when the gate passes (a failing gate still reports in full). For pre-commit hooks and "
        "other places where a silent success is the point; the exit code carries the verdict either way",
    )
    gt.add_argument(
        "--skip-unreadable",
        action="store_true",
        help="gate the files that could be read and list the rest under 'unreadable' in the report; without it a "
        "file that is not UTF-8 or not YAML exits 5, which a pipeline can tell apart from 1 (findings at or above "
        "--fail-on)",
    )
    gt.add_argument("--chart-path", default=None, help="the chart in the repository: findings point at its templates")
    gt.add_argument("--sarif", default=None, help="write SARIF 2.1.0 here (GitHub code scanning)")
    gt.add_argument("--summary", default=None, help="write the Markdown summary here ($GITHUB_STEP_SUMMARY)")
    gt.add_argument(
        "--html",
        default=None,
        help="write a self-contained HTML report here: one file, no network, nothing the browser "
        "fetches -- for forwarding to a reviewer who will not read JSON",
    )
    gt.add_argument("--codequality", default=None, help="write GitLab code quality JSON here")
    gt.add_argument(
        "--scanner-report",
        action="append",
        default=[],
        help="Trivy or Grype JSON, CycloneDX or SPDX SBOM, or RHACS image JSON of a deployed image; repeat. Fixable "
        "or known-exploited findings at --fail-on fail the gate",
    )
    gt.add_argument("--vex", action="append", default=[], help="Red Hat CSAF VEX for --scanner-report; repeat")
    gt.add_argument("--kev", default=None, help="the CISA KEV catalog JSON for --scanner-report")
    gt.add_argument(
        "--sarif-report",
        action="append",
        default=[],
        help="SARIF 2.1.0 from Semgrep, Bandit, SpotBugs, ESLint or CodeQL; repeat. Security findings at --fail-on "
        "fail the gate unless no --containerfile ships the file",
    )
    gt.add_argument(
        "--source-root",
        action="append",
        default=[],
        help="an absolute directory the SAST tools ran in (the current directory always is one); repeat",
    )
    gt.add_argument(
        "--trust-report-vex",
        action="store_true",
        help="honour a CycloneDX report's own analysis (not_affected, resolved, false_positive); off by default: "
        "whoever wrote the report could otherwise clear its findings",
    )

    vf = sub.add_parser(
        "verify",
        help="Check a change BEFORE it is applied: manifests (-f) or a command (--command); allow, deny or "
        "not-determined",
        description="One verdict for a change: allow, deny (it adds findings at or above --fail-on, or a command "
        "grants cluster-admin, the privileged SCC or wildcard RBAC) or not-determined (what it does cannot be read "
        "from its text and the local files: a URL, exec, a delete, a strategic-merge patch, a program or wrapper "
        "verify does not model that is given a kube command). In --command, kubectl apply -f - with nothing on stdin "
        "is not determined; verify -f - with nothing on stdin is a usage error (exit 2). A command is never run: its "
        "files are read inside the working directory, no link followed, no network. Uses the gate's own audit, so "
        "`verify -f X` and `gate -f X` agree on every finding. --against /dev/null is an empty baseline. Exit codes: "
        "0 allow, 1 deny, 2 a usage or configuration error (a missing file, a bad --cni), 4 an internal error or "
        "refused input, 5 not determined (0 with --allow-undetermined; a deny stays 1). Example: kube-noob verify "
        "--command 'kubectl apply -f k8s/ -n shop'",
    )
    vf.add_argument("-f", "--file", action="append", default=[], help="proposed manifests: a file, a directory or -")
    vf.add_argument(
        "--command",
        dest="change_command",
        default=None,
        help="the command line to check (kubectl, oc, helm, kustomize; through sh -c, env, sudo, xargs and the "
        "rest). Its files are read relative to the current directory",
    )
    vf.add_argument(
        "--against",
        action="append",
        default=[],
        help="the current state of the same objects (a file or directory); only findings the change ADDS count",
    )
    vf.add_argument("--platform", choices=PLATFORMS)
    vf.add_argument("--version", dest="pversion", help="OpenShift (4.20) or Kubernetes (1.33) version")
    vf.add_argument("--fail-on", default="high", choices=["info", "low", "medium", "high", "critical", "never"])
    vf.add_argument("--exceptions", default=None, help="exception list (kube-noob.io/v1 ExceptionList)")
    vf.add_argument("--cni", default=None, help="the cluster's CNI as NAME or NAME:VERSION, as for `gate`")
    vf.add_argument(
        "--allow-undetermined",
        action="store_true",
        help="exit 0 instead of 5 when the verdict is not-determined (the reasons are still printed). Off by "
        "default: a check before an action fails closed",
    )
    pl = sub.add_parser(
        "plan",
        help="What a kubectl command would stop, cut off and destroy, before it runs",
        description="Reads one kubectl, oc or helm command (apply -f, patch, set image, scale, delete, rollout "
        "restart, drain, helm upgrade, helm uninstall, create quota) and "
        "says what it does to what is running: the pods that stop, the Services left with no ready endpoint, the "
        "routes that then go nowhere, the volumes whose data is deleted, the disruption budgets that block a drain, "
        "the new pods a ResourceQuota refuses, no node takes or that name something which is not there. "
        "The command is never run, nothing is changed and Secrets are never read. With --cluster-enabled the objects "
        "come from the context the command itself names, read-only; with -f from files you exported. Exit codes: 0 "
        "allow (everything it needed was read and nothing running loses its last pod, endpoint or volume), 1 deny "
        "(something breaks), 2 a usage error, 4 refused input, 5 not determined (something was not read, or the "
        "command is not one it models). Example: kube-noob --cluster-enabled plan 'kubectl delete ns shop'",
    )
    pl.add_argument("change", nargs="+", metavar="COMMAND", help="the command, quoted, or after `--`")
    pl.add_argument("-f", "--file", action="append", default=[], help="exported objects instead of the live cluster")
    pl.add_argument(
        "--complete",
        action="store_true",
        help="with -f: the files hold every object of the namespaces in them (every namespace, for a drain), so a "
        "kind they lack is taken as not there; the answer is only as good as that",
    )
    pl.add_argument(
        "--strict",
        action="store_true",
        help="also ask whether the new pods start: an allow becomes `not determined` (exit 5) when nothing shows it, "
        "such as an image that no pod runs and no node has. For a pipeline that waits for the rollout",
    )
    pl.add_argument(
        "--rendered",
        default=None,
        metavar="FILE",
        help="for helm upgrade: what the chart makes (helm template RELEASE CHART --is-upgrade with your values)",
    )
    pl.add_argument(
        "--current",
        default=None,
        metavar="FILE",
        help="for helm upgrade: what the release has now (helm get manifest RELEASE)",
    )
    pl.add_argument(
        "--promise",
        action="store_true",
        help="with --cluster-enabled: keep what this answer claims, for `kube-noob prove` to check after the command",
    )
    pl.add_argument(
        "--keep-undo",
        action="store_true",
        help="with --cluster-enabled: keep on this machine what the command changes, for `kube-noob undo`",
    )
    rh = sub.add_parser(
        "rehearse",
        help="Whether an upgrade that drains your nodes one by one gets to the end, and where it stops",
        description="An upgrade drains every node in turn. This asks what each drain would do before the first is "
        "touched: the disruption budgets that let no pod go and the nodes they stop the rollout at, the pods no other "
        "node takes, the Services that go dark while a node is away, the volumes and pods that are lost, and the "
        "copies the nodes left cannot hold in whatever order. Nothing is drained, nothing is changed and Secrets are "
        "never read. Exit codes: 0 every node can be drained and nothing is lost or dark while one is away, 1 the "
        "rollout stops or something is, 2 a usage error, 4 refused input, 5 not determined. Example: kube-noob "
        "--cluster-enabled rehearse -l node-role.kubernetes.io/worker",
    )
    rh.add_argument("node", nargs="*", metavar="NODE", help="the nodes that are upgraded (default: every node)")
    rh.add_argument("-l", "--selector", default=None, metavar="LABELS", help="the nodes with these labels: k=v, or k")
    rh.add_argument(
        "--surge",
        action="store_true",
        help="nodes are replaced: a new one is there before each old one goes, which does not come back (managed "
        "node pools). Without it a node comes back when it is done (kubeadm, OpenShift)",
    )
    rh.add_argument("-f", "--file", action="append", default=[], help="exported objects instead of the live cluster")
    rh.add_argument(
        "--complete",
        action="store_true",
        help="with -f: the files hold every object of every namespace, so a kind they lack is taken as not there",
    )
    pv = sub.add_parser(
        "prove",
        help="Hold the last `plan --promise` to what the cluster did, and keep the score",
        description="Run it after the command. Reads the cluster again and says whether what plan promised came true: "
        "the pods that were to stop, the Services that were to go dark, the volumes that were to be deleted, and that "
        "no other Service of those namespaces stopped answering. The answer goes into a record on this machine, misses "
        "included; `--record` shows it. "
        "Nothing is sent anywhere and nothing is changed in the cluster. Exit codes: 0 every claim held, 1 at least "
        "one did not and nothing was moving any more, 2 a usage error, 4 a promise or a record that cannot be used, "
        "5 not settled (the command did not run or is not over, this is another cluster, or something was not read). "
        "Example: kube-noob --cluster-enabled prove",
    )
    pv.add_argument("promise", nargs="?", metavar="ID", help="which promise (default: the last one made)")
    pv.add_argument(
        "--wait", type=_seconds, default=120.0, metavar="SECONDS", help="how long it may take (default: 120)"
    )
    pv.add_argument(
        "--record", action="store_true", help="show how often plan was right on each cluster, and each miss"
    )
    pv.add_argument("--case", metavar="FILE", help="write a miss as a case to share, with the names in it replaced")
    ud = sub.add_parser(
        "undo",
        help="Put a change back, and leave alone what somebody else changed since",
        description="For a change that `plan --keep-undo` kept before it ran, or that an agent made while the hooks of "
        "`hook install --prove` were there. Compares what the change did with what is there now and says what can be "
        "put back, what somebody has changed since and is left alone, and what no command brings back. --script prints "
        "the kubectl commands. Each carries the state it was made for, so the API server refuses it when somebody "
        "comes in between. kube-noob runs none of them. Values that look like a credential are not kept. Exit codes: "
        "0 all of it can be put back or is already, 1 only part of it, 2 a usage error, 4 a kept change that cannot "
        "be used, 5 not determined. Example: kube-noob --cluster-enabled undo --script > undo.sh",
    )
    ud.add_argument("change", nargs="*", metavar="ID", help="which changes (default: the last one kept)")
    ud.add_argument("--agent", action="store_true", help="every change an agent made in the last day, as one")
    ud.add_argument("--since", type=_minutes, metavar="TIME", help="with --agent: how far back, such as 90m, 2h or 3d")
    ud.add_argument(
        "--script", action="store_true", help="print the kubectl commands as a script, the report on stderr"
    )
    ud.add_argument("--list", action="store_true", help="show what is kept, for 30 days at most")
    rp = sub.add_parser(
        "respond",
        help="Somebody may be in a pod: how to cut it off, what to take away, keep and change, as scripts to read",
        description="For a pod you suspect. Works out what a quarantine by NetworkPolicy leaves open, because policies "
        "add up; who has the node if the pod can take it; what its account may do and who shares it; which tokens "
        "outlive the pod; what its token did, by the audit log; and which Secrets to change, by name. --script prints "
        "one step as shell commands that you read and run: cut, rights, keep, end, account, or restore after a false "
        "alarm. kube-noob runs none of them and reads no Secret. With a newer audit log, --after TIME says whether "
        "anybody still acts with what was taken away. Exit codes: 0 the steps close every way known here, 1 a way "
        "stays open or somebody still acts, 2 a usage error, 4 refused input, 5 not determined. Example: kube-noob "
        "--cluster-enabled respond web-7d9f -n shop --audit-log audit.log",
    )
    rp.add_argument("pod", metavar="POD", help="the name of the pod")
    rp.add_argument("-n", "--namespace", required=True, help="its namespace")
    rp.add_argument("--context", help="the kubeconfig context to read (default: the current one)")
    rp.add_argument(
        "-f", "--file", action="append", default=[], help="exported objects instead of a cluster, repeat for several"
    )
    rp.add_argument("--complete", action="store_true",
                    help="your word that -f holds every object of the namespaces in it")  # fmt: skip
    rp.add_argument("--audit-log", action="append", default=[], metavar="FILE",
                    help="the API server's audit log (JSON lines); repeat for several files")  # fmt: skip
    rp.add_argument("--pod-file", metavar="FILE",
                    help="the pod.yaml that the step `keep` saved, for a pod that was ended since")  # fmt: skip
    rp.add_argument("--after", metavar="TIME",
                    help="when the steps were done (RFC 3339 with a zone): did anybody act since")  # fmt: skip
    rp.add_argument("--script", choices=("cut", "rights", "keep", "end", "account", "restore"),
                    help="print this step as a script, the report on stderr")  # fmt: skip
    dr = sub.add_parser(
        "drill",
        help="Stage the attacks kube-noob claims to catch on your own evidence, and say which it caught",
        description="Each drill writes one attack -- an exec into a pod, its token used from elsewhere, a forged pod "
        "address, a Falco alert, a line that gives one key twice -- into a copy of the manifests, audit log and "
        "sensor events you give `posture contain`, against the first exported Pod the review reads contained, and "
        "assesses the copy again. Nothing is run and no file is changed. A drill the evidence cannot carry is not "
        "staged and never counted as caught; a missed one names what to export. Exit codes: 0 every staged drill "
        "was caught, 1 at least one was missed, 2 a usage error, 4 refused input, 5 no drill could be staged.",
    )
    dr.add_argument("-f", "--file", action="append", default=[], help="the manifests (a cluster export's Pods)")
    dr.add_argument("--profile", default=None, help="the ContainmentProfile, as for `posture contain`")
    dr.add_argument("--audit-log", action="append", default=[], help="the API server's audit log (JSON lines)")
    dr.add_argument("--sensor-events", action="append", default=[], help="Falco, Tetragon or Hubble JSON lines")
    dr.add_argument("--collected-at", default=None, help="when the manifests were collected (RFC 3339 with a zone)")
    dr.add_argument(
        "--audit-policy",
        default=None,
        help="the audit policy that wrote --audit-log, as for `posture contain`: a drill it would not write is "
        "not staged",
    )
    dr.add_argument("--canary", default=None, help="the canary nonce, as for `posture contain`")
    dr.add_argument(
        "--only", action="append", default=[], help="run only this drill (repeat); `--only list` names them"
    )
    ab = sub.add_parser(
        "agent-box",
        help="A box for one AI agent: an account of its own, the rights it needs, and whether the box holds",
        description="A short file says what the agent is for. This writes its account, its Roles, an admission policy "
        "that lets it change the image, number of pods and resources of a workload and not whom it runs as, a lane of "
        "its own at the API server and, for an agent inside the cluster, a closed network and its pod. Nothing is "
        "applied. --check -f EXPORT says what of it is missing or different in your cluster, and what leads around it. "
        "Exit codes of --check: 0 it holds, 1 it does not, 2 a usage error, 5 not determined. Example: kube-noob "
        "agent-box --example > fixer.yaml && kube-noob agent-box fixer.yaml -o box.yaml",
    )
    ab.add_argument("box", nargs="?", metavar="FILE", help="the agent's file")
    ab.add_argument("--example", action="store_true", help="print a file to begin with")
    ab.add_argument(
        "-o", "--output", default=None, help="write the objects here, and the next commands to the terminal"
    )
    ab.add_argument("--check", action="store_true", help="hold an export of the cluster to the agent's file")
    ab.add_argument(
        "-f", "--file", action="append", default=[], help="with --check: an export, a folder or '-'; repeat"
    )
    ab.add_argument("--accept", action="append", default=[], metavar="KEY", help="a finding that is meant to be so")
    hk = sub.add_parser(
        "hook",
        help="Make a coding agent pass `kube-noob verify` before a command that changes a cluster",
        description="`hook claude-code` is a Claude Code PreToolUse hook: it reads the hook JSON on stdin, passes "
        "commands that start no cluster change, and blocks (exit 2) a kubectl, oc or helm change that verify does "
        "not allow, its own errors included; what verify cannot decide it asks you about. `hook codex` is the same for "
        "OpenAI Codex, which cannot ask, so there it blocks. `hook install` prints the "
        "settings to add for the agents it finds; with --write it merges them in. A client-side hook can be bypassed "
        "by an agent with shell access; the admission webhook is the server-side control (SECURITY.md).",
    )
    hk_sub = hk.add_subparsers(dest="hook_cmd", required=True)
    _patch(hk_sub, common)
    hc = hk_sub.add_parser("claude-code", help="Answer one Claude Code PreToolUse call (hook JSON on stdin)")
    hx = hk_sub.add_parser("codex", help="Answer one Codex PreToolUse call (hook JSON on stdin)")
    hi = hk_sub.add_parser(
        "install",
        help="Print (or with --write, merge) the settings that enable the hook",
        description="With --claude-code or --codex, for that agent; with neither, for every one of the two that has a "
        "settings folder in your home folder. Example: kube-noob hook install --write",
    )
    hk_sub.add_parser(
        "before",
        help="Keep a prediction of the agent's command (PreToolUse JSON on stdin); never blocks",
        description="Installed by `hook install --prove`. Reads the cluster (read-only), keeps what `plan` predicts "
        "for the command and prints nothing. It always exits 0: the other hook decides whether a command runs.",
    )
    hk_sub.add_parser(
        "after",
        help="Hold that prediction to the cluster (PostToolUse JSON on stdin); speaks only when it was wrong",
        description="Installed by `hook install --prove`, to run in the background. Watches the cluster until the "
        "prediction is settled, for up to half an hour, and records the outcome. When the prediction was wrong it "
        "tells the agent and you what the cluster shows. It always exits 0.",
    )
    hu = hk_sub.add_parser(
        "unseen",
        help="Changes the agent's account made that no command of the agent accounts for, from the audit log",
        description="Joins what the hooks of `hook install --prove` wrote down (when each command of the agent ran and "
        "which objects it names) with the API server's audit log. Lists the changes of that account that were made "
        "while no command ran, or only a script. Reads files, and no cluster. Exit codes: 0 every change belongs to a "
        "command that names it, 1 some belong to none, 5 not determined. Example: kube-noob hook unseen "
        "--audit-log audit.log --account system:serviceaccount:agents:coder",
    )
    hu.add_argument("--audit-log", action="append", required=True, metavar="FILE", help="repeat for several files")
    hu.add_argument("--cluster", metavar="ID", help="only commands to this cluster (the uid of its kube-system)")
    hu.add_argument("--account", help="the account the agent uses; without it the one whose changes fit is taken")
    hu.add_argument("--skew", type=_seconds_apart, default=5.0, metavar="SECONDS",
                    help="how far the clocks of this machine and the API server may be apart (default 5)")  # fmt: skip
    for p_ in (hc, hx, hi):
        p_.add_argument("--platform", choices=PLATFORMS, default="kubernetes")
        p_.add_argument("--version", dest="pversion", help="OpenShift (4.20) or Kubernetes (1.33) version")
        p_.add_argument("--fail-on", default="high", choices=["info", "low", "medium", "high", "critical", "never"])
    hi.add_argument("--claude-code", action="store_true", help="install for Claude Code")
    hi.add_argument("--codex", action="store_true", help="install for OpenAI Codex, which blocks where Claude asks")
    scope = hi.add_mutually_exclusive_group()
    scope.add_argument(
        "--user",
        dest="scope",
        action="store_const",
        const="user",
        help="your home folder (default when no agent is named)",
    )
    scope.add_argument(
        "--project",
        dest="scope",
        action="store_const",
        const="project",
        help="this project (default when an agent is named)",
    )
    scope.add_argument(
        "--local",
        dest="scope",
        action="store_const",
        const="local",
        help="Claude Code only: .claude/settings.local.json, not committed",
    )
    hi.add_argument(
        "--prove",
        action="store_true",
        help="also predict each change the agent makes and check the cluster afterwards (reads the cluster, read-only)",
    )
    hi.add_argument(
        "--write",
        action="store_true",
        help="merge the hook into that file (existing hooks kept, atomic, never through a symbolic link)",
    )

    bd = sub.add_parser(
        "build",
        help="Build insight: why a build failed, and a Containerfile and image audit",
        description="diagnose reads a failed GitHub Actions, Jenkins, Tekton or OpenShift build log and names the "
        "failing step, the error, the cause class and the fix. audit checks a Containerfile (and, with --context, "
        "what COPY takes from the build context; with --image-layout, the built image's config and layers). "
        "Examples: kube-noob build diagnose -f build.log; kube-noob build audit -f Containerfile --context .",
    )
    bd_sub = bd.add_subparsers(dest="build_cmd", required=True)
    _patch(bd_sub, common)
    bdd = bd_sub.add_parser("diagnose", help="Name the failing step, the cause class and the fix of a build log")
    bdd.add_argument("-f", "--file", required=True, help="the build log, - for stdin")
    bdd.add_argument("--platform", choices=PLATFORMS)
    bdd.add_argument("--version", dest="pversion", help="the cluster's OpenShift version, for reported issues")
    bda = bd_sub.add_parser(
        "audit",
        help="Audit a Containerfile, the build context and an image on disk (static, offline)",
        description="Exit 1 when a finding is at or above --fail-on. An OCI layout comes from skopeo copy "
        "docker://<image> oci:<dir>, podman save --format oci-dir or buildah push <image> oci:<dir>; nothing is "
        "pulled or extracted.",
    )
    bda.add_argument("-f", "--file", help="the Containerfile or Dockerfile")
    bda.add_argument("--context", help="the build context directory: check what COPY takes from it")
    bda.add_argument("--image-layout", help="an OCI image layout directory of the built image")
    bda.add_argument("--image-platform", default=None, help="os/arch to read from a multi-arch layout (linux/amd64)")
    bda.add_argument("--manifests", help="the workload YAML that runs the image: its probes satisfy KN-B007")
    bda.add_argument("--fail-on", default="high", choices=["info", "low", "medium", "high", "critical", "never"])
    bco = bd_sub.add_parser(
        "contents",
        help="What is in an image on disk, and whether a scanner that calls it clean had anything to read",
        description="Reads the final filesystem of a built image: whether its package records are there, whether its "
        "operating system still gets security updates, which programs have more rights than their caller, what the "
        "build left behind in any layer, and which programs anybody in the container may rewrite. It names no CVE and "
        "runs nothing of the image. Get the layout with skopeo copy docker://IMAGE oci:DIR, or docker save IMAGE | "
        "tar -x -C DIR. Exit codes: 0 nothing found, 1 at "
        "least one finding, 2 a usage error, 5 not determined. Example: kube-noob build contents --image-layout img/",
    )
    bco.add_argument("--image-layout", required=True, help="an OCI image layout directory of the built image")
    bco.add_argument("--image-platform", default=None, help="os/arch to read; without it every platform is read")
    bco.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: shown and not counted; repeat",
    )
    bco.add_argument("--packages", action="store_true", help="also list each package with its version")
    bdf = bd_sub.add_parser(
        "diff",
        help="What a new version of an image brings that the old one did not have",
        description="Compares two built images: packages added, removed, newer or taken back to an older version, "
        "files that differ although their package is the same version, new programs that no package owns, new rights, "
        "ports and user, and what `build contents` finds only in the new one. With --base it says what came with the "
        "base image. It names no CVE and runs nothing of the images. Get each layout with skopeo copy docker://IMAGE "
        "oci:DIR, or docker save IMAGE | tar -x -C DIR. Exit codes: 0 nothing to look at, 1 at least one finding, 2 a "
        "usage error, 5 not determined. Example: kube-noob build diff --before old/ --after new/",
    )
    bdf.add_argument("--before", required=True, metavar="DIR", help="an OCI image layout directory of the old image")
    bdf.add_argument("--after", required=True, metavar="DIR", help="the same of the new one")
    bdf.add_argument("--base", default=None, metavar="DIR", help="the same of the base image the new one is built on")
    bdf.add_argument("--image-platform", default=None, help="os/arch to read; without it every platform is compared")
    bdf.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: shown and not counted; repeat",
    )
    bfi = bd_sub.add_parser(
        "fits",
        help="Whether an image has the programs and the user that a pod asks it for",
        description="Holds a built image to the pods that use it, before a node does: whether the command, the exec "
        "probes and the lifecycle hooks name programs that are in the image, with their interpreter or loader and the "
        "right to run them, whether the user exists and passes runAsNonRoot, and whether the volumes can be mounted "
        "where the pod wants them and what they hide. It runs nothing of the image. Get the "
        "layout with skopeo copy docker://IMAGE oci:DIR, or docker save IMAGE | tar -x -C DIR. Exit codes: 0 it fits, "
        "1 at least one thing is missing, 2 a usage error, 5 not determined. Example: kube-noob build fits "
        "--image-layout img/ --image registry.example.com/web:1.4 -f deployment.yaml",
    )
    bfi.add_argument("--image-layout", required=True, help="an OCI image layout directory of the built image")
    bfi.add_argument("-f", "--file", action="append", required=True, help="manifests: file, directory or '-'; repeat")
    bfi.add_argument(
        "--image",
        action="append",
        default=[],
        metavar="NAME",
        help="the image's name in the manifests; one that is named by its digest there needs none; repeat",
    )
    bfi.add_argument("--image-platform", default=None, help="os/arch to read; without it every platform is read")
    bfi.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: shown and not counted; repeat",
    )
    ban = bd_sub.add_parser(
        "analytics",
        help="Flaky tests, slow steps and their trend, failure classes over time, from a CI history folder",
        description="Reads one folder per run: run.json (the GitHub Actions run with its jobs and steps), JUnit XML "
        "reports and optional build logs. Example: kube-noob build analytics --history ci-history/",
    )
    ban.add_argument("--history", required=True, help="the folder of run folders")
    ban.add_argument("--top", type=int, default=20, help="rows per table (1-200)")
    bhi = bd_sub.add_parser(
        "history",
        help="Write a CI history folder from the GitHub Actions API (read-only; needs ci.githubEnabled)",
        description="GET only, to ci.githubApiUrl only, with a random pause between requests and every attempt of "
        "every run. Test reports and logs are not fetched: add JUnit artifacts with gh run download. Example: "
        "GITHUB_TOKEN=<token> kube-noob build history --github acme/shop --workflow ci.yml -o ci-history",
    )
    bhi.add_argument("--github", required=True, help="owner/repo")
    bhi.add_argument("--workflow", default=None, help="the workflow file (ci.yml) or id; default: every workflow")
    bhi.add_argument("--branch", default=None, help="only runs on this branch")
    bhi.add_argument("--max-runs", type=int, default=None, help="attempts to read (default ci.maxRuns, 200)")
    bhi.add_argument("-o", "--output", required=True, help="the history folder to write")
    rh = sub.add_parser(
        "rhacs",
        help="Compare RHACS (StackRox) policies with kube-noob's rules: overlap, related, gaps, outside its scope",
        description="Maps every policy in an RHACS export (the portal's Export policy to JSON, or POST "
        "/v1/policies/export) to kube-noob rules by name and criteria, and says why the rest differ: image and "
        "vulnerability data, runtime events, API events, label conventions, or a deploy-time setting kube-noob has no "
        "rule for. Exit 1 when a policy is unexplained. "
        "Example: kube-noob rhacs compare -f policies.json",
    )
    rh_sub = rh.add_subparsers(dest="rhacs_cmd", required=True)
    _patch(rh_sub, common)
    rhc = rh_sub.add_parser("compare", help="Compare an export (-f) or Central's policies (--live, read-only)")
    rhc.add_argument("-f", "--file", default=None, help="policy export (JSON), - for stdin")
    rhc.add_argument(
        "--live",
        action="store_true",
        help="read Central's policies (GET only; needs rhacs.enabled, rhacs.endpoint and $ROX_API_TOKEN)",
    )
    rhc.add_argument(
        "--outcome",
        action="append",
        default=[],
        choices=["overlap", "related", "gap", "outside", "unexplained"],
        help="with --format text: only these outcomes; repeat",
    )
    rhk = rh_sub.add_parser(
        "check",
        help="Ask RHACS's deploy-time policies about manifests, without Central (offline)",
        description="Decides each policy on each workload as StackRox's own engine does, from files. What a file does "
        "not show is not determined and no pass: an image's packages, a Service or a role that may exist elsewhere. "
        "Names the policies that StackRox takes and that can never be violated. Without -p the policies StackRox "
        "comes with are asked. Exit 0 nothing violated, 1 a policy is violated or guards nothing, 5 not determined. "
        "What the reports of a scanner (-r) say of the images is asked too: what is fixable, how old, by whom, which "
        "line of the Dockerfile. Names what Central misses because BuildKit writes a line otherwise. "
        "Example: kube-noob rhacs check -f k8s/ -r trivy.json --format text",
    )
    rhi = rh_sub.add_parser(
        "image",
        help="Ask RHACS's build-time policies about an image, as roxctl image check does, without Central (offline)",
        description="Decides each policy of the build stage on the image that a report is about: Trivy's (with "
        "--list-all-pkgs, which holds the configuration too), Grype's, the one of kube-noob vuln scan, an SBOM, or "
        "Central's own (GET /v1/images/ID). What a report does not say is not determined and no pass. Exit 0 nothing "
        "violated, 1 a policy is violated, guards nothing or is missed by Central, 5 not determined. Example: trivy "
        "image -f json --list-all-pkgs -o app.json IMAGE && kube-noob rhacs image -r app.json --format text",
    )
    rhr = rh_sub.add_parser(
        "runtime",
        help="Ask RHACS's runtime policies about Tetragon's export and the audit log, without Central (offline)",
        description="Decides the policies on processes for every process in Tetragon's export, and those on exec, "
        "port-forward and the audit log for every request in the API server's audit log. Names what Central's "
        "policies never see: a list of every Secret, and who acted as somebody else for an exec. Exit 0 nothing "
        "violated, 1 a policy is violated or guards nothing, 5 not determined. Example: kube-noob rhacs runtime "
        "--events tetragon.log --audit-log audit.log -f k8s/ --format text",
    )
    rhv = rh_sub.add_parser(
        "coverage",
        help="For each RHACS policy: what it takes to answer it without Central, and what can block it (offline)",
        description="Goes through the policies of an export, or those RHACS comes with, and says for each what has to "
        "be given to get an answer (manifests, a scanner's report, Tetragon's events, the audit log, Hubble's flows) "
        "and what can stop it without RHACS: an admission policy, a list of images, a tracing policy, or nothing and "
        "why. Exit 0 each can be answered, 1 one never can. Example: kube-noob rhacs coverage -p policies.json "
        "--format text",
    )
    rhq = rh_sub.add_parser(
        "risk",
        help="Rank the workloads by RHACS's risk score, without Central, and say what is not in the score (offline)",
        description="Works out Central's risk for each workload from files: the policies it violates, programs it did "
        "not use to run, the vulnerabilities, tools, number of packages and age of its images, how it is set up and "
        "who can reach it. Each factor is shown with its reason. A factor that the input does not answer is named, and "
        "the score is then the least it can be. Exit 0 ranked, 5 something was not read. Example: kube-noob rhacs risk "
        "-f export.yaml -r app.json --complete --format text",
    )
    rhe = rh_sub.add_parser(
        "enforce",
        help="Write RHACS policies as ValidatingAdmissionPolicies, so the API server itself refuses (offline)",
        description="A policy on kubectl exec, attach and port-forward, or on a setting of a workload, becomes a "
        "ValidatingAdmissionPolicy and its binding, which Kubernetes 1.30 and later asks with nothing installed. A "
        "policy that cannot be carried over whole is named with the reason and not written. It denies where Central "
        "would block and warns where Central only alerts, unless --action says otherwise. With a scanner's reports "
        "(-r) a policy on images becomes the list of those that violate it. With --tetragon a policy on processes "
        "becomes a tracing policy that tells of the program, or ends it with --action Deny. Applies nothing. Exit 0 "
        "all written, 5 some not carried. Example: kube-noob rhacs enforce -p policies.json -o guards.yaml",
    )
    rhe.add_argument("-o", "--output", default=None, help="the file to write (default: standard output)")
    rhe.add_argument("--action", choices=["Deny", "Warn", "Audit"], default=None, help="what each binding does")
    rhe.add_argument("--tetragon", action="store_true",
                     help="also write the policies on processes and files, as tracing policies for Tetragon",
                     )  # fmt: skip
    rhe.add_argument("--partly", action="store_true",
                     help="with --tetragon: write a policy on processes without the names that no filter of the kernel "
                     "can say, and name them")  # fmt: skip
    rhe.add_argument("--exclude-by-pod-name", action="store_true",
                     help="for exec: hold an exclusion of a workload to the pod's name, which is wider")  # fmt: skip
    rhe.add_argument("--everywhere", action="store_true",
                     help="also in kube-system, openshift-* and the like, and for the cluster's own accounts, which "
                     "Central leaves alone")  # fmt: skip
    rhe.add_argument("--break-glass", action="store_true",
                     help="let a workload past that has the annotation admission.stackrox.io/break-glass, as Central "
                     "does")  # fmt: skip
    rhb = rh_sub.add_parser(
        "bypasses",
        help="Who used break-glass to get past RHACS, on what, for how long, and which policies it went past",
        description="Reads the annotation admission.stackrox.io/break-glass from manifests or an export, and from the "
        "API server's audit log who set it, when, with what, what else was changed while it was there and who took it "
        "away. Asks the deploy-time policies about each workload, so that it says what would have been blocked. RHACS "
        "alerts that the annotation is there and keeps none of the rest. Exit 0 none open, 1 one is open or has "
        "no ticket (--ticket), 5 not determined. Example: kube-noob rhacs bypasses -f export.yaml --audit-log "
        "audit.log --ticket '^INC-[0-9]+$' --format text",
    )
    rhb.add_argument("--audit-log", action="append", default=[], help="the API server's audit log (JSON lines); repeat")
    rhb.add_argument("--ticket", default="", help="a pattern that the annotation's text has to match")
    rhg = rh_sub.add_parser(
        "break-glass",
        help="An admission policy that lets break-glass through only with a ticket, a time and the right group",
        description="Writes a ValidatingAdmissionPolicy and its binding (Kubernetes 1.30, nothing to install). "
        "Whoever sets admission.stackrox.io/break-glass then has to name a ticket and, in kube-noob.com/"
        "break-glass-until, a time that is at most --hours ahead. When it is over, the workload can only be changed "
        "without the annotation, and then RHACS is asked again. Applies nothing. Example: kube-noob rhacs break-glass "
        "--ticket '^(INC|CHG)-[0-9]+$' --hours 8 --group sre -o break-glass.yaml",
    )
    rhg.add_argument("--ticket", required=True, metavar="PATTERN", help="a pattern that the annotation has to match")
    rhg.add_argument("--hours", type=int, default=8, help="how long it may last (8)")
    rhg.add_argument("--group", action="append", default=[], help="who may set it; repeat (default: whoever may change "
                     "the workload)")  # fmt: skip
    rhg.add_argument("--action", choices=["Deny", "Warn", "Audit"], default="Deny", help="what the binding does (Deny)")
    rhg.add_argument("-o", "--output", default=None, help="the file to write (default: standard output)")
    rhp = rh_sub.add_parser(
        "report",
        help="One page to send around and tables to work through: policies, break-glass, images by layer, secrets",
        description="Puts rhacs check, rhacs bypasses and vuln layers into one HTML page that begins with what to do "
        "first and who does it, and into CSV files with a row for each finding. The page loads nothing and prints "
        "whole. What was not checked has its own section. Exit 0 nothing found, 1 there are findings, 5 not "
        "determined. Example: kube-noob rhacs report -f export.yaml -r app.json --base base.json --audit-log "
        "audit.log -o report.html --csv tables/",
    )
    rhp.add_argument("-o", "--output", default=None, help="the HTML page to write")
    rhp.add_argument("--csv", default=None, metavar="FOLDER", help="write the tables here, one CSV file for each kind")
    rhp.add_argument("-r", "--report", action="append", default=[],
                     help="an image's report from Trivy or RHACS (JSON); repeat")  # fmt: skip
    rhp.add_argument("--base", default=None, help="the report of the base image, from the same scanner")
    rhp.add_argument("--audit-log", action="append", default=[], help="the API server's audit log (JSON lines); repeat")
    rhp.add_argument("--ticket", default="", help="a pattern that the text of a break-glass annotation has to match")
    for q in (rhk, rhi, rhr, rhq, rhe):
        q.add_argument("-r", "--report", action="append", default=[], required=q is rhi,
                       help="an image's report from Trivy, Grype, vuln scan or Central, or an SBOM (JSON); repeat",
                       )  # fmt: skip
        q.add_argument("--kev", default=None, metavar="FILE", help="CISA's list of holes used in attacks, for CISA KEV")
    for q, need in ((rhk, True), (rhq, True), (rhv, None), (rhi, None), (rhr, False), (rhe, None), (rhb, False),
                    (rhp, True)):  # fmt: skip
        if need is not None:
            q.add_argument("-f", "--file", action="append", default=[], required=need,
                           help="manifests, a directory of them or - for stdin; repeat")  # fmt: skip
        q.add_argument("-p", "--policies", action="append", default=[],
                       help="an export (JSON) or SecurityPolicy resources; repeat (default: StackRox's own)",
                       )  # fmt: skip
        q.add_argument("--policy", action="append", default=[], help="only policies of this name, * allowed; repeat")
        q.add_argument("--skip", action="append", default=[], help="not policies of this name, * allowed; repeat")
        q.add_argument("--disabled", action="store_true", help="also ask policies that are disabled")
        if need is not None and q is not rhb:
            q.add_argument("--complete", action="store_true",
                       help="the manifests are all there is in the cluster: what they lack does not exist")  # fmt: skip
        q.add_argument("--cluster", default="", help="the cluster's id in Central, for scopes that name one")
    rhk.add_argument("--no-image", action="store_true",
                     help="leave out the policies that only a scan of the image can answer")  # fmt: skip
    for q in (rhr, rhq):
        q.add_argument(
            "--events", action="append", default=[], help="Tetragon's export (JSON lines), - for stdin; repeat"
        )
        q.add_argument("--learned", action="append", default=[],
                       help="an earlier export of Tetragon: what each container ran in it is its baseline; repeat",
                       )  # fmt: skip
    rhr.add_argument("--audit-log", action="append", default=[], help="the API server's audit log (JSON lines); repeat")
    rhr.add_argument("--flows", action="append", default=[],
                     help="Hubble's flows (hubble observe -o json), for the policies on network flows; repeat",
                     )  # fmt: skip
    rhr.add_argument("--learned-flows", action="append", default=[],
                     help="an earlier export of Hubble's flows: whom each workload talked to is its baseline; repeat",
                     )  # fmt: skip
    vu = sub.add_parser(
        "vuln",
        help="Vulnerabilities from scanner output: normalise, apply Red Hat VEX, rank by reachability; threat model",
        description="report reads Trivy or Grype JSON, CycloneDX or SPDX JSON SBOMs and RHACS image scans into one "
        "finding per package, version and CVE, drops what Red Hat VEX says is not affected or already fixed (citing "
        "the statement), marks CISA KEV entries, and with the manifests ranks findings by exposure, privileges and "
        "RBAC reach with their attack path. verdict says whether a change of image is allowed: an empty scan is not "
        "an allow, and the matching stays the scanner's. threat writes a STRIDE threat model with the rules, policies "
        "and MITRE ATT&CK techniques for each threat. Offline unless --rhacs-image. Examples: trivy image -f json "
        "--list-all-pkgs -o trivy.json <image> && kube-noob vuln report -r trivy.json -m deploy/ --kev "
        "known_exploited_vulnerabilities.json; kube-noob vuln verdict -r trivy.json --expect-digest sha256:<64> "
        "--db-built 2026-12-20T00:00:00Z --kev known_exploited_vulnerabilities.json --exposure internal",
    )
    vu_sub = vu.add_subparsers(dest="vuln_cmd", required=True)
    _patch(vu_sub, common)
    vr = vu_sub.add_parser(
        "report",
        help="Normalise scanner output, apply VEX and KEV, rank by reachability",
        description="Exit 1 when a fixable or known-exploited finding is at or above --fail-on (default never).",
    )
    vr.add_argument(
        "-r",
        "--report",
        action="append",
        default=[],
        help="Trivy or Grype JSON, a CycloneDX or SPDX 2 JSON SBOM, or an RHACS image (GET /v1/images/{id}); repeat",
    )
    vr.add_argument(
        "--rhacs-image",
        action="append",
        default=[],
        help="read this image's scan from RHACS Central (sha256:<digest>; GET only, needs rhacs.enabled); repeat",
    )
    vr.add_argument(
        "--vex",
        action="append",
        default=[],
        help="Red Hat CSAF VEX: a file, a folder of <year>/cve-*.json or the csaf_vex archive; repeat. The "
        "redhat-vex corpus shard (kube-noob corpus advisories) is read too",
    )
    vr.add_argument("--no-corpus-vex", action="store_true", help="do not read the redhat-vex corpus shard")
    vr.add_argument(
        "--product",
        action="append",
        default=[],
        help="Red Hat product CPE prefix (default: from the report's RHEL release, cpe:/o:redhat:enterprise_linux:9)",
    )
    vr.add_argument("--kev", default=None, help="the CISA KEV catalog (known_exploited_vulnerabilities.json, CC0)")
    vr.add_argument(
        "--trust-report-vex",
        action="store_true",
        help="honour a CycloneDX report's own analysis (not_affected, resolved, false_positive); off by default: "
        "the findings it marks are kept, with a note",
    )
    vr.add_argument(
        "-m",
        "--manifests",
        action="append",
        default=[],
        help="YAML that runs the images (a file or a directory); ranks findings by exposure and privileges; repeat",
    )
    vr.add_argument(
        "-n",
        "--namespace",
        dest="default_namespace",
        help="the namespace objects in -m without one are placed in, as kubectl apply -n does",
    )
    vr.add_argument("--image", default=None, help="treat every report as this image (registry/repo:tag or digest)")
    vr.add_argument("--top", type=int, default=20, help="ranked findings to show (1-200)")
    vr.add_argument(
        "--fail-on",
        default="never",
        choices=["low", "medium", "high", "critical", "never"],
        help="exit 1 when a fixable or known-exploited finding is at or above this severity",
    )
    vc = vu_sub.add_parser(
        "compare",
        help="Why two scanners disagree about one image: not seen, another version, no fix, or their data",
        description="Takes two scans of one image and gives every difference the reason the reports show: a package "
        "one of them did not see or read at another version, a hole one left out by its own rules or because it has no "
        "fix. What is left is where their data disagree. Offline. Exit codes: 0 they name the same, 1 they differ and "
        "each difference has its reason, 2 a usage error, 5 one has none, or it is not known that both are of one "
        "image. Example: kube-noob vuln compare -r trivy.json -r grype.cdx.json",
    )
    vc.add_argument(
        "-r",
        "--report",
        action="append",
        required=True,
        help="a Trivy or Grype JSON report, a CycloneDX report with vulnerabilities, or an RHACS image; exactly two. "
        "trivy --list-all-pkgs and grype -o cyclonedx-json also say which packages they read",
    )
    vc.add_argument(
        "--same-image",
        action="store_true",
        help="You scanned one image twice, and the reports do not show it: they share no digest and no image id",
    )
    vb = vu_sub.add_parser(
        "sbom-diff",
        help="What a new release brings, from its SBOM and the one before: packages added, removed, taken back to an "
        "older version, or changed under the same version",
        description="Compares two SBOMs of one image or program, the old one first. A package that went back to an "
        "older version is a finding, and so is one with the same version and another content where both SBOMs hold its "
        "digest. A new list that is declared incomplete, or in which a kind of package or most of it is missing, is "
        "not determined. Both should come from the same tool. With the images at hand, `build diff` says more. "
        "Offline. Exit codes: 0 nothing found, 1 at least one finding, 2 a usage error, 5 not determined. Example: "
        "kube-noob vuln sbom-diff old.cdx.json new.cdx.json",
    )
    vb.add_argument("old", help="the SBOM of the old one, in CycloneDX or SPDX 2 JSON")
    vb.add_argument("new", help="the SBOM of the new one")
    vb.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: shown and not counted; repeat",
    )
    vg = vu_sub.add_parser(
        "coverage",
        help="Which running images no scan report covers, or only an old or an empty one",
        description="Holds the pods that run to the scan reports, by digest: which image nobody scanned, which was "
        "scanned too long ago or with old data, where the scanner could read nothing, and whose system gets no more "
        "advisories. It also reads the VulnerabilityReport objects of the Trivy Operator. Offline: it scans nothing. "
        "Exit codes: 0 every image was scanned in time, 1 at least one was not, 2 a usage error, 4 refused, such as "
        "more than 20,000 objects, 5 not determined. Example: kubectl get pods,nodes -A -o yaml > export.yaml && "
        "kube-noob vuln coverage -f export.yaml -r scans/",
    )
    vg.add_argument(
        "-f", "--file", action="append", required=True, help="exported pods and nodes: file, directory or '-'"
    )
    vg.add_argument(
        "-r",
        "--report",
        action="append",
        default=[],
        help="a Trivy or Grype JSON report, or an RHACS image; a directory gives its *.json files; repeat",
    )
    vg.add_argument("--max-age", type=int, default=7, metavar="DAYS", help="how old a scan and its data may be (7)")
    vg.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one that is meant to be so, exactly as the report prints it: shown and not counted; repeat",
    )
    va = vu_sub.add_parser(
        "affected",
        help="Which running workloads have one hole or one package, and for which nobody can say",
        description="Holds one CVE, or one package, to every image that runs. An image has it where a report of that "
        "very image lists it, also where the report sets it aside. It does not have it only where a report could have "
        "listed it: you say since when it is known (--known-since) and that the reports left nothing out "
        "(--unfiltered). Everything else is not determined, with the reason. Offline: it scans nothing. Exit codes: "
        "0 no running image has it, 1 at least one has, 2 a usage error, 4 refused, such as more than 20,000 objects, "
        "5 not determined. Example: kubectl get pods,nodes -A -o yaml > export.yaml && kube-noob vuln affected "
        "CVE-2026-1234 --known-since 2026-12-20 --unfiltered -f export.yaml -r scans/",
    )
    va.add_argument("id", nargs="?", default="", metavar="CVE", help="the hole, such as CVE-2026-1234")
    va.add_argument(
        "-f", "--file", action="append", required=True, help="exported pods and nodes: file, directory or '-'"
    )
    va.add_argument(
        "-r",
        "--report",
        action="append",
        default=[],
        help="a Trivy or Grype JSON report, an SBOM, or an RHACS image; a directory gives its *.json files; repeat",
    )
    va.add_argument(
        "--known-since",
        default="",
        metavar="DAY",
        help="the day it got known (2026-12-20): data of that day or before cannot say no",
    )
    va.add_argument(
        "--unfiltered",
        action="store_true",
        help="the reports left nothing out: Trivy without --severity, --ignore-unfixed, --ignore-status, "
        "--ignore-policy, --pkg-types, --skip-*, --vex, .trivyignore or --scanners without vuln, Syft and Grype "
        "without --exclude, RHACS images with includeSnoozed=true",
    )
    va.add_argument(
        "--package", default="", metavar="NAME", help="look for this package too, as on the day no scanner knows it"
    )
    va.add_argument(
        "--below",
        action="append",
        default=[],
        metavar="VERSION",
        help="with --package: only what is older than this version, which has the fix; repeat for each line of "
        "versions it went into",
    )
    va.add_argument(
        "--ecosystem",
        default="",
        metavar="KIND",
        help="with --package: only a package of this kind, where several have the name: npm, pypi, maven, golang, gem "
        "or another one the reports name, and distribution for deb, rpm and apk",
    )
    va.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: that image with what it has, wherever it runs; "
        "shown and not counted; repeat",
    )
    vr = vu_sub.add_parser(
        "rollback",
        help="Which holes come back when a workload is taken back to a version it still keeps",
        description="Reads the earlier ReplicaSets of each Deployment, and the ControllerRevisions of StatefulSets and "
        "DaemonSets, and holds their images to the scan reports: what `kubectl rollout undo` would start, and which "
        "holes the pods would have that they do not have now. Offline: it scans nothing. Exit codes: 0 nothing comes "
        "back, 1 something does, 2 a usage error, 4 refused, such as more than 20,000 objects, 5 not determined. "
        "Example: kubectl get deploy,rs,rc,sts,ds,controllerrevisions,pods,nodes -A -o yaml > export.yaml && kube-noob "
        "vuln rollback -f export.yaml -r scans/",
    )
    vr.add_argument(
        "-f", "--file", action="append", required=True, help="exported workloads, revisions, pods and nodes"
    )
    vr.add_argument(
        "-r",
        "--report",
        action="append",
        default=[],
        help="a Trivy or Grype JSON report, or an RHACS image; a directory gives its *.json files; repeat",
    )
    vr.add_argument(
        "--fixed-tags", action="store_true", help="your registry lets nobody move a tag, so a report of a tag counts"
    )
    vr.add_argument(
        "--unfiltered", action="store_true", help="the reports left nothing out, as with Trivy's --severity"
    )
    vr.add_argument("--max-age", type=int, default=7, metavar="DAYS", help="how old a scan and its data may be (7)")
    vr.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: shown and not counted; repeat",
    )
    vv = vu_sub.add_parser(
        "verdict",
        help="Whether a change of image is allowed, from a scan somebody else already ran",
        description="Reads one Trivy, Grype, CycloneDX, SPDX or RHACS report of the image a change would run. It does "
        "not scan and it does not match packages to holes. Exit codes: 0 allow, 1 deny, 2 a usage error, 5 not "
        "determined. An empty scan is not an allow. A tag is not a digest. Trivy does not write the age of its "
        "vulnerability data: pass --db-built when you measured it, or a quiet report stays not determined. A high or "
        "a known-exploited hole on a path that can be reached, a secret, or a node running a different digest, is a "
        "denial even when something else could not be checked. Offline. Example: kube-noob vuln verdict -r trivy.json "
        "--expect-digest sha256:<64> --db-built 2026-12-20T00:00:00Z --kev kev.json --exposure internal",
    )
    vv.add_argument("-r", "--report", action="append", default=[], help="the scan of the image this change would run")
    vv.add_argument(
        "--baseline", default=None, help="a scan of the image that already runs, to tell a new hole from one"
    )
    vv.add_argument(
        "--baseline-digest", default="", help="the digest of the image that already runs, which --baseline has to be of"
    )
    vv.add_argument(
        "--expect-digest",
        default="",
        help="the digest this change names (sha256:<64> or repo@sha256:<64>); without it nothing is allowed",
    )
    vv.add_argument(
        "--running-digest",
        default="",
        help="the image id a node reports for the workload; a different digest is a denial",
    )
    vv.add_argument(
        "--image-platform",
        default="",
        help="the platform this change will run, such as linux/amd64; a report of another one is not determined",
    )
    vv.add_argument(
        "--exposure",
        default=None,
        choices=["internet", "node", "internal", "none"],
        help="where the image will be reached, when -m is not given; none is not a shown path",
    )
    vv.add_argument(
        "--baseline-exposure",
        default=None,
        choices=["internet", "node", "internal", "none"],
        help="where it is reached now; a wider --exposure makes a hole that is already running into new damage",
    )
    vv.add_argument("--blast", type=int, default=None, help="blast radius 0-10 of the workload; with --exposure")
    vv.add_argument(
        "--db-built",
        default="",
        help="when the vulnerability database was built, if the report does not say (Trivy does not)",
    )
    vv.add_argument("--max-db-age", type=int, default=14, metavar="DAYS", help="how old that database may be (14)")
    vv.add_argument(
        "--at", default="", help="the clock this decision uses, such as 2026-12-28T17:00:00Z (default: now)"
    )
    vv.add_argument(
        "--offline", action="store_true", help="the vulnerability database must not have been fetched for this scan"
    )
    vv.add_argument(
        "--db-fetch-attempted",
        action="store_true",
        help="with --offline: the scanner tried to download a database, so its findings are not trusted",
    )
    vv.add_argument(
        "--require-ecosystem",
        action="append",
        default=[],
        help="a package kind the report must have looked at (npm, pypi, rpm, ...); repeat",
    )
    vv.add_argument(
        "--exception",
        action="append",
        default=[],
        help="a file of exceptions, each with cve, digest, owner and expires; not a Kyverno PolicyException; repeat",
    )
    vv.add_argument("--kev", default=None, help="the CISA KEV catalog; without it a quiet report is not determined")
    vv.add_argument("--vex", action="append", default=[], help="Red Hat CSAF VEX to apply to rpm findings; repeat")
    vv.add_argument("--product", action="append", default=[], help="Red Hat product CPE prefix; repeat")
    vv.add_argument(
        "-m",
        "--manifests",
        action="append",
        default=[],
        help="YAML that will run the image; the exposure is read from it and --exposure is not",
    )
    vv.add_argument(
        "-n",
        "--namespace",
        dest="default_namespace",
        help="the namespace objects in -m without one are placed in",
    )
    vl = vu_sub.add_parser(
        "layers",
        help="Which instruction of an image brought each hole and secret, and whether it is the base image's or yours",
        description="Reads Trivy's report of an image, or RHACS's (roxctl image scan -o json), and lists its holes and "
        "secrets by the instruction that brought them, with what to do about each: take a newer base image, or change "
        "that line. Give the base image's own report with --base to know where it ends; else that is guessed as Trivy "
        "guesses it, and said to be. A secret that the scanner found is named and never printed, and build arguments "
        "are left out. Exit 0 no hole and no secret, 1 there are "
        "some, 5 not determined. Example: trivy image --scanners vuln,secret --list-all-pkgs -f json -o app.json "
        "app:1.2 && kube-noob vuln layers -r app.json --base base.json --format text",
    )
    vl.add_argument(
        "-r", "--report", action="append", required=True, help="the image's report (JSON), - for stdin; repeat"
    )
    vl.add_argument("--base", default=None, help="the report of the base image, from the same scanner")
    vd = vu_sub.add_parser(
        "db",
        help="Make the data that `vuln scan` asks, from advisories in the OSV format",
        description="Reads advisories in the OSV format once and writes one file for `vuln scan`: the archives that "
        "osv.dev gives out for each ecosystem (Debian, Alpine, Red Hat, Ubuntu, Go, npm, PyPI and more), a copy of "
        "the GitHub Advisory Database, folders or single files, your own included. You fetch them. Exit 0, or 5 when "
        "files could not be read. Example: kube-noob vuln db Debian.zip Go.zip PyPI.zip -o advisories.db",
    )
    vd.add_argument(
        "--only", action="append", default=[], metavar="ECOSYSTEM",
        help="keep only this one or this release of it (Ubuntu:22.04, npm); repeat. Ubuntu whole is some gigabytes",
    )  # fmt: skip
    vd.add_argument("source", nargs="+", help="a .zip, a folder or a .json file with advisories")
    vd.add_argument("-o", "--output", required=True, help="the file to write")
    vs = vu_sub.add_parser(
        "scan",
        help="Scan an image on disk for known holes, and say what could not be looked at",
        description="Looks for known vulnerabilities in an image on disk (an OCI layout, or an archive with one, as "
        "`docker save` and `skopeo copy` write it): packages of the system (dpkg, apk, rpm) and of Python, Node, "
        "Java, Go, Rust, Ruby, PHP and .NET, against the data `vuln db` made. For Go it reads from the program which "
        "packages it really holds. No records, old or missing data, or a program nobody can name end in exit 5 and "
        "not in a clean result. Offline; nothing in the image is run. Exit 0 nothing at --fail-on, 1 something, 5 not "
        "determined. Example: kube-noob vuln scan image.tar --db advisories.db -o report.json --format text",
    )
    vs.add_argument("image", help="a folder with an OCI layout, or a .tar that holds one")
    vs.add_argument("--db", required=True, help="the file that `kube-noob vuln db` made")
    vs.add_argument("-o", "--output", default=None, help="also write the scan as a Trivy report, for other commands")
    vs.add_argument("--sarif", default=None, metavar="FILE", help="also write it for code scanning (SARIF 2.1.0)")
    vs.add_argument(
        "--cyclonedx", default=None, metavar="FILE", help="also write the packages and their holes as an SBOM (1.6)"
    )
    vs.add_argument("--name", default="", help="what to call the image (registry.example.com/shop:1.4)")
    vs.add_argument("--platform", default=None, help="only this one of several (linux/amd64)")
    vs.add_argument("--kev", default=None, help="CISA's catalogue of holes used in attacks (JSON)")
    vs.add_argument("--max-age", type=int, default=7, help="how many days old the data may be (default: 7)")
    vs.add_argument(
        "--accept", action="append", default=[], help="a program without a package that you know (opt/tool*); repeat"
    )
    vs.add_argument("--fail-on", default="high", choices=["low", "medium", "high", "critical", "never"])
    ve = vu_sub.add_parser(
        "early",
        help="Which newly published CVEs touch your images, before the scanner says so",
        description="Holds records of the CVE List (the hourly archive of github.com/CVEProject/cvelistV5, a folder or "
        "single files) to the packages of your images, from scanner reports or SBOMs. Says which CVE affects a package "
        "and is not in the scanner's report yet, who rated it, whether it is used in attacks and which version has the "
        "fix. A record that only names a product is matched by that name and listed to check. Also lists what the "
        "scanner has without a severity and what was withdrawn. Offline: you fetch the archive, or --live does. Exit "
        "0 none, 1 an image is affected, 5 there is something to check or that could not be read. Example: kube-noob "
        "vuln early -r "
        "app.cdx.json --cve-list 2026-12-31_delta_CVEs_at_0500Z.zip --format text",
    )
    ve.add_argument(
        "-r", "--report", action="append", default=[], help="an image's report or SBOM (JSON), - for stdin; repeat"
    )
    ve.add_argument(
        "--image", action="append", default=[], help="the image itself (an OCI layout or archive): says also what its "
        "Go programs hold, so a hole in what they do not hold is left out; repeat",
    )  # fmt: skip
    ve.add_argument(
        "--running", action="append", help="the pods (kubectl get pods -A -o json): holds Red Hat's own images to what "
        "Red Hat says of them, also without a report; repeat",
    )  # fmt: skip
    ve.add_argument(
        "--ledger", default=None, help="a file that is kept between two runs: says what is new and what is gone, "
        "how many hours ahead of each scanner this was, and learns which package a product name means",
    )  # fmt: skip
    ve.add_argument("--euvd", default=None, help="ENISA's list of EUVD and CVE ids, to name both")
    ve.add_argument(
        "--cve-list", action="append", default=[], help="records of the CVE List: a .zip, folder or file; repeat"
    )
    ve.add_argument(
        "--live", action="store_true", help="fetch what the CVE List changed yesterday and today, and CISA's list of "
        "holes used in attacks, from GitHub. Kept for an hour. Nothing about your images is sent",
    )  # fmt: skip
    ve.add_argument("--fresh", action="store_true", help="with --live: fetch again, whatever is kept")
    ve.add_argument(
        "--published-since", default=None, help="leave out CVEs published before this day or time (2026-12-20)"
    )
    vb = vu_sub.add_parser(
        "rebuild",
        help="A new base image is out: which of your images to build again, and what each gains",
        description="Tells by the layers which images were built on the old base image, and says for each which holes "
        "a build on the new one takes away, which stay and which it brings, the most worthwhile first. Reads reports "
        "of Trivy, `vuln scan` or RHACS. Exit 0 nothing is gained, 1 a build is worth starting, 5 not determined. "
        "Example: kube-noob vuln rebuild -r web.json -r api.json --old ubi-9.4.json --new ubi-9.5.json --format text",
    )
    vb.add_argument("-r", "--report", action="append", required=True, help="the report of one of your images; repeat")
    vb.add_argument("--old", required=True, help="the report of the base image that they were built on")
    vb.add_argument("--new", required=True, help="the report of the new base image")
    va = vu_sub.add_parser(
        "act",
        help="From a CVE to what is to be done: images, workloads, who brought it, whether it ran, what keeps it out",
        description="Says which images have a hole, where they run, which build step brought it and whose that is, "
        "whether the program was ever started, and what to do in which order. With -o it writes a policy by which the "
        "API server keeps these images out and, for the shape of a request that you give, rules for Istio, ModSecurity "
        "and Coraza. Applies nothing. Exit 0 no image has it, 1 one has it, 5 something is to check. Example: "
        "kube-noob vuln act CVE-2026-1234 -r web.json --cve-list records.zip --running pods.json -o fix/ --format text",
    )
    va.add_argument("id", help="the hole, such as CVE-2026-1234")
    va.add_argument("-r", "--report", action="append", required=True, help="an image's report or SBOM; repeat")
    va.add_argument("--cve-list", action="append", default=[], help="records of the CVE List with this one; repeat")
    va.add_argument("--running", action="append", help="the pods that run (kubectl get pods -A -o json); repeat")
    va.add_argument("--base", default=None, help="the base image's own report, to know which steps are its")
    va.add_argument("--events", default=None, help="Tetragon's export, to look whether the program was ever started")
    va.add_argument(
        "--request", action="append", default=[], help="the request that uses the hole: path=/a/*;method=POST;"
        "header:NAME=*x*;query=*x*;body=*x*; repeat",
    )  # fmt: skip
    va.add_argument("--grace", type=int, default=0, help="days for the images that run now, before they are refused")
    va.add_argument("--deny", action="store_true", help="the policy refuses, instead of a warning")
    va.add_argument("-o", "--output", default=None, help="the folder to write the rules to")
    vp = vu_sub.add_parser(
        "patch",
        help="What rolling out the image that closes a hole breaks now, workload by workload, and the commands",
        description="Finds each workload that runs the image and asks it what `kube-noob plan 'kubectl set image'` "
        "asks: whether its rollout gets through the quotas, nodes and budgets there are, and which Services go dark "
        "meanwhile. Gives the commands in the order that risks the least. Whether the new image itself starts is not "
        "seen. Runs nothing. Exit codes: 0 every rollout gets through (or, with --complete, nothing runs the image), 1 "
        "one does not, something goes dark or the new image has the hole as well, 2 a usage error, 5 not determined. "
        "Example: kube-noob vuln patch CVE-2026-1234 --to registry.example.com/web:1.4=registry.example.com/web:1.5 "
        "-f export.yaml --complete --format text",
    )
    vp.add_argument("id", metavar="CVE", help="the hole, such as CVE-2026-1234")
    vp.add_argument(
        "--to", action="append", default=[], metavar="IMAGE=FIXED", help="the image and the one that closes it; repeat"
    )
    vp.add_argument(
        "-f", "--file", action="append", required=True, help="exported objects: a file, a directory or '-'; repeat"
    )
    vp.add_argument(
        "-r",
        "--report",
        action="append",
        default=[],
        help="a scanner's report of the image or of the fixed one. With both, --to can be left out; repeat",
    )
    vp.add_argument(
        "--complete",
        action="store_true",
        help="the files hold every object of every namespace, so what they lack is not there",
    )
    vt = vu_sub.add_parser(
        "threat",
        help="STRIDE threat model of the applications in manifests",
        description="Entry points, trust boundaries, data stores and identities from the manifests; each threat with "
        "its status, evidence, mitigating rules and policies, and ATT&CK technique ids. With -r, public-facing "
        "exploits (TM-E01) are assessed from the images' reports. With --evidence each threat is held to what was seen "
        "on the wire, in memory and in the logs, and a threat that nobody looked at is told as that. Exit codes with "
        "--evidence: 1 a threat happened or a control was contradicted, 5 some were never looked at, 0 neither.",
    )
    vt.add_argument("-f", "--file", action="append", required=True, help="manifests: a file or a directory; repeat")
    vt.add_argument("--platform", choices=PLATFORMS)
    vt.add_argument("--version", dest="pversion", help="OpenShift (4.20) or Kubernetes (1.33) version")
    vt.add_argument("-r", "--report", action="append", default=[], help="a scanner report of an image; repeat")
    vt.add_argument(
        "-n",
        "--namespace",
        dest="threat_namespace",
        help="the namespace objects without one are placed in, as kubectl apply -n does",
    )
    vt.add_argument(
        "--evidence",
        action="append",
        default=[],
        metavar="FILE",
        help="what was seen, as --format json of posture packets, threads, investigate or detections; repeat. Each "
        "threat then says whether it happened, was contradicted, was watched or was never looked at",
    )
    cd = sub.add_parser(
        "code",
        help="Code findings from SAST tools (SARIF), the images that ship them, the pods that run them",
        description="report reads the SARIF 2.1.0 that Semgrep, Bandit, SpotBugs/FindSecBugs, ESLint and CodeQL "
        "write (kube-noob has no analysis engine of its own), merges the same file, line and CWE across tools, drops "
        "suppressed and fixed results with the reason, follows each file through the Containerfiles into the images "
        "that ship it (copied or built), and with the manifests ranks findings by exposure and privileges with their "
        "attack path. With scanner reports of the images (-r), each language-package vulnerability points at the "
        "dependency file and line to change. Offline. Example: kube-noob code report -s semgrep.sarif -s codeql.sarif "
        "-c web/Containerfile=quay.io/acme/web -m deploy/ -r trivy-web.json",
    )
    cd_sub = cd.add_subparsers(dest="code_cmd", required=True)
    _patch(cd_sub, common)
    cr = cd_sub.add_parser(
        "report",
        help="Normalise SARIF, map files to images and workloads, rank; dependency fixes from scanner reports",
        description="Exit 1 when a security finding in shipped code, or a fixable or known-exploited dependency "
        "vulnerability, is at or above --fail-on (default never). Without -c every finding counts as shipped.",
    )
    cr.add_argument("-s", "--sarif", action="append", default=[], help="a SARIF 2.1.0 file; repeat")
    cr.add_argument(
        "-c",
        "--containerfile",
        action="append",
        default=[],
        help="PATH[=IMAGE][,context=DIR][,target=STAGE]: a Containerfile in the repository and the image it builds "
        "(context defaults to the Containerfile's directory); repeat",
    )
    cr.add_argument("--repo", default=".", help="the repository on disk (default: the current directory)")
    cr.add_argument(
        "--source-root",
        action="append",
        default=[],
        help="an absolute directory the scanners ran in (CI checkout path), so absolute paths in SARIF map to the "
        "repository; the --repo path is always one; repeat",
    )
    cr.add_argument(
        "-m", "--manifests", action="append", default=[], help="YAML that runs the images (file or directory); repeat"
    )
    cr.add_argument(
        "-n",
        "--namespace",
        dest="default_namespace",
        help="the namespace objects in -m without one are placed in, as kubectl apply -n does",
    )
    cr.add_argument(
        "-r",
        "--scanner-report",
        action="append",
        default=[],
        help="Trivy or Grype JSON or a CycloneDX report of an image, for dependency fixes; repeat",
    )
    cr.add_argument("--include-quality", action="store_true", help="list lint and quality results too")
    cr.add_argument("--top", type=int, default=20, help="ranked findings to show (1-200)")
    cr.add_argument(
        "--fail-on",
        default="never",
        choices=["low", "medium", "high", "critical", "never"],
        help="exit 1 at or above this severity (shipped code findings; fixable or exploited dependencies)",
    )
    mg = sub.add_parser(
        "must-gather",
        help="Read an OpenShift must-gather safely, offline (nothing extracted or run; Secrets never read)",
        description="analyze opens a must-gather directory or a .tar, .tar.gz or .tgz archive of one (oc adm "
        "must-gather, oc adm inspect) without extracting or executing anything. An archive member with an absolute "
        "path or .. is refused; links, devices and nested archives are not followed or opened; files named like "
        "Secrets are never read. Prints what was gathered, for which version and when, then what is wrong: the "
        "cluster version and update, cluster operators, nodes, machine config pools, OLM operators, pods, warning "
        "events and etcd log hints, ranked, each with its file, its signals and read-only next steps. Example: "
        "kube-noob must-gather analyze must-gather.tar.gz --fail-on high",
    )
    mg_sub = mg.add_subparsers(dest="mg_cmd", required=True)
    _patch(mg_sub, common)
    mga = mg_sub.add_parser(
        "analyze",
        help="Open a must-gather safely and say what is wrong: cluster version, operators, nodes, machine config "
        "pools, OLM operators, pods, events and etcd logs, ranked, with read-only next steps",
    )
    mga.add_argument("path", help="a must-gather directory, or a .tar, .tar.gz or .tgz archive of one")
    mga.add_argument(
        "--fail-on",
        default="never",
        choices=["low", "medium", "high", "critical", "never"],
        help="exit 1 when a finding is at or above this severity",
    )
    mga.add_argument(
        "--require-complete",
        action="store_true",
        help="exit 5 when the must-gather was missing analysers or held files that could not be read, so a gate "
        "never reads a blind run as a clean one (exit 1 stays findings at or above --fail-on)",
    )
    mga.add_argument(
        "--report",
        metavar="DIR",
        help="write report.md and report.json here: findings with the known issues and team memory that match them",
    )
    mga.add_argument(
        "--case-draft",
        action="store_true",
        help="with --report, also write case-draft.md: a support case with the facts filled in and placeholders "
        "for what only you know",
    )
    ad = sub.add_parser(
        "admission",
        help="The kube-noob-admission webhook: admission warnings for every rule, denials only for enforced rules",
        description="serve answers AdmissionReview requests over HTTPS (POST /validate; /healthz, /readyz, /metrics). "
        "Warn mode by default: nothing is denied. admission.enforce lists the rules that deny; on UPDATE an enforced "
        "rule denies only a finding the old object did not have. System namespaces are excluded and nothing is "
        "mutated. review evaluates one AdmissionReview JSON offline. Install with the chart (admission.enabled). "
        "Examples: kube-noob admission review -f review.json; kube-noob admission serve --tls-cert tls.crt --tls-key "
        "tls.key",
    )
    ad_sub = ad.add_subparsers(dest="admission_cmd", required=True)
    _patch(ad_sub, common)
    ads = ad_sub.add_parser("serve", help="Serve the webhook over HTTPS")
    ads.add_argument("--host", default="0.0.0.0", help="address to listen on (default 0.0.0.0)")  # noqa: S104
    ads.add_argument("--port", type=int, default=8443)
    ads.add_argument("--tls-cert", required=True, help="the serving certificate (PEM)")
    ads.add_argument("--tls-key", required=True, help="its private key (PEM)")
    adr = ad_sub.add_parser("review", help="Evaluate one AdmissionReview (JSON) offline and print the response")
    adr.add_argument("-f", "--file", required=True, help="the AdmissionReview JSON, - for stdin")
    adr.add_argument("--enforce", action="append", default=None, help="a rule to enforce (overrides the config)")
    manifests_cmd("validate", "Schema/API/platform validation only")
    manifests_cmd("redteam", "Red-team scenarios only")
    fx = manifests_cmd("fix", "Apply safe mechanical fixes")
    fx.add_argument("-o", "--output", help="Write fixed YAML here (default: stdout)")
    fx.add_argument("--no-harden", action="store_true")

    pr = sub.add_parser("protocol", help="Run the 7-step protocol on a request")
    pr.add_argument("request")
    pr.add_argument("-f", "--file", help="Manifests to review")
    pr.add_argument("--blueprint", help="Blueprint YAML to generate from")
    pr.add_argument("--platform", choices=PLATFORMS)
    pr.add_argument("--version", dest="pversion")
    pr.add_argument("--no-fix", action="store_true")

    for name in ("generate", "helm-chart"):
        g = sub.add_parser(name, help="Generate audited manifests" if name == "generate" else "Generate a Helm chart")
        g.add_argument("--blueprint", help="Blueprint YAML file")
        g.add_argument("--name")
        g.add_argument("--namespace")
        g.add_argument("--image")
        g.add_argument("--platform", choices=PLATFORMS, default="kubernetes")
        g.add_argument("--platform-version")
        g.add_argument("--replicas", type=int, default=3)
        g.add_argument("--port", type=int, default=8080)
        g.add_argument("--workload", choices=["deployment", "statefulset"], default="deployment")
        g.add_argument("--expose", choices=["none", "route", "ingress", "gateway", "loadbalancer"], default="none")
        g.add_argument("--host")
        g.add_argument("--storage-size")
        g.add_argument(
            "--access-mode", default="ReadWriteOnce", choices=["ReadWriteOnce", "ReadWriteMany", "ReadWriteOncePod"]
        )
        g.add_argument("--storage-class")
        g.add_argument("-o", "--output", help="Output file (generate) or directory (helm-chart)")

    ha = sub.add_parser("helm-audit", help="Render a chart with helm and audit the output")
    ha.add_argument("chart")
    ha.add_argument("-f", "--values", action="append", default=[])
    ha.add_argument("--platform", choices=PLATFORMS, default="kubernetes")
    ha.add_argument("--version", dest="pversion")
    ha.add_argument("--namespace", default="default")

    d = sub.add_parser(
        "diagnose",
        help="Diagnose pasted events/logs/errors offline",
        description="Diagnose events, describe output, logs or errors. Pass the text in quotes, a file with -f, or "
        "pipe it in. Examples: kube-noob diagnose 'Back-off restarting failed container' | kube-noob diagnose -f "
        "events.txt | pbpaste | kube-noob diagnose",
    )
    d.add_argument("text", nargs="*", help="the error text; quote multi-line text (single quotes avoid $ expansion)")
    d.add_argument("-f", "--file", default=None, help="a file, '-' for stdin, or the text itself")
    d.add_argument("--platform", choices=PLATFORMS)
    d.add_argument(
        "--version", dest="pversion", help="your OpenShift version, e.g. 4.20.8: leaves out issues already fixed there"
    )

    ins = sub.add_parser(
        "insight",
        help="Paste anything (events, logs, an alert, a denial, a ticket, manifests, a question): it names what it is "
        "and runs every analyser that applies",
        description="Recognises what the input is and merges the diagnosis, reported issues, team memory, policy "
        "explanations, audit findings and documentation that apply. Text in quotes, a file with -f, or stdin.",
    )
    ins.add_argument("text", nargs="*", help="the input; quote multi-line text (single quotes avoid $ expansion)")
    ins.add_argument("-f", "--file", default=None, help="a file (a .pcap is recognised by its header), or '-'")
    ins.add_argument("--platform", choices=PLATFORMS)
    ins.add_argument("--version", dest="pversion", help="your OpenShift version, e.g. 4.20.8")

    kis = sub.add_parser(
        "known-issues",
        help="Is this a reported OpenShift issue? Match an error against the release notes",
        description="Match an error or symptom against the known and fixed issues in the OpenShift release notes. "
        "Example: kube-noob known-issues 'could not find any suitable subnets for creating the ELB' --version 4.20.8",
    )
    kis.add_argument("text", nargs="*", help="the error text or symptom, in quotes")
    kis.add_argument("-f", "--file", default=None, help="a file, '-' for stdin, or the text itself")
    kis.add_argument("--platform", choices=PLATFORMS, default="openshift")
    kis.add_argument("--version", dest="pversion", help="your OpenShift version, e.g. 4.20.8")
    kis.add_argument("--limit", type=int, default=3)

    wdr = sub.add_parser(
        "withdrawn",
        help="Answers of released versions of kube-noob that were wrong, and whether a report of yours is one",
        description="Some released versions said `ok` where they should not have. This is the list of those answers. "
        "Each has a case that was run on every release, so which versions are wrong is measured. Give it a report that "
        "you kept (a receipt, a gate or containment report, SARIF, OSCAL, a policy that it wrote) or a version, and it "
        "names what is taken back and what to look at again. Offline: a newer list than the one of this version is a "
        "file, given with --list. Exit codes: 0 nothing that is known of, 1 an answer of that version is taken back, 2 "
        "a usage error, 4 refused, 5 the list does not know the version or the command, or a report does not say its "
        "version. Example: kube-noob withdrawn gate.json",
    )
    wdr.add_argument("report", nargs="*", metavar="REPORT", help="a report of kube-noob, or '-'")
    wdr.add_argument(
        "--version",
        dest="made_by",
        action="append",
        default=[],
        metavar="VERSION",
        help="a version itself; repeat. Beside reports: the version of those that do not say it",
    )
    wdr.add_argument(
        "--command",
        dest="made_with",
        default="",
        help="only answers of this command, such as gate, or that the reports are of it",
    )
    wdr.add_argument("--list", dest="newer", default="", metavar="FILE", help="a newer list than the built-in one")
    wdr.add_argument(
        "--accept", action="append", default=[], metavar="ID", help="one that you have looked at, as printed; repeat"
    )

    ksi = sub.add_parser(
        "ksi",
        help="FedRAMP 20x Key Security Indicators: which ones a kube-noob finding is evidence for",
        description="Join kube-noob's findings to the FedRAMP 20x Key Security Indicators through the NIST "
        "controls both sides name. With no input it prints the crosswalk; with -f it audits the manifests first "
        "and reports, per indicator, what was found. A mapping is evidence, never a compliance claim. "
        "Example: kube-noob ksi -f deploy/ --format json",
    )
    ksi.add_argument("-f", "--file", default=None, help="manifest, directory or '-' for stdin")
    ksi.add_argument(
        "--skip-unreadable",
        action="store_true",
        help="audit the readable files and list the rest in the report instead of refusing",
    )
    ksi.add_argument("--platform", choices=PLATFORMS, default=None)
    ksi.add_argument("--version", dest="pversion", help="target OpenShift or Kubernetes version")
    ksi.add_argument(
        "--cni",
        default=None,
        help="the cluster's CNI as NAME or NAME:VERSION (calico:3.32); without it the rule that decides whether "
        "an AdminNetworkPolicy is inert cannot decide, and the row says so",
    )
    ksi.add_argument(
        "--exceptions",
        default=None,
        help="the exception list `audit --exceptions` takes: active entries move their findings to 'excepted' on "
        "the indicators they reach, so this page reconciles with the audit report; an expired or refused entry "
        "fails the gate (exit 1), as it does for `audit`",
    )
    ksi.add_argument(
        "--min-severity",
        default="low",
        choices=["info", "low", "medium", "high", "critical"],
        help="hide findings below this severity; the default is `audit`'s default, because this view is a "
        "projection of one audit and a rule a threshold hid is reported as withheld rather than clean",
    )
    ksi.add_argument("--indicator", default=None, help="one indicator by id, e.g. KSI-IAM-ELP")
    ksi.add_argument("--control", default=None, help="the indicators citing one NIST control, e.g. AC-6")
    ksi.add_argument("--evidenced-only", action="store_true", help="hide indicators no kube-noob rule can see")
    ksi.add_argument(
        "--html",
        default=None,
        help="write a self-contained HTML report here: one file, no network, nothing the browser "
        "fetches -- for forwarding to a reviewer who will not read JSON",
    )

    upr = sub.add_parser(
        "upgrade-risks",
        help="Known risks for an OpenShift update, from the public update graph (offline)",
        description="List the risks Red Hat declares for updating from one OpenShift version to another (conditional "
        "updates in github.com/openshift/cincinnati-graph-data), from a bundled snapshot: whether each applies, the "
        "read-only check that decides it, or its PromQL when that cannot be evaluated offline. "
        "Exits 0 when the snapshot covers the target (with or without risks) and 5 when it does not -- a target "
        "older than 4.18, newer than every target, of a minor the snapshot holds no data for, or newer than the newest "
        "release of its minor in the data -- because a target not looked up is not one with no risk. "
        "Example: kube-noob upgrade-risks --from 4.20.3 --to 4.21.4",
    )
    upr.add_argument("--from", dest="from_version", required=True, help="the version the cluster runs, e.g. 4.20.3")
    upr.add_argument("--to", dest="to_version", required=True, help="the version to update to, e.g. 4.21.4")
    upr.add_argument(
        "--arch",
        choices=["amd64", "arm64", "multi", "ppc64le", "s390x"],
        default=None,
        help="the release architecture; without it every architecture is checked",
    )

    tik = sub.add_parser(
        "ticket",
        help="Look up a Red Hat Jira ticket in the local copy: what became of it, fix versions, workaround",
        description="Show one ticket from the local copy of Red Hat's public Jira (kube-noob corpus jira --online). "
        "Example: kube-noob ticket OCPBUGS-12345 --version 4.21.1",
    )
    sig = sub.add_parser(
        "signals",
        help="Extract signals: alert names, event and condition reasons, container reasons, admission rules, "
        "components and error templates",
        description="Find the canonical names in an alert payload, events, ClusterOperators, pod status or pasted "
        "text. Example: oc get events -o json | kube-noob signals",
    )
    sig.add_argument("text", nargs="*", help="text to read; or -f FILE; or pipe it in")
    sig.add_argument("-f", "--file", default=None, help="a file, '-' for stdin, or the text itself")
    tik.add_argument("key", help="a Jira key such as OCPBUGS-12345 or ROX-30000")
    tik.add_argument("--version", dest="pversion", help="your OpenShift version: says whether the fix is in it")

    pol = sub.add_parser(
        "policy",
        help="Why was this denied? Would a NetworkPolicy allow this traffic?",
        description="Explain admission denials (Kyverno, Gatekeeper, ValidatingAdmissionPolicy, Pod Security, "
        "OpenShift SCC, RHACS, quota, LimitRange, RBAC), check NetworkPolicy reachability, generate admission policies "
        "and check legacy Kyverno policies for their CEL form. Read-only and offline unless --live is given.",
    )
    psub = pol.add_subparsers(dest="policy_cmd", required=True)
    _patch(psub, common)
    pou = psub.add_parser(
        "outage",
        help="What the cluster refuses, or stops checking, when the program behind an admission webhook is down",
        description="Reads the admission webhooks (Kyverno, Gatekeeper, RHACS, cert-manager or your own), the pods "
        "behind each and what it matches. Says which are down now, which would keep themselves or kube-system from "
        "starting again, and which would stop checking in silence. Read-only: pass --cluster-enabled, or -f with "
        "exported objects. Exit codes: 0 no such risk, 1 at least one, 2 a usage error, 5 not determined. Example: "
        "kube-noob --cluster-enabled policy outage",
    )
    pou.add_argument("-f", "--file", action="append", default=[], help="exported objects instead of the live cluster")
    pou.add_argument(
        "--complete", action="store_true", help="with -f: the files hold every object of the namespaces in them"
    )
    pou.add_argument("--context", default=None, help="the kubeconfig context to read (default: the current one)")
    pou.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="NAME",
        help="a webhook object you know about, such as one "
        "your platform calls by URL: what it would refuse is shown and not counted; its being down still is",
    )
    pxm = psub.add_parser(
        "exemptions",
        help="Which Kyverno and Gatekeeper exemptions let through more than anybody named",
        description="Reads the policy exemptions in your files: Kyverno PolicyException, Gatekeeper Config, constraint "
        "and namespace label. Says who each lets through, from which policies and whether the audit still shows it. "
        "One that names no workload is too wide, by Kyverno's own advice; a whole namespace the platform runs in is "
        "shown and not counted. Offline: it reads files only. Exit codes: 0 none of those read is too wide, 1 at least "
        "one, 2 a usage error, 5 not determined. Example: kube-noob policy exemptions -f policies/",
    )
    pxm.add_argument(
        "-f", "--file", action="append", required=True, help="YAML file, directory or '-'; repeat for several"
    )
    pxm.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="NAME",
        help="an exemption that is wide on purpose, exactly as the report names it: shown and not counted",
    )
    pxm.add_argument(
        "--platform-namespace",
        action="append",
        default=[],
        metavar="NAME",
        help="a namespace your platform runs in, such as cert-manager or 'openshift-*': leaving it out whole is not "
        "counted. kube-system, kube-public, kube-node-lease and gatekeeper-system are known",
    )
    pex = psub.add_parser(
        "explain",
        help="Explain an admission denial, policy by policy",
        description="Pass the error in quotes, a file with -f, or pipe it in. Example: kubectl apply -f deploy.yaml "
        "2>&1 | kube-noob policy explain",
    )
    pex.add_argument("text", nargs="*", help="the denial text; quote it (single quotes avoid $ expansion)")
    pex.add_argument("-f", "--file", default=None, help="a file, '-' for stdin, or the text itself")
    pex.add_argument("--platform", choices=PLATFORMS)
    prc = psub.add_parser(
        "reach",
        help="Would NetworkPolicies let the source reach the destination on a port? (exit 1 when denied)",
        description="Endpoints: namespace/name, namespace/kind/name, namespace:key=value,... or an IP/CIDR. Example: "
        "kube-noob policy reach --from web/frontend --to shop/orders-api --port 8080 -f k8s/",
    )
    prc.add_argument("--from", dest="source", required=True, help="source endpoint")
    prc.add_argument("--to", dest="destination", required=True, help="destination endpoint")
    prc.add_argument("--port", required=True, help="port number or named container port")
    prc.add_argument("--protocol", default="TCP", choices=["TCP", "UDP", "SCTP"])
    prc.add_argument("-f", "--file", action="append", default=[], help="YAML file or directory; repeat for several")
    prc.add_argument("--namespace", dest="default_namespace", default="default", help="for objects without one")
    prc.add_argument("--live", action="store_true", help="read the policies from the cluster (read-only)")
    prc.add_argument("--platform", choices=PLATFORMS)
    prc.add_argument(
        "--cni",
        default=None,
        help="the cluster's CNI as NAME or NAME:VERSION (calico:3.32, ovn-kubernetes, cilium:1.18). Calico ignores "
        "AdminNetworkPolicy and BaselineAdminNetworkPolicy from 3.32 onward, so with it those policies are reported "
        "as inert instead of deciding; an undocumented CNI makes the verdict undetermined",
    )
    pgen = psub.add_parser(
        "generate",
        help="Turn kube-noob's audit rules into ValidatingAdmissionPolicy and Kyverno ValidatingPolicy YAML",
        description="One policy per rule that can be decided from one object at admission; the others are listed "
        "with the reason. Audit mode warns and records, enforce refuses. Example: kube-noob policy generate "
        "--platform openshift --version 4.20 --mode audit -o kube-noob-policies.yaml",
    )
    pgen.add_argument("--platform", choices=PLATFORMS)
    pgen.add_argument("--version", dest="pversion", help="OpenShift (4.20) or Kubernetes (1.33) version")
    pgen.add_argument(
        "--engine",
        dest="engines",
        action="append",
        choices=["vap", "kyverno"],
        default=[],
        help="vap (ValidatingAdmissionPolicy, built in) or kyverno (ValidatingPolicy, Kyverno 1.18+); repeat for "
        "both (default: both)",
    )
    pgen.add_argument("--mode", choices=["audit", "enforce"], default="audit", help="audit (default) or enforce")
    pgen.add_argument("--rule", dest="rules", action="append", default=[], help="a rule id such as KN-S001; repeat")
    pgen.add_argument(
        "--spare-existing",
        action="store_true",
        help="let what breaks a rule already be scaled and patched, and let its Pods be made again after a drain; "
        "only what a change adds is refused",
    )
    pgen.add_argument(
        "--exclude-namespace",
        dest="exclude_namespaces",
        action="append",
        default=[],
        help="a namespace the policies skip, besides kube-system, kube-public and kube-node-lease; repeat",
    )
    pgen.add_argument(
        "--exceptions",
        default=None,
        help="exception list (kube-noob.io/v1 ExceptionList): active entries become exemptions in their rule's policy",
    )
    pgen.add_argument("-o", "--output", help="write the YAML here (default: stdout)")
    pmc = psub.add_parser(
        "migrate-check",
        help="Lint legacy Kyverno policies (removed in Kyverno 1.20) rule by rule for their CEL policy form",
        description="For each rule of a kyverno.io ClusterPolicy, Policy, ClusterCleanupPolicy, CleanupPolicy or "
        "PolicyException: direct, inverted, manual or blocked, with the field path, the policies.kyverno.io target "
        "kind, the reason and the Kyverno documentation section. Rules that map directly get a draft CEL policy and a "
        "kyverno test fixture skeleton to prove it. Lint only: nothing is applied or rewritten. Example: kube-noob "
        "policy migrate-check -f policies/ --fail-on blocked",
    )
    pmc.add_argument("-f", "--file", action="append", required=True, help="policy YAML, a directory or -; repeat")
    pmc.add_argument(
        "--fail-on",
        default="never",
        choices=["never", "manual", "blocked"],
        help="exit 1 when a finding is at or above this verdict (default never)",
    )
    pmc.add_argument("--no-drafts", action="store_true", help="findings only: no draft policies or test fixtures")
    pmc.add_argument(
        "-o",
        "--output-dir",
        default=None,
        help="write the drafts and kyverno test fixtures under this directory (refuses to overwrite a file)",
    )

    pco = psub.add_parser(
        "compile",
        help="Kyverno's legacy validate and mutate rules as admission policies of Kubernetes itself, rule by rule",
        description="Kyverno 1.20 no longer runs ClusterPolicy and Policy. This compiles each of their validate rules "
        "(validate.cel, pattern, anyPattern, deny and foreach, with match and exclude, preconditions, context, anchors "
        "and the rules Kyverno writes for pod controllers) into a ValidatingAdmissionPolicy and its binding that "
        "decide as Kyverno 1.19 does, and the mutate rules of each policy (patchStrategicMerge with its anchors, "
        "patchesJson6902, foreach) into one MutatingAdmissionPolicy and its binding that leave the object Kyverno "
        "1.19 leaves, with nothing to install. A rule is compiled exactly or not at all: what is not compiled is "
        "listed with the reason. Nothing is applied. Exit codes: 0 every validate and mutate rule is compiled, 1 at "
        "least one is not (the others are still written), 2 a usage error. Example: kube-noob policy compile "
        "-f policies/ -o admission.yaml",
    )
    pco.add_argument("-f", "--file", action="append", required=True, help="policy YAML, a directory or -; repeat")
    pco.add_argument("-o", "--output", help="write the policies and bindings here as YAML (default: stdout)")
    pco.add_argument(
        "--action",
        choices=["as-written", "enforce", "audit"],
        default="as-written",
        help="refuse (enforce) or only record (audit) whatever each policy says (default as-written)",
    )
    pco.add_argument(
        "--plural",
        action="append",
        default=[],
        metavar="KIND=PLURAL",
        help="the resource name of a kind that is not Kubernetes' own, so the policy is shown only that; repeat",
    )
    pco.add_argument(
        "--exclude-namespace",
        dest="exclude_namespaces",
        action="append",
        default=[],
        metavar="NS",
        help="a namespace the policies are not asked about; repeat. Kyverno's default installation skips kyverno, "
        "kube-system, kube-public and kube-node-lease, and in every namespace Events, Nodes, ReplicaSets, bindings, "
        "API services and the access and token reviews, which no policy says: --exclude-namespace kyverno-defaults "
        "leaves out those namespaces and those kinds",
    )
    pco.add_argument(
        "--config-map",
        dest="config_maps",
        action="append",
        default=[],
        metavar="FILE",
        help="a file of ConfigMaps whose data is written into the policies that read them by a context; repeat. "
        "Without it such a policy reads the ConfigMap in the cluster, as its parameter",
    )
    _exception_option(pco)
    pco.add_argument(
        "--mutating-api",
        choices=["v1", "v1beta1"],
        default="v1",
        help="the API version the MutatingAdmissionPolicies of mutate rules are written in: v1 is served by Kubernetes "
        "1.36 or newer, v1beta1 by 1.35 with that API turned on (default v1)",
    )
    pmu = psub.add_parser(
        "mutate",
        help="What would the mutating admission policies make of these manifests? The changed manifests, from files",
        description="Applies, without a cluster, MutatingAdmissionPolicies and their bindings to each object as a "
        "request to create it, and prints the objects as they leave. Legacy Kyverno policies among the policy files "
        "are compiled first, so this shows what their mutate rules would change. An object that a rule which is not "
        "compiled is for is not determined, and the rule is named: Kyverno might have changed it. Neither is an "
        "object that two policies leave differently depending on which comes first, since nothing promises an order "
        "between policies. With --diff only what changed is printed. A Kyverno rule with targets, which "
        "changes objects that are already there, is read for each object given against the others: the objects it "
        "would change are printed after the rest, each with the rule and the object that sets it off. The object is "
        "taken as written: the API server fills in defaults before it asks a policy. Exit codes: 0 every object is "
        "determined, 1 a policy refuses an object, 5 none is refused and one is not determined, 2 a usage error. "
        "Example: kube-noob policy mutate -p policies/ -f k8s/ --diff",
    )
    pmu.add_argument(
        "-p", "--policy", action="append", required=True, help="policies and bindings: YAML or a directory"
    )
    pmu.add_argument("-f", "--file", action="append", required=True, help="the manifests: YAML, a directory or -")
    _exception_option(pmu)
    pmu.add_argument("--diff", action="store_true", help="print a unified diff of each object that changes")
    pmu.add_argument("-o", "--output", help="write the objects as they leave here as YAML (default: stdout)")
    pvi = psub.add_parser(
        "verify-images",
        help="Kyverno's verifyImages rules without Kyverno: verify cosign signatures from saved evidence, offline",
        description="Holds each verifyImages rule of a Kyverno ClusterPolicy or Policy to the images of the manifests, "
        "as Kyverno 1.19 does, and verifies cosign signatures and attestations from a directory that `cosign save` "
        "wrote beforehand (--evidence DIR, with each image saved under DIR/<registry>/<repository>/<any name>/). No "
        "registry and no transparency log is asked. Each covered image is verified, not verified (no signature, wrong "
        "key, wrong identity, wrong issuer, digest differs, attestation missing, condition false, not enough "
        "attestors) or not determined (a tag whose digest only the registry knows, no log entry stored with the "
        "signature, no trusted root given). With -o it writes a ValidatingAdmissionPolicy and binding per rule that "
        "admit, for the images the rule covers and does not skip, only the digests just verified. Nothing is applied. "
        "Exit codes: 0 at least one image is verified and none is anything worse than skipped, 1 one is not verified "
        "or a rule is not compiled or not written, 5 something is not determined, evidence could not be read, or no "
        "image was checked at all, 2 a usage error, 4 refused input. Example: "
        "kube-noob policy verify-images -p policies/ -f k8s/ --evidence evidence/ --trusted-root trusted_root.json",
    )
    pvi.add_argument("-p", "--policy", action="append", required=True, help="Kyverno policies: YAML or a directory")
    pvi.add_argument("-f", "--file", action="append", required=True, help="the manifests: YAML, a directory or -")
    _exception_option(pvi)
    pvi.add_argument(
        "--evidence",
        metavar="DIR",
        help="what `cosign save --dir DIR/<registry>/<repository>/<name> IMAGE` wrote for each image; without it "
        "nothing is verified and every covered image is not determined",
    )
    pvi.add_argument(
        "--trusted-root",
        metavar="FILE",
        help="a sigstore trusted_root.json: Fulcio's certificates and the keys of the Rekor and CT logs, for an "
        "attestor that does not carry its own",
    )
    pvi.add_argument(
        "--digests",
        metavar="FILE",
        help="lines of IMAGE DIGEST (ghcr.io/org/app:v1 sha256:...): what each tag pointed to when the evidence "
        "was saved, as `crane digest IMAGE` prints it",
    )
    pvi.add_argument("-o", "--output", help="write the admission policies and bindings here as YAML")
    pvi.add_argument(
        "--action",
        choices=["as-written", "enforce", "audit"],
        default="as-written",
        help="what the written policies do, whatever each policy says: refuse (enforce) or only record (audit). "
        "enforce also reads each rule as it is once its policy enforces (default as-written)",
    )
    pvi.add_argument(
        "--digest-list",
        choices=["auto", "inline", "configmap"],
        default="auto",
        help="where -o puts the verified digests: in the policy's own expression, or in a ConfigMap the policy "
        "reads as its parameter (default auto: a ConfigMap once the list passes 60,000 characters)",
    )
    pvi.add_argument(
        "--param-namespace",
        default="kube-noob",
        metavar="NS",
        help="the namespace of that ConfigMap (default kube-noob)",
    )
    pvi.add_argument(
        "--now",
        metavar="TIME",
        help="the moment the check is made for, as 2026-01-02T15:04:05Z (default: now): a certificate without a "
        "log entry must be valid then, and a condition that reads the clock reads this",
    )
    pvi.add_argument(
        "--plural",
        action="append",
        default=[],
        metavar="KIND=PLURAL",
        help="the resource name of a kind that is not Kubernetes' own; repeat",
    )
    pte = psub.add_parser(
        "test",
        help="Run kyverno-test.yaml files for legacy policies without Kyverno: each expected result, held to the rule",
        description="Kyverno's command line from 1.20 on no longer runs the tests of a legacy ClusterPolicy. This "
        "runs them: each policy is compiled, each object of the test is decided from the files, and each expected "
        "result is ok, differs, or is not determined (a rule that is not compiled, a lookup only a cluster answers, "
        "a test file with no expected result in it, a file named outside --root). "
        "Exit codes: 0 every expected result is met, 1 one differs, 5 none differs and one is not determined, 2 a "
        "usage error. Example: kube-noob policy test -f policies/",
    )
    pte.add_argument(
        "-f", "--file", action="append", required=True, help="a kyverno-test.yaml or a directory to search; repeat"
    )
    pte.add_argument(
        "--root",
        help="the directory a test may name files in (default: the directory given with -f, or for one test file "
        "the directory above the one it is in). A test that names a file outside it is not determined",
    )
    pad = psub.add_parser(
        "admit",
        help="Would the API server take these manifests? Decides ValidatingAdmissionPolicies from files",
        description="Decides, without a cluster, what ValidatingAdmissionPolicies and their bindings do with each "
        "object as a request to create it: allowed, denied, warned, audited, or undetermined where the policy reads "
        "what only a cluster knows (who asks, a namespace or a parameter that is not among the files). Legacy Kyverno "
        "policies among the policy files are compiled first. For each controller the pod it would make is asked "
        "about too. The object is decided as written: the API server fills in defaults before it asks. Exit codes: 0 "
        "nothing is denied, 1 an object is denied, 5 none is denied and one is undetermined, 2 a usage error. "
        "Example: kube-noob policy admit -p policies/ -f k8s/",
    )
    pad.add_argument(
        "-p", "--policy", action="append", required=True, help="policies and bindings: YAML or a directory"
    )
    pad.add_argument("-f", "--file", action="append", required=True, help="the manifests: YAML, a directory or -")
    _exception_option(pad)
    pad.add_argument("--no-pods", action="store_true", help="do not ask about the pod of each controller")
    psc = psub.add_parser(
        "scan",
        help="What do Kyverno policies say of everything that is there? Each rule on each object, and PolicyReports",
        description="Asks each validate rule of legacy Kyverno policies about each object among the manifests, or in "
        "the cluster with --cluster-enabled (read-only), as Kyverno's reports controller does, and needs no Kyverno. "
        "A rule is decided by the admission policy it compiles to. One that no admission policy can hold, such as one "
        "that looks up other objects, is worked out from the objects given: an apiCall in its context is answered by "
        "them. A list it asks for is every object of that kind there is, so from files it is answered only with "
        "--complete, which says that the files hold them all. Every rule has a row with how many objects it looked "
        "at, also one that looked at none, and what could not be determined is counted and named. --report writes one "
        "PolicyReport for each object to a file. Exit codes: 0 every rule passes, warns or is skipped on every object, "
        "1 a rule fails or ends in an error, 5 neither and something is not determined, 2 a usage error. "
        "Example: kube-noob policy scan -p policies/ -f k8s/ --report reports.yaml",
    )
    psc.add_argument("-p", "--policy", action="append", required=True, help="the Kyverno policies: YAML or a directory")
    psc.add_argument("-f", "--file", action="append", default=[], help="the manifests: YAML, a directory or -")
    psc.add_argument(
        "--complete",
        action="store_true",
        help="with -f: the files hold every object of the kinds the rules look up, so what is not there does not exist",
    )
    _exception_option(psc)
    psc.add_argument("--report", default=None, metavar="FILE", help="write a PolicyReport for each object here as YAML")
    psc.add_argument(
        "--report-api",
        choices=["wgpolicyk8s.io/v1alpha2", "openreports.io/v1alpha1"],
        default="wgpolicyk8s.io/v1alpha2",
        help="the API the reports are written for (default wgpolicyk8s.io/v1alpha2, which Policy Reporter reads)",
    )
    psc.add_argument(
        "--at", default=None, metavar="TIME",
        help="the time of the run as RFC 3339, for time_now_utc() and for the reports, which else have none",
    )  # fmt: skip
    psc.add_argument(
        "-n", "--namespace", default="default",
        help="with -f: the namespace of objects that name none, as kubectl apply -n (default: default)",
    )  # fmt: skip
    psc.add_argument(
        "--exclude-namespace",
        dest="exclude_namespaces",
        action="append",
        default=[],
        metavar="NS",
        help="a namespace to leave alone (repeat); kyverno-defaults for the four Kyverno's own configuration names",
    )
    psc.add_argument("--context", default=None, help="the kubeconfig context to read (default: the current one)")
    pim = psub.add_parser(
        "images",
        help="Make the API server refuse images with holes, from scan reports, without a webhook",
        description="Turns scan reports into a ValidatingAdmissionPolicy and a ConfigMap with one entry for each image "
        "by digest, so the API server itself refuses them and nothing can be down. An exemption needs an owner, a "
        "ticket and a day, and the server ends it on that day. Images that run and would be refused get --grace days "
        "and are listed with the pods. Warns unless you give --deny. Writes files and applies nothing. Exit 0, 1 when "
        "an exemption is over or something that runs could not start again, 5 when a report is of no use here. "
        "Example: kube-noob policy images -r shop.json --running pods.json --grace 7 --deny -o gate.yaml --format text",
    )
    pim.add_argument("-r", "--report", action="append", required=True, help="a scan report of an image; repeat")
    pim.add_argument(
        "--refuse", action="append", choices=["exploited", "critical", "critical-fixable", "high", "high-fixable"],
        help="what an image is refused for; repeat (default: exploited and critical-fixable)",
    )  # fmt: skip
    pim.add_argument("--kev", default=None, help="CISA's catalogue of holes used in attacks (JSON)")
    pim.add_argument("--only-scanned", action="store_true", help="also refuse every image without a report here")
    pim.add_argument("--max-scan-age", type=int, default=0, help="a scan counts for this many days, then no more")
    pim.add_argument("--allow-tags", action="store_true", help="let images without a digest through, unjudged")
    pim.add_argument("--exemptions", default=None, help="YAML: image or vulnerability, owner, ticket, until, reason")
    pim.add_argument("--max-days", type=int, default=90, help="the longest an exemption may last (default: 90)")
    pim.add_argument("--running", action="append", help="the pods that run (kubectl get pods -A -o json); repeat")
    pim.add_argument("--grace", type=int, default=0, help="days for images that run now and would be refused")
    pim.add_argument("--exclude-namespace", action="append", default=[], help="a namespace to leave out; repeat")
    pim.add_argument("--openshift", action="store_true", help="leave out the namespaces openshift-*")
    pim.add_argument("--deny", action="store_true", help="refuse, instead of a warning (needs --running)")
    pim.add_argument("-o", "--output", default=None, help="the file to write the policy to")
    prd = psub.add_parser(
        "ready",
        help="Which policies may go from warning to refusing, and what would stop when they do",
        description="For each binding of a ValidatingAdmissionPolicy that warns or audits: what the API server's audit "
        "log says it would have refused since it was last changed, and which objects that are there could no longer be "
        "changed, or would not get their Pods back after a drain. It is ready when a week of the whole log holds "
        "nothing and nothing that is there breaks it, and then the command that switches it on is printed. Offline: "
        "it reads files and applies nothing. Exit codes: 0 every one is ready, 1 at least one would stop something, 2 "
        "a usage error, 4 refused, such as more than 20,000 objects, 5 not determined. Example: kubectl get "
        "validatingadmissionpolicies,validatingadmissionpolicybindings,namespaces,deployments,statefulsets,daemonsets,"
        "jobs,cronjobs,replicasets,pods -A -o yaml --show-managed-fields > export.yaml && kube-noob policy ready -f "
        "export.yaml --audit-log audit.log --every-api-server --complete",
    )
    prd.add_argument(
        "-f", "--file", action="append", required=True, help="exported policies, bindings and what they look at"
    )
    prd.add_argument(
        "--audit-log",
        action="append",
        default=[],
        metavar="FILE",
        help="the API server's audit log, one event a line; repeat for several",
    )
    prd.add_argument("--days", type=int, default=7, metavar="N", help="how long nothing may have been refused (7)")
    prd.add_argument(
        "--every-api-server",
        action="store_true",
        help="you checked that the logs hold the requests of every API server; each writes its own",
    )
    prd.add_argument(
        "--complete", action="store_true", help="the files hold every object the policies look at, so a kind that is "
        "not in them does not exist"
    )  # fmt: skip
    prd.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: shown and not counted; repeat",
    )
    pdd = psub.add_parser(
        "default-deny",
        help="Switch on default-deny NetworkPolicies one namespace after the other, and cut nothing that is needed",
        description="Reads what is there and what Hubble saw, and writes one file for each namespace: a policy for "
        "each workload that keeps what it needs, and the default-deny. Kept is each connection that was seen, and what "
        "a manifest declares, seen or not: the ports of LoadBalancer and NodePort Services, of Ingresses and routes, "
        "of webhooks and aggregated APIs, and the Services that another workload's configuration names. A "
        "workload whose traffic was not watched for the whole window is left open by name, so the namespace "
        "can be closed around it. The files are read back and asked about every connection that was seen before they "
        "are written. Nothing is applied. Exit codes: 0 every step closes everything, or nothing is left to do, 5 "
        "something is left open or not known, 2 a usage error, 4 refused. Example: kubectl get nodes,namespaces,pods,"
        "deployments,statefulsets,daemonsets,replicasets,jobs,cronjobs,services,endpointslices,networkpolicies,"
        "ingresses,validatingwebhookconfigurations,mutatingwebhookconfigurations,apiservices,customresourcedefinitions "
        "-A -o yaml > export.yaml && kube-noob policy default-deny -f export.yaml --complete --flows flows.json "
        "--flows-unfiltered --window-start 2026-12-01T00:00:00Z --window-end 2026-12-08T00:00:00Z -o steps/. Add the "
        "routes of your cluster (routes.route.openshift.io, httproutes.gateway.networking.k8s.io) and its own "
        "workloads (deploymentconfigs, rollouts)",
    )
    pdd.add_argument("-f", "--file", action="append", required=True, help="the export: YAML, a directory or -")
    pdd.add_argument(
        "--flows",
        action="append",
        required=True,
        metavar="FILE",
        help="the output of `hubble observe -o json` for the window, from every node; repeat for several",
    )
    pdd.add_argument(
        "--flows-unfiltered",
        action="store_true",
        help="you made --flows without a filter of hubble observe. No file shows that, so without it everything is "
        "left open",
    )
    pdd.add_argument(
        "--window-start", required=True, metavar="TIME", help="when the watching began (2026-12-01T00:00:00Z)"
    )
    pdd.add_argument("--window-end", required=True, metavar="TIME", help="when it ended")
    pdd.add_argument(
        "-n",
        "--namespace",
        dest="only_namespaces",
        action="append",
        default=[],
        help="only this namespace; repeat for several. Default: every one but those of the cluster itself",
    )
    pdd.add_argument(
        "--egress", action="store_true", help="close what goes out as well; first see the incoming side work"
    )
    pdd.add_argument(
        "--complete",
        action="store_true",
        help="the files hold every object of the kinds in the example, so a kind that is not in them does not exist",
    )
    pdd.add_argument(
        "--cni", default=None, help="the network plugin as NAME or NAME:VERSION, where admin policies exist"
    )
    pdd.add_argument("-o", "--output-dir", default=None, help="write the files here: a directory that is new or empty")
    pdd.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: shown and not counted; repeat",
    )
    pma = psub.add_parser(
        "materialize",
        help="Kyverno's generate rules as files for Git, and a check for what is missing or has drifted",
        description="Kyverno 1.20 no longer runs the generate rules of a ClusterPolicy, and kube-noob has no "
        "controller. This works out, for each trigger among the manifests (or read from the cluster with "
        "--cluster-enabled), the resource Kyverno 1.19 would have generated: data, clone, cloneList and foreach, "
        "with variables, preconditions, match and exclude. A rule is followed exactly or refused for that trigger "
        "with the reason, and that is not determined, never nothing to do. With -o each resource is written as a "
        "file; with --check each is looked for among the same manifests or in the cluster: present, missing, "
        "drifted, or present with additions (something is there that the rule does not say). Nothing is called "
        "present that was not compared: a Secret, and in a cluster whatever the read masks (a ConfigMap's data), is "
        "not determined. A Secret is never read or written: there is a note in its place. Kyverno's own labels are "
        "left out unless --kyverno-labels, which needs the trigger's uid. Nothing is applied. Exit codes: 0 "
        "everything is generated (and, with --check, there as the rule says), 1 Kyverno itself has an error on a "
        "trigger or a resource is missing, drifted or has additions, 5 neither and something is not determined, 2 a "
        "usage error. Example: kube-noob policy materialize -p policies/ -f k8s/ -o generated/",
    )
    pma.add_argument("-p", "--policy", action="append", required=True, help="the Kyverno policies: YAML or a directory")
    pma.add_argument("-f", "--file", action="append", default=[], help="the manifests: YAML, a directory or -")
    pma.add_argument("-o", "--output-dir", default=None, help="write each generated resource under this directory")
    pma.add_argument(
        "--check",
        action="store_true",
        help="say which generated resources are missing, drifted, or there with something added",
    )
    pma.add_argument(
        "--kyverno-labels",
        action="store_true",
        help="put Kyverno's labels on what is generated (app.kubernetes.io/managed-by: kyverno and "
        "generate.kyverno.io/*); a Kyverno that still runs then takes the resource for its own",
    )
    pma.add_argument(
        "--complete",
        action="store_true",
        help="with -f: the files hold every object of the kinds the rules look up, so what is not there does not exist",
    )
    pma.add_argument("--at", default=None, metavar="TIME", help="the time of the run for time_now_utc() and "
                     "time_since(), as RFC 3339")  # fmt: skip
    _exception_option(pma)
    pma.add_argument(
        "-n", "--namespace", default="", help="with -f: the namespace of objects that name none, as kubectl apply -n"
    )
    pma.add_argument(
        "--exclude-namespace",
        dest="exclude_namespaces",
        action="append",
        default=[],
        metavar="NS",
        help="a namespace Kyverno is configured to leave alone (repeat); kyverno-defaults for kyverno, kube-system, "
        "kube-public and kube-node-lease",
    )
    pma.add_argument("--context", default=None, help="the kubeconfig context to read (default: the current one)")
    pcl = psub.add_parser(
        "cleanup",
        help="What Kyverno's cleanup policies and its TTL label would delete: a dry run, nothing is deleted",
        description="A CleanupPolicy or ClusterCleanupPolicy has Kyverno delete what it matches on a schedule, and "
        "the label cleanup.kyverno.io/ttl has it delete one object when its time is up. This says what a run at "
        "--at would delete among the manifests (or in the cluster with --cluster-enabled): delete, keep, or not "
        "determined, with match, exclude and the conditions worked out as Kyverno 1.19 does. From files the label is "
        "read on every object; in a cluster only on the objects the policies name, and the rest is said to be not "
        "read (exit 5) unless --no-ttl. kube-noob deletes nothing. Exit codes: 0 every object is answered, 1 "
        "Kyverno has an error on a condition (it keeps the "
        "object and says so only in its log), 5 neither and one is not determined, 2 a usage error. Example: "
        "kube-noob policy cleanup -p policies/ -f k8s/ --at 2026-01-01T00:00:00Z",
    )
    pcl.add_argument("-p", "--policy", action="append", required=True, help="the cleanup policies: YAML or a directory")
    pcl.add_argument("-f", "--file", action="append", default=[], help="the manifests: YAML, a directory or -")
    pcl.add_argument("--at", default=None, metavar="TIME", help="the time of the run, as RFC 3339 (default: now)")
    pcl.add_argument(
        "--complete",
        action="store_true",
        help="with -f: the files hold every object of the kinds a context looks up; what is not there does not exist",
    )
    pcl.add_argument(
        "--exclude-namespace",
        dest="exclude_namespaces",
        action="append",
        default=[],
        metavar="NS",
        help="a namespace Kyverno is configured to leave alone (repeat); kyverno-defaults for its four",
    )
    pcl.add_argument(
        "-n",
        "--namespace",
        default="",
        help="the namespace of objects, and of a CleanupPolicy, whose file names none, as kubectl apply -n",
    )
    pcl.add_argument(
        "--no-ttl",
        action="store_true",
        help="leave the cleanup.kyverno.io/ttl label out of the answer. In a cluster it is read only on the "
        "objects the policies name, and the answer is not determined (exit 5) unless this is given",
    )
    pcl.add_argument("--context", default=None, help="the kubeconfig context to read (default: the current one)")

    pos = sub.add_parser(
        "posture",
        help="Attack paths: from what is exposed to what a compromised pod could do (read-only)",
        description="Ranks paths from a Route, Ingress, LoadBalancer or NodePort Service to the pods it reaches and "
        "what they can do: node access (privileged, hostPath, host namespaces) or Kubernetes API rights through "
        "the ServiceAccount token (read Secrets, exec, create workloads, escalate). Score = exposure x blast radius. "
        "Secrets are never read. Example: kube-noob posture scan -f k8s/",
    )
    posub = pos.add_subparsers(dest="posture_cmd", required=True)
    _patch(posub, common)
    psc = posub.add_parser(
        "scan",
        help="Rank the attack paths in manifests (-f) or the live cluster (--live)",
        description="Rank the attack paths in manifests (-f) or the live cluster (--live). With --fail-above: exit 1 "
        "when a path scores above it; exit 5 when an object or a read was refused (an object of the wrong shape, "
        "a read the cluster forbade or did not answer), listed under `refused`, because the gate did not see "
        "everything; otherwise 0. What was absent rather than refused (a CRD the cluster does not serve, a role "
        "the bundle does not carry) is listed under notRead and fails the gate only with --require-complete, which "
        "exits 5 on it with or without --fail-above.",
    )
    psc.add_argument("-f", "--file", action="append", default=[], help="YAML file or directory; repeat for several")
    psc.add_argument("--live", action="store_true", help="read the cluster (read-only, never Secrets)")
    psc.add_argument(
        "-n",
        "--namespace",
        dest="namespaces",
        action="append",
        default=[],
        help="with --live: only these namespaces (repeat); with -f: the one namespace objects without one are "
        "placed in, as kubectl apply -n does",
    )
    psc.add_argument("--top", type=int, default=20, help="paths to show (1-200, default 20)")
    psc.add_argument(
        "--fail-above",
        type=int,
        default=None,
        help="exit 1 when a path scores above this (CI gate; max score 30); exit 5 when something was refused",
    )
    psc.add_argument(
        "--require-complete",
        action="store_true",
        help="exit 5 when anything at all is under notRead, absent as well as refused; with --fail-above or on its own",
    )

    ptw = posub.add_parser(
        "tripwires",
        help="Compile the containment verdict's assumptions into Falco rules your own Falco runs (read-only)",
        description="For every workload the containment verdict did not find open, one Falco rule per accepted "
        "assumption a syscall in the pod can refute (the CNI enforcing NetworkPolicy, admission setting restricted "
        "defaults) and per pod whose token mount is off, and two that guard the verdict's own claim that nothing in "
        "the pod reaches its node: a kernel module loaded or a write to a host escape hatch (release_agent, "
        "core_pattern) that succeeded, and a setns, mount or BPF call that succeeded or a read of the node's own "
        "credentials. Every other accepted assumption is named with the reason it compiles to nothing. "
        "Rules warn and never block. When one fires, give Falco's JSON output to "
        "`posture contain --sensor-events`. An unfired tripwire proves nothing. Prints the rules file (YAML), or the "
        "plan with --format json. Exit 0.",
    )
    ptw.add_argument("-f", "--file", action="append", default=[], help="YAML file or directory; repeat for several")
    ptw.add_argument("--profile", default=None, help="the ContainmentProfile whose accepted assumptions to compile")
    ptw.add_argument(
        "--canary",
        default=None,
        metavar="NONCE",
        help="add a canary: one Falco rule named `kube-noob canary NONCE` (first in the file; it matches the no-op "
        "exactly and nothing else) and, for each node and runtime class a reviewed pod runs on (exported Pods with "
        "their status), the `kubectl exec ... sh -c ': kube-noob-canary-NONCE'` no-op that fires it, with up to "
        "three pods to choose from. Each needs `create` on `pods/exec` and a shell in the container. `posture contain "
        "--sensor-events FILE --canary NONCE --collected-at TIME` then says which nodes the sensor saw it on. NONCE "
        "is 8 to 32 lowercase letters and digits, or `auto` for one made from the manifests. Tetragon needs no "
        "policy: its exec events carry the canary",
    )
    ptw.add_argument(
        "--enforce",
        action="store_true",
        help="runtime enforcement policy generation: instead of the Falco rules, write Tetragon "
        "TracingPolicyNamespaced files that kill the process (Sigkill) and make the call fail (Override) for the "
        "reviewed templates, one per reviewed workload and template, scoped to that workload's pods by its own "
        "selector. Written, never applied: kube-noob contacts no cluster. Refused (exit 2) when a workload's scope "
        "cannot be established, when a template may not be enforced, or when nothing would be generated. Promote "
        "only after the tripwires have run and their matches were reviewed (docs/runtime-security.md)",
    )
    ptw.add_argument(
        "--enforce-template",
        default=None,
        metavar="NAMES",
        help="with --enforce: the reviewed templates to generate, separated by commas: module-load (a kernel module "
        "loaded from the pod), escape-writes (a write to core_pattern, release_agent, sysrq-trigger and the other "
        "node escape files), module-autoload (a module the kernel loads on a call's behalf; not generated unless "
        "named: ordinary software needs those). Default: module-load,escape-writes. reverse-shell is monitor only and "
        "is refused with the reason",
    )
    ptw.add_argument(
        "--enforce-mode",
        choices=("monitor", "enforce"),
        default=None,
        help="with --enforce: the policy-mode the policies are written with. Default monitor: Tetragon reports what a "
        "policy matches and neither kills nor overrides. Give enforce, after the matches were reviewed, to write "
        "policies that act",
    )
    ptw.add_argument(
        "--tamper-guard",
        action="store_true",
        help="instead of the Falco rules, write a ValidatingAdmissionPolicy with its binding and the Kyverno "
        "ValidatingPolicy carrying the same CEL that refuse UPDATE and DELETE of the Falco and Tetragon DaemonSets "
        "in the input and the ConfigMaps they mount, every TracingPolicy and TracingPolicyNamespaced, OpenShift's "
        "APIServer spec.audit, the sensors' namespaces (DELETE) and kube-noob's own Kyverno policies, to anyone "
        "outside --break-glass-group. [Audit, Warn] unless --guard-enforce. Written, never applied (G540)",
    )
    ptw.add_argument(
        "--exec-gate",
        action="store_true",
        help="instead of the Falco rules, list who holds the verbs that open pods/exec, pods/attach and "
        "pods/portforward in the reviewed namespaces, and write a Role and RoleBinding per namespace that give them "
        "to --break-glass-group alone. No admission policy on CONNECT (its support was not established offline). "
        "Written, never applied (G540)",
    )
    ptw.add_argument(
        "--break-glass-group",
        default=None,
        metavar="GROUP",
        help="with --tamper-guard or --exec-gate, required: the one group that may still change what is guarded, or "
        "run a command in a pod",
    )
    ptw.add_argument(
        "--guard-enforce",
        action="store_true",
        help="with --tamper-guard: validationActions [Deny] and failurePolicy Fail, so a request outside the group is "
        "refused. Without it: [Audit, Warn] and Ignore",
    )
    phd = posub.add_parser(
        "harden",
        help="Propose seccomp profiles and executable allowlists from what a sensor recorded (written, never applied)",
        description="Runtime profile synthesis. For each container of each reviewed workload: a seccomp Localhost "
        "profile listing the syscalls a Tetragon raw_syscalls recorder saw it make, and a Tetragon "
        "TracingPolicyNamespaced in monitor form that reports an exec of any file the container did not run. A "
        "profile is proposed only over a witnessed window: the canary (posture tripwires --canary) seen on every "
        "node the workload runs on, no events dropped there, every exported pod recorded, no line of the sensor "
        "file unread and no alert about the workload in it. Anything less gets nothing, and the reason is listed. "
        "The workload's containment verdict is not asked for. Prints the plan (--format json or yaml; text is the "
        "header and a list); with --out DIR also writes seccomp/kube-noob/NAMESPACE/KIND-NAME/CONTAINER.json, "
        "exec-allowlist.yaml and kube-noob-profiles.json there. Nothing is applied and no cluster is contacted. "
        "Exit 0 when at least one file is proposed, 5 when the evidence supports none, 2 for a usage error or a "
        "path no filesystem holds.",
    )
    phd.add_argument("-f", "--file", action="append", default=[], help="YAML file or directory; repeat for several")
    phd.add_argument(
        "--sensor-events",
        action="append",
        default=[],
        metavar="FILE",
        help="the sensor's JSON output, one event per line (Tetragon's export; Falco's json_output): the recording "
        "the profiles are written from, and where the canary is looked for. Repeat for several",
    )
    phd.add_argument(
        "--syscall-policy",
        action="append",
        default=[],
        metavar="NAME",
        help="the name of your Tetragon TracingPolicy that hooks the raw_syscalls sys_enter tracepoint with a "
        "syscall64 argument and no selector, so that it records every call of the pods it selects. Seccomp profiles "
        "are written only from the events of a policy named here: kube-noob cannot see whether a policy has a "
        "selector, so you state it. Repeat for several",
    )
    phd.add_argument(
        "--canary",
        default=None,
        metavar="NONCE",
        help="the nonce `kube-noob posture tripwires --canary` wrote: a workload gets a profile only when that "
        "canary was seen on every node its pods run on. Needs --collected-at",
    )
    phd.add_argument(
        "--collected-at",
        default=None,
        metavar="TIME",
        help="when the manifests were collected (RFC 3339, with a zone): a canary from before it does not count",
    )
    phd.add_argument(
        "--image-layout",
        action="append",
        default=[],
        metavar="DIR",
        help="an OCI image layout of an image the pods run (skopeo copy docker://IMAGE oci:DIR): which file each "
        "path a container ran is, symbolic links followed. Without it no executable allowlist is written. Repeat "
        "for several",
    )
    phd.add_argument(
        "--profile-mode",
        choices=("log", "enforce"),
        default="log",
        help="the seccomp profiles' default action. log (the default): SCMP_ACT_LOG, a call outside the list is "
        "logged and runs. enforce: SCMP_ACT_ERRNO, it fails with EPERM -- a call the window did not record will "
        "fail. An enforcing profile always allows what runc's init calls after loading the filter (runc only), and is "
        "written only when the container's own start is inside the recording",
    )
    phd.add_argument(
        "--out",
        default=None,
        metavar="DIR",
        help="write the files into DIR, which must not exist yet or be empty; nothing is written when no file is "
        "proposed",
    )
    pnd = posub.add_parser(
        "nodes",
        help="Which nodes miss a published fix, run a system without updates or wait in a paused rollout, and which to "
        "patch first",
        description="Compares each node's kubelet, containerd and CRI-O version with the published fixes, and its "
        "operating system with the date its updates end. A vendor's build below the upstream fix is not determined: "
        "the vendor may have patched it. With OpenShift's MachineConfigPools in the files it says which nodes wait for "
        "a configuration in a paused or stuck pool. With pods and Services in the files it gives the order to patch "
        "in. It judges the kubelet's settings where you give them. It says what a Node object cannot show, runc among "
        "it. Offline: it reads files only and runs nothing on a node. Exit codes: 0 nothing found, 1 at least one "
        "finding, 2 a usage error, 5 not determined. Example: kubectl get nodes -o yaml > nodes.yaml && kube-noob "
        "posture nodes -f nodes.yaml",
    )
    pnd.add_argument(
        "-f",
        "--file",
        action="append",
        default=[],
        help="Node objects, and the pools, pods and Services that go with them: file, directory or '-'; repeat",
    )
    pnd.add_argument(
        "--kubelet-config",
        action="append",
        default=[],
        metavar="[NODE=]FILE",
        help="a kubelet's settings: the saved answer of /api/v1/nodes/NODE/proxy/configz, or a KubeletConfiguration "
        "file; or a directory with one NODE.json or NODE.yaml per node; repeat for several. Reading /configz takes "
        "the nodes/proxy permission, which also allows running commands in every pod of the node",
    )
    pnd.add_argument(
        "--no-kubelet-overrides",
        action="store_true",
        help="you checked that no kubelet flag and no drop-in file changes what a KubeletConfiguration file says",
    )
    pku = posub.add_parser(
        "kubelet",
        help="What a node's kubelet really runs with: its file, drop-in files and flags added up, and held to what "
        "runs and what was declared",
        description="A kubelet's settings come from the file its --config names, the .conf files under its "
        "--config-dir and its flags, and the last one wins. This adds copies of them up as the kubelet does. It says "
        "where each setting comes from, which ones do not count, which files are never read, and whether that leaves "
        "the node open. With --configz it says whether the running kubelet uses it, and with --declared whether it is "
        "what OpenShift's MachineConfig or kubeadm's ConfigMap asks for. Offline: it reads files only and runs nothing "
        "on a node. Exit codes: 0 nothing found, 1 at least one finding, 2 a usage error, 5 not determined. Example: "
        "kube-noob posture kubelet --cmdline cmdline --kubelet-config config.yaml --drop-ins kubelet.conf.d/ "
        "--configz configz.json",
    )
    pku.add_argument(
        "--cmdline",
        default=None,
        metavar="FILE",
        help="the kubelet's command line, on the node: cat /proc/$(pidof kubelet)/cmdline",
    )
    pku.add_argument(
        "--kubelet-config", default=None, metavar="FILE", help="a copy of the file the kubelet's --config names"
    )
    pku.add_argument(
        "--drop-ins", default=None, metavar="DIR", help="a copy of the directory the kubelet's --config-dir names"
    )
    pku.add_argument(
        "--configz",
        default=None,
        metavar="FILE",
        help="what the running kubelet uses: the saved answer of /api/v1/nodes/NODE/proxy/configz",
    )
    pku.add_argument(
        "--declared",
        action="append",
        default=[],
        metavar="FILE",
        help="what was declared for the node: the MachineConfig its annotation currentConfig names, kubeadm's "
        "ConfigMap kubelet-config, or a KubeletConfiguration; repeat",
    )
    pku.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: shown and not counted; repeat",
    )
    pho = posub.add_parser(
        "host",
        help="What the machine under the pods leaves open: protections the kernel was started without, and a node its "
        "pods can starve",
        description="Two things no manifest shows. The kernel's command line can switch off what keeps one pod from "
        "reading the memory of another, SELinux, AppArmor and more; with --vulnerabilities it says whether that leaves "
        "this processor open. A MachineConfig that asks for such arguments is found before a node has them. And a "
        "kubelet that sets nothing aside lets the pods use up the node's memory and process numbers. Offline: it reads "
        "files only and runs nothing on a node. Exit codes: 0 nothing found, 1 at least one finding, 2 a usage error, "
        "4 refused input, 5 not determined. Example: kube-noob posture host --kernel-cmdline cmdline --vulnerabilities "
        "holes.txt --security-modules lsm --configz configz.json",
    )
    pho.add_argument(
        "--kernel-cmdline", default=None, metavar="FILE", help="the kernel's command line: cat /proc/cmdline"
    )
    pho.add_argument(
        "--vulnerabilities",
        default=None,
        metavar="FILE",
        help="what the kernel says of the processor's holes: grep -H . /sys/devices/system/cpu/vulnerabilities/*",
    )
    pho.add_argument(
        "--security-modules",
        default=None,
        metavar="FILE",
        help="the security modules that run: cat /sys/kernel/security/lsm. Needed where an argument takes SELinux or "
        "AppArmor away, to say whether the other one is there",
    )
    pho.add_argument(
        "--selinux-enforce", default=None, metavar="FILE", help="on a node with SELinux: cat /sys/fs/selinux/enforce"
    )
    pho.add_argument(
        "--configz",
        default=None,
        metavar="FILE",
        help="what the running kubelet uses: the saved answer of /api/v1/nodes/NODE/proxy/configz",
    )
    pho.add_argument(
        "--cmdline",
        default=None,
        metavar="FILE",
        help="without --configz, the kubelet's command line: cat /proc/$(pidof kubelet)/cmdline",
    )
    pho.add_argument("--kubelet-config", default=None, metavar="FILE", help="and the file its --config names")
    pho.add_argument("--drop-ins", default=None, metavar="DIR", help="and the directory its --config-dir names")
    pho.add_argument(
        "-f", "--file", action="append", default=[], help="MachineConfigs, for their kernelArguments; repeat"
    )
    pho.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: shown and not counted; repeat",
    )
    prt = posub.add_parser(
        "runtime",
        help="What a node's containerd or CRI-O lets through, whatever a pod asks for, and which images nobody signed",
        description="Judges the settings of a node's container runtime, which no manifest shows: a TCP address or a "
        "socket others may give commands to, devices and capabilities every container gets, registries whose "
        "certificate is not checked, logins in the configuration, programs that start containers. With crictl info it "
        "says whether the running containerd uses its files. With --signature-policy it says which of your images "
        "CRI-O takes without a signature. Offline: it reads files only and runs nothing on a node. Exit codes: 0 "
        "nothing found, 1 at least one finding, 2 a usage error, 5 not determined. Example: containerd config dump > "
        "containerd.toml; crictl info > info.json; kube-noob posture runtime --containerd containerd.toml "
        "--crictl-info info.json",
    )
    prt.add_argument(
        "--containerd", default=None, metavar="FILE", help="the output of `containerd config dump` on the node"
    )
    prt.add_argument(
        "--crictl-info",
        default=None,
        metavar="FILE",
        help="the output of `crictl info` there: what containerd now uses",
    )
    prt.add_argument(
        "--hosts",
        action="append",
        default=[],
        metavar="DIR",
        help="a copy of the directory containerd's config_path names (certs.d); repeat, in its order, where it names "
        "more than one",
    )
    prt.add_argument("--crio", default=None, metavar="FILE", help="the output of `crio status config` on the node")
    prt.add_argument(
        "--registries",
        action="append",
        default=[],
        metavar="FILE",
        help="CRI-O's /etc/containers/registries.conf, then each file of registries.conf.d in the order of their "
        "names, as a later one counts over an earlier; repeat",
    )
    prt.add_argument("--signature-policy", default=None, metavar="FILE", help="CRI-O's /etc/containers/policy.json")
    prt.add_argument(
        "--image", action="append", default=[], metavar="NAME", help="an image to hold to the signature policy; repeat"
    )
    prt.add_argument(
        "-f", "--file", action="append", default=[], help="manifests or pods, for the images in them; repeat"
    )
    prt.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: shown and not counted; repeat",
    )
    pnd.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it, such as "
        "'CVE-2026-53488=1.7.27-k3s1 (vendor build)' for a version "
        "your vendor patched: shown and not counted; repeat",
    )

    pac = posub.add_parser(
        "accounts",
        help="Which rights wait for an account that does not exist, and which API tokens nobody uses",
        description="Finds bindings that name a ServiceAccount, or a namespace, that does not exist: whoever may "
        "create it gets the rights. With the API server's audit log it also finds workloads that hold a token of an "
        "account with rights and sent no request with it, so the token can go. It needs a log of at least a day, and "
        "one from every API server. Offline: it reads files only. Exit codes: 0 nothing found, 1 at least one finding, "
        "2 a usage error, 4 refused, such as more than 20,000 objects, 5 not determined. Example: kubectl get "
        "serviceaccounts,namespaces,nodes,pods,replicasets,deployments,clusterroles,roles,clusterrolebindings,"
        "rolebindings -A -o yaml > export.yaml && kube-noob posture accounts -f export.yaml",
    )
    pac.add_argument("-f", "--file", action="append", required=True, help="exported objects: file, directory or '-'")
    pac.add_argument(
        "--audit-log",
        action="append",
        default=[],
        metavar="FILE",
        help="the API server's audit log, one event a line; repeat for several",
    )
    pac.add_argument(
        "--every-api-server",
        action="store_true",
        help="you checked that the logs hold the requests of every API server; each writes its own",
    )
    pac.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one that is meant to be so, exactly as the report prints it, such as "
        "'waiting=shop/deployer@1f0c55ab90de': shown and not counted, until the bindings change; repeat",
    )

    prg = posub.add_parser(
        "rights",
        help="Which rights an account holds and does not use, and the smaller role that still does its work",
        description="Holds what each account may do against what it did in the API server's audit log, and writes the "
        "smaller role, the commands that take the old rights away and the way back. Rights that no request shows, such "
        "as the use of a SecurityContextConstraints, a kubelet's metrics or create beside an apply, are kept or added. "
        "Where the log is not enough, because it is short, a workload did not start in it or a CronJob did not run, "
        "it says so and writes nothing for that account. Offline: it reads files only and changes nothing. Exit "
        "codes: 0 nothing to take away, 1 an account does not use what it holds or everybody has a dangerous right by "
        "a group, 2 a usage error, 4 refused, such as more than 20,000 objects, 5 not determined. Example: kubectl get "
        "pods,replicasets,deployments,daemonsets,statefulsets,jobs,cronjobs,serviceaccounts,roles,clusterroles,"
        "rolebindings,clusterrolebindings -A -o yaml > export.yaml && kube-noob posture rights -f export.yaml "
        "--audit-log audit.log --every-api-server --output-dir smaller",
    )
    prg.add_argument("-f", "--file", action="append", required=True, help="exported objects: file, directory or '-'")
    prg.add_argument("--audit-log", action="append", required=True, metavar="FILE", help="the audit log; repeat")
    prg.add_argument(
        "--for",
        dest="only_accounts",
        action="append",
        default=[],
        metavar="NAMESPACE/ACCOUNT",
        help="only this account; without it, all that are not a part of the platform; repeat",
    )
    prg.add_argument("--days", type=float, default=7, help="how long the log has to be without a missing hour (7)")
    prg.add_argument(
        "--every-api-server",
        action="store_true",
        help="you checked that the logs hold the requests of every API server; each writes its own",
    )
    prg.add_argument(
        "--narrow",
        action="store_true",
        help="write what an account holds in every namespace for those alone in which it used it",
    )
    prg.add_argument("--output-dir", help="write the new rights, the commands and the way back into this new folder")
    prg.add_argument("--accept", action="append", default=[], metavar="KEY", help="one that is meant to be so; repeat")

    ptk = posub.add_parser(
        "tokens",
        help="Who made each API token, who used it and from where, from the audit log",
        description="The API server gives each token a number and writes it into its audit log when the token is made "
        "and with every request that shows it (Kubernetes 1.32 and later). This follows the numbers: a Pod's token "
        "that was used from another Pod, another node or an address that is neither; a node's credential that "
        "was used from elsewhere; tokens that somebody made by hand; and tokens of the old kind, which never "
        "run out. --token prints the whole way of one. No token is read or printed, only its number. Offline: it "
        "reads files only. Exit codes: 0 nothing found, 1 at least one finding, 2 a usage error, 4 refused, such "
        "as more than 20,000 objects, 5 not determined. Example: kubectl get "
        "nodes,pods,replicasets,deployments,serviceaccounts,clusterroles,roles,clusterrolebindings,rolebindings "
        "-A -o yaml > export.yaml && kube-noob posture tokens -f export.yaml --audit-log audit.log "
        "--every-api-server",
    )
    ptk.add_argument("-f", "--file", action="append", required=True, help="exported objects: file, directory or '-'")
    ptk.add_argument(
        "--audit-log",
        action="append",
        required=True,
        metavar="FILE",
        help="the API server's audit log, one event a line; repeat for several",
    )
    ptk.add_argument(
        "--every-api-server",
        action="store_true",
        help="you checked that the logs hold the requests of every API server; each writes its own",
    )
    ptk.add_argument("--token", default="", metavar="ID", help="print all that is known of this one: JTI=...")
    ptk.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one that is meant to be so, exactly as the report prints it: shown and not counted; repeat",
    )

    pug = posub.add_parser(
        "unguarded",
        help="Which attack paths no guard of the cluster stops",
        description="posture scan lists the ways from outside to a node or to rights in the API. This asks the guards "
        "in the files about each: Pod Security, ValidatingAdmissionPolicies and Kyverno's rules. It writes the "
        "requests that somebody on the path would make next, such as a privileged pod in each namespace the account "
        "may write to, and says which guard refuses it, which only reports it, and what nobody stops. A webhook whose "
        "rules are not in the files is not determined. Offline: it reads files only. Exit codes: 0 every way is "
        "refused or there is none, 1 a way is open or only reported, 2 a usage error, 4 refused, such as more than "
        "20,000 objects, 5 not determined. Example: kubectl get namespaces,pods,deployments,statefulsets,daemonsets,"
        "jobs,cronjobs,services,ingresses,serviceaccounts,roles,clusterroles,rolebindings,clusterrolebindings,nodes,"
        "validatingadmissionpolicies,validatingadmissionpolicybindings,validatingwebhookconfigurations,"
        "mutatingwebhookconfigurations -A -o yaml > export.yaml && kube-noob posture unguarded -f export.yaml",
    )
    pug.add_argument("-f", "--file", action="append", required=True, help="exported objects: file, directory or '-'")
    pug.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one that is meant to be so, exactly as the report prints it: shown and not counted; repeat",
    )

    plb = posub.add_parser(
        "left-behind",
        help="What an intruder made, what he can still get in with, and what is still there, from the audit log",
        description="The stolen token is revoked and he comes back, through an account that he made with it or a "
        "CronJob that this one started. This follows him through the audit log, from login to login: tokens that he "
        "had made, accounts, certificates, Secrets with a token, pods that he started or entered. It says by an export "
        "of today what of theirs is still there, which logins still last, in which pods he may still be, which Secrets "
        "he read, and which guards he took away that nobody put back. What may be somebody else's doing is told as "
        "maybe, and what cannot be followed is named. Offline: it reads files only, and prints no value of a Secret. "
        "Exit codes: 0 nothing of his is left, 1 something is, 2 a usage error, 4 refused, 5 not determined. Example: "
        "kube-noob posture left-behind --who system:serviceaccount:build:ci@203.0.113.7 --since 2026-12-26T10:00:00Z "
        "--audit-log audit.log -f today.yaml",
    )
    plb.add_argument(
        "--who",
        action="append",
        required=True,
        metavar="LOGIN",
        help="whom to follow: an account, account@address, or the number of a token (JTI=...); repeat",
    )
    plb.add_argument("--audit-log", action="append", required=True, metavar="FILE", help="the audit log; repeat")
    plb.add_argument(
        "--since",
        default="",
        metavar="TIME",
        help="when he got in: 2026-12-26T00:00:00Z. Without it all that the account did in the log is his, "
        "also after it was made again",
    )
    plb.add_argument(
        "-f", "--file", action="append", default=[], help="an export of today: file, directory or '-'; repeat"
    )
    plb.add_argument("--taken", default="", metavar="TIME", help="when the export was made, if it does not show")
    plb.add_argument(
        "--accept", action="append", default=[], metavar="KEY", help="a finding that is no harm, as printed; repeat"
    )
    pfs = posub.add_parser(
        "first-seen",
        help="What an account did that it never did before, from the audit log",
        description="A stolen token is let in, and its thief does what the account never did. This keeps what each "
        "account did in an audit log of the past and says what in a newer one is not among it: a command in a "
        "container, a Secret, a login for another account, a grant, a guard taken away. Other new things are "
        "named. --save keeps the past in a small file, with the new log in it, so a daily run needs only the log of "
        "that day; an open finding is kept there and told until it is accepted. The file holds names of accounts, "
        "namespaces and objects, and no value. Offline: it reads files only. Exit codes: 0 no finding, though it can "
        "name new things of little weight or outside its table, 1 a finding, 2 a usage error, 4 refused, 5 not "
        "determined. Example: kube-noob posture first-seen --past last-week.log --log today.log",
    )
    pfs.add_argument(
        "--past",
        action="append",
        default=[],
        metavar="FILE",
        help="audit log of the past, or what --save wrote; repeat",
    )
    pfs.add_argument("--log", action="append", default=[], metavar="FILE", help="the audit log to look at; repeat")
    pfs.add_argument(
        "--since", default="", metavar="TIME", help="look at what came from this time on: 2026-12-26T00:00:00Z"
    )
    pfs.add_argument("--save", default="", metavar="FILE", help="keep what is known of the past in this file")
    pfs.add_argument(
        "--accept", action="append", default=[], metavar="KEY", help="a finding that is meant to be so, as printed"
    )
    pin = posub.add_parser(
        "incidents",
        help="Which alerts of Falco or Tetragon are one incident, and who began it",
        description="One intruder makes twenty alerts in four pods, and a sensor does not say that they belong "
        "together. This follows each alert to its way in: the request that started its process, or the program of the "
        "container itself. Then it follows the login that began it through the API server's audit log, to the tokens "
        "it could read and the pods it made or went into. What is only likely is said to be. Offline. Exit codes: 0 "
        "every incident is accepted, 1 not so, 2 a usage error, 4 refused, 5 not determined. Example: kube-noob "
        "posture incidents --alerts tetragon.log --audit-log audit.log",
    )
    pin.add_argument(
        "--alerts",
        action="append",
        required=True,
        metavar="FILE",
        help="Falco's alerts (json_output) or Tetragon's export, one in a line; repeat for each node, or '-'",
    )
    pin.add_argument(
        "--audit-log",
        action="append",
        default=[],
        metavar="FILE",
        help="the API server's audit log, which says who went into a pod; repeat",
    )
    pin.add_argument(
        "--accept", action="append", default=[], metavar="KEY", help="an incident that is fine, as the report prints it"
    )
    plo = posub.add_parser(
        "lookout",
        help="Tell of an attack while it happens, from Tetragon's export and the audit log, as one incident",
        description="Reads both logs as they grow and makes one incident of what belongs together: who came into the "
        "pod, what ran, and what the pod's token did afterwards. It learns what each container runs (--learn hours, "
        "kept in --state) and tells of what is new, asks RHACS's policies and kube-noob's own rules, keeps the lines "
        "of an incident before the pod is gone (--keep), and says when a log is silent, was cut or was not watched. "
        "It kills nothing. --manifest prints what runs it on each node, where each reads one log: put the two together "
        "with posture investigate. --alertmanager sends what is told to people. Exit codes when it ends: 0 nothing, "
        "1 an incident, 5 not determined. Example: kube-noob posture lookout "
        "--events /var/run/cilium/tetragon/tetragon.log "
        "--state state.json --keep evidence/",
    )
    plo.add_argument("--events", default=None, metavar="FILE", help="Tetragon's export on this node, or '-'")
    plo.add_argument("--audit-log", default=None, metavar="FILE", help="the API server's audit log, or '-'")
    plo.add_argument("--state", default=None, metavar="FILE", help="where to keep what is usual, over a restart")
    plo.add_argument("--learn", type=int, default=24, metavar="HOURS", help="how long a new container is learned (24)")
    plo.add_argument(
        "--accept", action="append", default=[], metavar="WHERE=PROGRAM", help="a program that is as it should be, "
        "such as shop/web/web=/bin/sh; repeat",
    )  # fmt: skip
    plo.add_argument("--silence", type=int, default=300, metavar="SECONDS", help="tell of a log that is silent so long")
    plo.add_argument("--manifest", action="store_true", help="print the DaemonSets that run this, and do nothing else")
    plo.add_argument("--image", default="ghcr.io/kube-noob/kube-noob:latest", help="the image in --manifest")
    plo.add_argument("--alertmanager", default=None, metavar="URL", help="send what is told to this Alertmanager, such "
                     "as http://alertmanager.monitoring.svc:9093 (default: send nothing)")  # fmt: skip
    plo.add_argument("--alertmanager-token", default=None, metavar="FILE", help="a file with its bearer token")
    plo.add_argument(
        "--alertmanager-ca", default=None, metavar="FILE", help="a PEM file with the CA of its certificate"
    )
    plo.add_argument("--alert-label", action="append", default=[], metavar="NAME=VALUE",
                     help="a label on each alert, such as cluster=prod; repeat")  # fmt: skip
    piv = posub.add_parser(
        "investigate",
        help="What happened in a pod, from logs that were kept: who came in, what ran, what the token did",
        description="Puts Tetragon's export and the API server's audit log into one order of time and tells each "
        "incident: how somebody came in and who, what was started, what the pod's own token did at the API server, "
        "which lines show it, and which questions these logs cannot answer. --keep writes the lines with a chain of "
        "sums, and --verify checks them later. Exit codes: 0 nothing found, 1 an incident, 5 not determined. Example: "
        "kube-noob posture investigate --events tetragon.log --audit-log audit.log --pod shop/web-7d-x1",
    )
    piv.add_argument("--events", action="append", default=[], metavar="FILE", help="Tetragon's export; repeat, or '-'")
    piv.add_argument("--audit-log", action="append", default=[], metavar="FILE", help="the audit log; repeat, or '-'")
    piv.add_argument("--pod", default=None, metavar="NAMESPACE/POD", help="only this pod")
    piv.add_argument("--after", default=None, metavar="TIME", help="leave out what was before")
    piv.add_argument("--before", default=None, metavar="TIME", help="leave out what was after")
    piv.add_argument("--learned", default=None, metavar="FILE", help="an earlier export: what is new since is told")
    piv.add_argument(
        "--verify", default=None, metavar="FILE", help="check the lines that --keep wrote, and nothing else"
    )
    for each in (plo, piv):
        each.add_argument("--keep", default=None, metavar="FOLDER", help="keep the lines of each incident here")
        each.add_argument("--rules", action="append", metavar="FILE", help="Sigma rules for the audit log; repeat")
        each.add_argument(
            "--policies", action="append", metavar="FILE", help="RHACS policies; repeat (default: its own)"
        )
        each.add_argument("--no-policies", action="store_true", help="ask no RHACS policy")
        each.add_argument(
            "--level", choices=["low", "medium", "high", "critical"], default="high" if each is plo else "medium",
            help="the least that is told of (lookout: high, investigate: medium)",
        )  # fmt: skip
    pfx = posub.add_parser(
        "fixes",
        help="Which fixes of a Kubescape report break something, before one of them is applied",
        description="A scan ends in a list of failed controls, each with a field and the value it should have, and "
        "nothing says what happens then. This reads Kubescape's JSON report and the objects of the cluster, makes each "
        "fix the change that it is, and asks about it what `plan` asks: whether the API server takes it, whether new "
        "pods start, and what that runs is lost. What several controls ask for is told once. A question that only the "
        "program can answer is named, and --canary writes a pod to ask it with: it has none of the workload's labels, "
        "so it gets no traffic. Apply it, export the pods again, and the same command reads the answer. Nothing is "
        "changed here. Exit codes: 0 every fix holds, 1 at least one breaks something, 2 a usage error, 5 something is "
        "open. Example: kubescape scan framework nsa --format json --output scan.json && kubectl get "
        "ns,deploy,ds,sts,rs,pods,svc,sa,pdb,quota,netpol,rolebindings,clusterrolebindings -A -o yaml > now.yaml && "
        "kube-noob posture fixes scan.json -f now.yaml",
    )
    pfx.add_argument("report", metavar="SCAN.json", help="what `kubescape scan --format json --output FILE` wrote")
    pfx.add_argument("-f", "--file", action="append", required=True, help="the cluster's objects, exported; repeat")
    pfx.add_argument(
        "--complete", action="store_true",
        help="the files hold every object of the namespaces in them, so a kind they lack is taken as not there",
    )  # fmt: skip
    pfx.add_argument(
        "--canary",
        default=None,
        metavar="FILE",
        help="write the pods that would settle what is open, and apply nothing",
    )
    pth = posub.add_parser(
        "threads",
        help="Code that runs in a container and came from no file: injected memory, changed libraries, odd threads",
        description="Somebody who puts code into a program that already runs starts nothing, so no sensor for programs "
        "hears of it. A short script reads what the kernel lists of each process of each container: the memory that "
        "can run and the file it comes from, what was changed in it, each thread with its rights and where it called "
        "the kernel from. This judges it offline, and holds the copies of a workload against each other: what one has "
        "and the others have not is told first. Memory of Java, Node and others that make their own code is told as "
        "explained and not looked into. --script prints the script, you read it and run it as root on a node. It only "
        "reads, and never what is in memory. Exit codes: 0 nothing, 1 a finding, 2 a usage error, 5 not determined. "
        "Example: kube-noob posture threads node-a.txt -f pods.yaml",
    )
    pth.add_argument("evidence", nargs="*", metavar="NODE.txt", help="what the script printed on a node; several nodes")
    pth.add_argument("--script", action="store_true", help="print the script that collects it, and nothing else")
    pth.add_argument(
        "-f", "--file", action="append", default=[], help="the pods with their status (kubectl get pods -A -o yaml)"
    )
    pth.add_argument("--accept", action="append", default=[], metavar="ID", help="one you looked into; repeat")
    psn = posub.add_parser(
        "sensor",
        help="A small sensor for a node, without eBPF: which programs start in containers, and what it refuses",
        description="Optional, and the only part of kube-noob that runs beside your workloads. It asks the kernel "
        "(fanotify) to tell of each program that starts in a container and writes it as Tetragon's export does, "
        "with the file's sum and whether it was written after the container began. posture lookout, posture "
        "investigate and rhacs runtime read it. It needs no eBPF and no way to the API server. --refuse NAMESPACE "
        "refuses to start what was written into a container of that namespace after it began; it fails open, and a "
        "second process ends it when it hangs. --manifest prints the DaemonSet, and applies nothing. It does not see "
        "files that are read, connections or system calls. Exit codes: 0 ended, 1 something was refused, 2 it cannot "
        "run, 5 something was not seen. Example: kube-noob posture sensor --manifest "
        "--image ghcr.io/kube-noob/kube-noob@sha256:... > sensor.yaml",
    )
    psn.add_argument("--out", default=None, metavar="FILE", help="write here (new at 64 MiB) and not to stdout")
    psn.add_argument(
        "--refuse", action="append", default=[], metavar="NAMESPACE", help="refuse what was written into its "
        "containers after they began; repeat. Try it without first: writtenAfterStart says what it would refuse",
    )  # fmt: skip
    psn.add_argument("--seconds", type=int, default=None, help="end after so long")
    psn.add_argument("--manifest", action="store_true", help="print the DaemonSet that runs this, and do nothing else")
    psn.add_argument("--image", default=None, metavar="IMAGE@sha256:...", help="the image in --manifest, by its digest")
    ppk = posub.add_parser(
        "packets",
        help="What a packet capture shows: connections your policies deny, secrets in clear, what left the cluster",
        description="Reads a capture that you took (pcap or pcapng) and, with -f, the cluster's objects. It names "
        "connections that the NetworkPolicies deny and that were made all the same, passwords and tokens that were "
        "sent in clear (never printed), cloud credentials that the metadata service gave out, databases without TLS, "
        "old TLS and certificates outside their time, scans and miners, and lists what left for the internet with the "
        "names it went by. It decrypts nothing and says what it could not see. Take the capture from beside the pod: "
        "kubectl debug -n shop web-1 --image=nicolaka/netshoot --profile=netadmin -- tcpdump -i any -s 0 -U -w - > "
        "web.pcap. Exit codes: 0 nothing seen, 1 a finding, 2 a usage error, 5 not determined. Example: kube-noob "
        "posture packets web.pcap -f export.yaml",
    )
    ppk.add_argument("capture", nargs="+", metavar="FILE.pcap", help="a capture, or '-'; several are read as one")
    ppk.add_argument(
        "-f", "--file", action="append", default=[],
        help="pods with their status, services, nodes, namespaces and networkpolicies (kubectl get ... -A -o yaml); "
        "repeat",
    )  # fmt: skip
    ppk.add_argument("--cni", default=None, metavar="NAME", help="the network plugin, for admin-tier policies")
    ppk.add_argument("--accept", action="append", default=[], metavar="ID", help="one you looked into; repeat")
    pdt = posub.add_parser(
        "detections",
        help="Whether your rules for the audit log fire on a real attack",
        description="A rule that never fires looks like a quiet cluster. This runs Sigma rules for the Kubernetes "
        "audit log over recordings of attacks that come with kube-noob, each a few commands on a throwaway cluster as "
        "a real API server wrote them down. It says which attack no rule sees, which rule can never fire because no "
        "audit event has the field it asks for, and how often each fires on ordinary work. With --log it runs the "
        "rules over a log of yours. Without rules it lists the recordings, and --export writes them out for any other "
        "tool. With --follow it runs them while the log is written, and says as well when the log falls silent or an "
        "event cannot be judged. Offline. Exit codes: 0 every attack is seen by a rule and every rule can fire (with "
        "--log: no rule fired), 1 not so, 2 a usage error, 4 refused, 5 not determined. Example: "
        "kube-noob posture detections -r rules/",
    )
    pdt.add_argument("-r", "--rules", action="append", default=[], help="Sigma rules: file, directory or '-'")
    pdt.add_argument(
        "--alerts",
        action="append",
        default=[],
        metavar="FILE",
        help="the alerts of another tool that read the exported recordings, one JSON object a line: says which attacks "
        "it saw, when, and how much ordinary work it told of; repeat",
    )
    pdt.add_argument(
        "--log", action="append", default=[], metavar="FILE", help="run them over this audit log instead; repeat"
    )
    pdt.add_argument(
        "--map",
        action="append",
        default=[],
        metavar="FIELD=PATH",
        help="a field that your product renames, and where it is in the event, or a prefix as kubernetes.audit.= ; "
        "repeat",
    )
    pdt.add_argument(
        "--follow",
        action="store_true",
        help="read the log while it is written and say what fires as it comes, until it ends or you end it. A file is "
        "read from its end on and through its rotation; '-' reads a pipe. With --format json each line is one record",
    )
    pdt.add_argument(
        "--again",
        type=int,
        default=300,
        metavar="SECONDS",
        help="with --follow: what one account does again is counted, and told with its names this often (default 300)",
    )
    pdt.add_argument(
        "--silence",
        type=int,
        default=300,
        metavar="SECONDS",
        help="with --follow: say so when no event came for this long (default 300, 0: never)",
    )
    pdt.add_argument(
        "--export", default="", metavar="DIR", help="write the recordings and kube-noob's own rules into this directory"
    )
    pdt.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one that is meant to be so, exactly as the report prints it: shown and not counted; repeat",
    )

    pqu = posub.add_parser(
        "queries",
        help="Rules for the audit log as queries for Loki, Elasticsearch and OpenSearch",
        description="Writes Sigma rules for the Kubernetes audit log in the language of the store that holds the log: "
        "alerts for the ruler of Loki, or queries for Elasticsearch and OpenSearch with the mapping they need. Without "
        "-r it takes the rules that come with kube-noob, one for each recorded attack. CI puts the recordings into "
        "each of the three and holds every query to finding what the rule finds. With --mapping it reads what "
        "GET INDEX/_mapping answers, and says which rule cannot fire on that index: a field that is cut into words, "
        "or a value that is too long and was left out of the index without a word. Offline. Exit codes: 0 every rule "
        "is written, 1 one can never fire or the index hides something from it, 2 a usage error, 4 refused, 5 a rule "
        "is not written or something is not known. Example: kube-noob posture queries --for loki --output-dir alerts",
    )
    pqu.add_argument(
        "--for", dest="to", required=True, choices=["loki", "elasticsearch", "opensearch"], help="where the log is kept"
    )
    pqu.add_argument("-r", "--rules", action="append", default=[], help="Sigma rules: file, directory or '-'")
    pqu.add_argument(
        "--under", default="", metavar="FIELD", help="where the event is in what is kept, such as kubernetes.audit"
    )
    pqu.add_argument(
        "--selector", default="", metavar="LABELS", help='the stream of the log in Loki (default: {log_type="audit"})'
    )
    pqu.add_argument("--window", default="", metavar="TIME", help="the time an alert of Loki looks back (default: 5m)")
    pqu.add_argument("--mapping", default="", metavar="FILE", help="what GET INDEX/_mapping answers, as JSON")
    pqu.add_argument("--output-dir", default="", metavar="DIR", help="write the files into this new or empty folder")
    pqu.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one that is meant to be so, exactly as the report prints it: shown and not counted; repeat",
    )

    psc = posub.add_parser(
        "seccomp",
        help="What a seccomp profile lets through, as containerd and CRI-O read it",
        description="Reads seccomp profiles, the JSON files a pod names with seccompProfile type Localhost, and says "
        "which dangerous calls each lets through that containerd's default refuses. containerd and CRI-O read one "
        "file differently: Docker's own profile, given to a pod on containerd, allows every container to mount and to "
        "load kernel modules. Offline: it reads files and applies nothing. Exit codes: 0 nothing found, 1 at least one "
        "finding, 2 a usage error, 5 not determined. Example: kube-noob posture seccomp -f profiles/app.json",
    )
    psc.add_argument(
        "-f", "--file", action="append", required=True, help="a profile, a directory of profiles, or '-'; repeat"
    )
    psc.add_argument(
        "--runtime", choices=["containerd", "cri-o"], default=None, help="what the nodes run (default: judged for both)"
    )
    psc.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one that is meant to be so, exactly as the report prints it: shown and not counted; repeat",
    )

    pgd = posub.add_parser(
        "guards",
        help="Which security tools are installed and protect nothing: only reporting, missing on nodes, or mute",
        description="Reads the objects of the security tools in your cluster: Falco, Tetragon, KubeArmor, NeuVector, "
        "Red Hat ACS, Kyverno, Gatekeeper and ValidatingAdmissionPolicy. Says which policies block and which only "
        "report, on which nodes a sensor does not run or ran out of memory, and whether Falco's alerts go anywhere. "
        "Offline: it reads files only. Exit codes: 0 nothing found, 1 at least one tool is not protecting, 2 a usage "
        "error, 5 not determined. Example: kube-noob posture guards -f export/",
    )
    pgd.add_argument("-f", "--file", action="append", required=True, help="exported objects: file, directory or '-'")
    pgd.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one that is meant to be so, exactly as the report prints it, such as 'Falco:no-sensor@control-plane-1': "
        "shown and not counted; repeat",
    )

    plo = posub.add_parser(
        "lowered",
        help="Which guards somebody took down or weakened, who, whether they are back, and what got in meanwhile",
        description="Reads the API server's audit log for admission webhooks and policies, Kyverno and Gatekeeper "
        "policies, NetworkPolicies, Tetragon's policies, SecurityContextConstraints and the Pod Security label of "
        "namespaces: deleted, set to report only, or set to let everything through. Lists the workloads created while "
        "a guard at the door was down, since putting it back does not look at them again. Offline: it reads files "
        "only. Exit codes: 0 none, or each is back, 1 one is not, 2 a usage error, 4 refused input, 5 not determined. "
        "Example: kube-noob posture lowered --audit-log audit.log -f export/",
    )
    plo.add_argument("--audit-log", action="append", required=True, metavar="FILE",
                     help="the API server's audit log (JSON lines); repeat for several files")  # fmt: skip
    plo.add_argument("-f", "--file", action="append", default=[],
                     help="the same objects as they are now, exported after the log ends")  # fmt: skip
    plo.add_argument("--before", action="append", default=[], metavar="FILE",
                     help="the same objects as they were, exported before the log begins")  # fmt: skip
    pon = posub.add_parser(
        "one-node",
        help="What somebody who takes one node gets: which accounts on it take the whole cluster, and how",
        description="Whoever escapes onto a node reads the token of every pod there. Reads exported pods, workloads "
        "and RBAC, and says which ServiceAccounts on worker nodes take the cluster or read every Secret, by which "
        "right, through which other accounts, and on how many nodes they are. A DaemonSet's account is on all of "
        "them. Offline: it reads files only. Exit codes: 0 none does, 1 at least one does, 2 a usage error, 4 more "
        "objects than it reads, 5 not "
        "determined. Example: kube-noob posture one-node -f export/",
    )
    pon.add_argument("-f", "--file", action="append", required=True, help="exported objects: file, directory or '-'")
    pon.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="an account that is meant to be so, exactly as the report prints it, such as 'kyverno/admission': shown "
        "and not counted; repeat",
    )

    ppl = posub.add_parser(
        "placement",
        help="Where pods may land, and whether what should keep them apart does",
        description="Reads exported nodes, pods, workloads, RuntimeClasses and Services, and says which workloads may "
        "run on control-plane nodes, which rest their isolation on a label that a node may set on itself, which "
        "RuntimeClass is a sandbox in name only or missing on a node, which pods were started from a file on a node, "
        "and what listens at a node's public address. Offline: it reads files only. Exit codes: 0 nothing found, 1 at "
        "least one finding, 2 a usage error, 4 more objects than it reads, 5 not determined. Example: kubectl get "
        "nodes,pods,deployments,daemonsets,statefulsets,services,runtimeclasses -A -o yaml > export.yaml; kube-noob "
        "posture placement -f export.yaml",
    )
    ppl.add_argument("-f", "--file", action="append", required=True, help="exported objects: file, directory or '-'")
    ppl.add_argument(
        "--containerd",
        default=None,
        metavar="FILE",
        help="the output of `containerd config dump` on a node: what each handler of a RuntimeClass starts",
    )
    ppl.add_argument("--crio", default=None, metavar="FILE", help="the same from CRI-O: `crio status config`")
    ppl.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one you looked into, exactly as the report prints it: shown and not counted; repeat",
    )

    pap = posub.add_parser(
        "applied",
        help="What the kernel really applies to each container, against what its manifest asks for",
        description="A manifest is a request; the runtime, its settings, a hook and the node's kernel decide. Compares "
        "running pods with what a node says of their processes: seccomp, capabilities, no_new_privs, user and groups, "
        "read-only root and mounts, AppArmor, SELinux, namespaces and the memory limit. It also finds processes that "
        "have more than their container was given, containers on the node that no pod has, and namespaces whose "
        "containers share their SELinux categories. A short script collects it: --script prints it, you read it and "
        "run it as root on a node. It only reads. Nothing here reaches a node or the cluster. Exit codes: 0 everything "
        "is as asked, 1 something is not, 2 a usage error, 4 refused input, 5 not determined. Example: kube-noob "
        "posture applied node-a.txt -f pods.yaml",
    )
    pap.add_argument("evidence", nargs="*", metavar="NODE.txt", help="what the script printed on a node; several nodes")
    pap.add_argument("--script", action="store_true", help="print the script that collects it, and nothing else")
    pap.add_argument(
        "-f",
        "--file",
        action="append",
        default=[],
        help="the pods with their status (kubectl get pods -A -o yaml), and RuntimeClasses if there are any; repeat",
    )
    pap.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one that is meant to be so, exactly as the report prints it, such as 'shop/web/app:groups': shown and "
        "not counted; repeat",
    )

    pim = posub.add_parser(
        "images",
        help="What image each container really runs: tags that stand for several, and images the kubelet did not pull",
        description="Compares the image each pod asks for with the one its status says it runs. Says which tags stand "
        "for more than one digest, which images the kubelet did not pull, and what to write to pin the rest. Give the "
        "Node objects too: they list every name an image has there, and one image can have several. Offline: it reads "
        "files only. Exit codes: 0 nothing found, 1 at least one finding, 2 a usage error, 4 more objects than it "
        "reads, 5 not determined. Example: kube-noob posture images -f pods.yaml -f nodes.yaml",
    )
    pim.add_argument("-f", "--file", action="append", required=True, help="exported objects: file, directory or '-'")
    pim.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="one that is meant to be so, exactly as the report prints it, such as "
        "'not-pulled:docker.io/library/web:dev#1f3b...': shown and not counted; repeat",
    )

    pos = posub.add_parser(
        "off-switch",
        help="Who can switch your security tools off: which accounts, users and groups, and by which right",
        description="Finds Falco, Tetragon, KubeArmor, NeuVector, the Red Hat ACS collector, Kyverno, Gatekeeper, "
        "ValidatingAdmissionPolicy and Pod Security in exported objects, and says who may delete or change what each "
        "stops with: a DaemonSet, the ConfigMap with its rules, a policy, a webhook, a namespace or its label. It "
        "follows rights through other accounts. The tools' own accounts, the control plane and the people who "
        "administer the cluster are named and not counted. Offline: it reads files only. Exit codes: 0 nobody can, 1 "
        "somebody can, 2 a usage error, 4 more objects than it reads, 5 not determined. Example: kube-noob posture "
        "off-switch -f export/",
    )
    pos.add_argument("-f", "--file", action="append", required=True, help="exported objects: file, directory or '-'")
    pos.add_argument(
        "--accept",
        action="append",
        default=[],
        metavar="ID",
        help="who is meant to, exactly as the report prints it, such as 'argocd/application-controller': shown and not "
        "counted; repeat",
    )

    posub.add_parser(
        "controls",
        help="The catalogue of every security control and check kube-noob runs: the attack each addresses and what "
        "it assesses",
        description="One entry per control: the attack classes it addresses (runtime, lateral movement, privilege "
        "escalation, credential theft, escape to node, cloud role abuse, supply chain), the surface it assesses (an "
        "image, a spec or deployment, a cluster export, runtime evidence), what it checks, a command that runs it, "
        "and for a containment objective the assumptions it closes under and the evidence flags that can take its "
        "verdict away. Read from the code, so it cannot drift from it. Text is a table by family; --format json or "
        "yaml prints the catalogue (schema kube-noob/controls v1). Reads nothing. Exit 0.",
    )
    pct = posub.add_parser(
        "contain",
        help="Containment verdict per workload: is every path out of its pods followed and closed (read-only)",
        description="For each workload in the manifests: in the pod (RC-1, Pod Security restricted), through every "
        "token it holds (RC-2 escalation, RC-3 a new identity), on the network (RC-4: cloud credential endpoints, "
        "the kubelet, the API server, the internet, DNS as a relay) and after an escape to its node (RC-7). An edge "
        "closes only when the input shows it closed or rests on an assumption the --profile accepts. RC-5: no "
        "identity it holds or reaches can write a guardrail, and no mutating admission object may rewrite the pod "
        "unless the profile accepts that it preserves containment. Exit 0 contained, 1 a path out is "
        "proven, 5 undetermined or contradicted, 4 the profile or the input was refused (a manifest that cannot be "
        "read, or a budget run out: more objects than --max-objects, more time than --time-budget, more bytes of "
        "manifest text than --max-bytes -- and then nothing is reported, not even for the part that fitted). The "
        "report names, "
        "per workload, the field to change for each path out and what to supply or accept for each undetermined "
        "one. --format sarif writes SARIF 2.1.0 and --oscal an OSCAL assessment-results document, with the NIST "
        "SP 800-53 controls each objective gives evidence about; an undetermined objective is a result in the first "
        "and never satisfied in the second.",
    )
    pct.add_argument("-f", "--file", action="append", default=[], help="YAML file or directory; repeat for several")
    pct.add_argument(
        "--profile",
        default=None,
        help="a ContainmentProfile (YAML or JSON) naming the assumptions you accept; without one, none are",
    )
    pct.add_argument(
        "--audit-log",
        action="append",
        default=[],
        metavar="FILE",
        help=contain_readers.HELP["--audit-log"],
    )
    pct.add_argument(
        "--sensor-events",
        action="append",
        default=[],
        metavar="FILE",
        help=contain_readers.HELP["--sensor-events"],
    )
    pct.add_argument(
        "--image-layout",
        action="append",
        default=[],
        metavar="DIR",
        help="an OCI image layout of an image the pods run (the format `build audit --image-layout` reads: skopeo copy "
        "docker://IMAGE oci:DIR); repeat for several. Read offline, layer by layer, whiteouts honoured: a binary "
        "Tetragon's process_exec events (--sensor-events) show ran in a pod of that image and that is not in it takes "
        "the workload's RC-1 away. Matched to a pod by the digest the sensor reports, or the one its manifest pins; "
        "every platform of a multi-platform index is read, and the one a pod ran is picked by its node's architecture "
        "when Nodes are in the input (else a path must be in every platform). A layout no reviewed pod ran leaves the "
        "report undetermined",
    )
    pct.add_argument(
        "--cloud-events",
        action="append",
        default=[],
        metavar="FILE",
        help=contain_readers.HELP["--cloud-events"],
    )
    pct.add_argument(
        "--cloud-cluster",
        action="append",
        default=[],
        metavar="NAME",
        help="this cluster as CloudTrail names it: the EKS cluster name or ARN (Pod Identity), or its OIDC issuer or "
        "issuer id (IRSA, ROSA); repeat for several. Exchanges for any other cluster change nothing",
    )
    pct.add_argument(
        "--audit-policy",
        default=None,
        metavar="FILE",
        help=contain_readers.HELP["--audit-policy"],
    )
    pct.add_argument(
        "--accept-unproven",
        action="store_true",
        help="for an exploratory run: when evidence an objective was passed on is unproven (a log too sparse to "
        "have a hole found in it, a Falco host with fewer than two metrics snapshots), also say what the report "
        "would read if that evidence were trusted. The verdict and the exit code are unchanged: never better than "
        "undetermined, never exit 0",
    )
    pct.add_argument(
        "--evidence",
        action="append",
        default=[],
        metavar="PATH",
        help=contain_readers.HELP["--evidence"],
    )
    pct.add_argument(
        "--evidence-ignore",
        action="append",
        default=[],
        metavar="GLOB",
        help="a file in --evidence that is not evidence (a checksum list, a README), matched against its path under "
        "the directory or its name; repeat for several. Each is listed as skipped. Without it every file is evidence, "
        "and one no reader reads makes the report undetermined",
    )
    pct.add_argument(
        "--fix",
        default=None,
        metavar="FILE",
        help="write the manifests with kube-noob fix's deterministic changes applied to FILE, re-read them with the "
        "same profile, and add a remediation section: per workload, which proven paths the re-read no longer finds, "
        "which are still open, and which the fix only made undetermined. Nothing is applied to a cluster",
    )
    pct.add_argument(
        "--fix-platform",
        choices=PLATFORMS,
        default="kubernetes",
        help="the platform the fixes are for (OpenShift leaves user IDs to the SCC); only with --fix",
    )
    pct.add_argument(
        "--oscal",
        action="store_true",
        help="emit an OSCAL 1.2.3 assessment-results document instead of the report: one observation per workload "
        "objective with its state, and one finding per NIST SP 800-53 control an objective gives evidence about "
        "(`posture controls` lists the mapping) -- not-satisfied on a proven path out, satisfied only when every "
        "mapped workload objective is contained and nothing about the report is undetermined. A control with an "
        "undetermined objective is named under exclude-controls and never reported satisfied. Every uuid is a v5 "
        "uuid over the report, and with --collected-at every timestamp is that time (else the wall clock; the "
        "`clock` property says which). The exit code is unchanged. `--format sarif` writes SARIF 2.1.0 instead: one "
        "result per workload objective that is not contained, an undetermined one included, each an error",
    )
    pct.add_argument(
        "--oscal-import-ap",
        default=None,
        metavar="HREF",
        help="the assessment plan this document is assessed against. OSCAL requires the field; without it the "
        "document points at a local fragment and says plainly that no plan was imported",
    )
    pct.add_argument(
        "--collected-at",
        default=None,
        metavar="TIME",
        help="when the manifests were collected (2026-12-08T10:00:00Z): a change to an object before it is already in "
        "them; a command run in a pod, a call to a kubelet and a minted token count whenever they happened, as no "
        "manifest shows them. Without it every event counts. With --canary, a canary from before it does not count. "
        "With --sensor-events, Falco's metrics snapshots must span it to show that nothing was dropped since",
    )
    pct.add_argument(
        "--canary",
        default=None,
        metavar="NONCE",
        help="the nonce `posture tripwires --canary` wrote: look for that canary in --sensor-events; needs "
        "--collected-at, and a canary from before it does not count. None found leaves the report undetermined; a "
        "node (and runtime class) that runs a reviewed pod and shows none, while another does, leaves its workloads "
        "undetermined; a workload the input names no node for, or with fewer exported Pods than it runs, is listed "
        "and leaves the report undetermined; one that runs no pod is listed only. A canary is never an alert, counts "
        "only from an exported pod on the node the sensor also names, and its own exec in --audit-log is not read as "
        "a command run in a pod. Without --canary nothing changes, and the report says the sensor's coverage was "
        "not witnessed",
    )
    pct.add_argument(
        "--receipt",
        default=None,
        metavar="FILE",
        help="write a containment receipt to FILE (a kube-noob.receipt/1 document, SHA-256, unsigned, no clock): the "
        "manifests' digests, the profile and the assumptions it accepts, every evidence file's path and SHA-256, the "
        "canary, the collect marker, the report's digest and the verdict per workload with each objective's state; "
        "with --fix, the fixed manifests' digests and their verdict read with the same evidence. Commit it beside "
        "what it reviewed and check it with --verify-receipt",
    )
    pct.add_argument(
        "--verify-receipt",
        default=None,
        metavar="FILE",
        help="re-run the assessment and hold it to a receipt --receipt wrote, in another job than the one that wrote "
        "it, with the same evidence flags: exit 1 when the manifests' content or a status field a reader reads is "
        "not the reviewed one (the --fix output when the receipt has one; each workload whose object changed is "
        "named), a verdict is worse, or the profile accepts more or names another CNI; exit 5 when an evidence file "
        "the receipt binds is missing, changed or not read by this run, an evidence flag is dropped or an ignore "
        "added, or --collected-at, --canary or the collection differ; else the exit code of the worse of this "
        "verdict and the receipt's, so a better verdict is listed and proves nothing. A receipt that cannot be "
        "read, of another schema, version or command, edited outside its digest or inconsistent with itself is "
        "refused (exit 4)",
    )
    pct.add_argument(
        "--expect-digest",
        default=None,
        metavar="SHA256",
        help="with --verify-receipt: the payloadDigest --receipt printed, kept outside the receipt (a CI variable, a "
        "reviewed commit). A receipt with another digest is refused (exit 4). The digest is a checksum, not a "
        "signature: anybody can recompute it for a receipt they edited, and pinning it is what stops that",
    )
    pct.add_argument(
        "--attestation",
        default=None,
        metavar="FILE",
        help="write the review as an in-toto Statement v1 to FILE: one subject per manifest file read (name as "
        "given, SHA-256 of its bytes) and the --fix output, predicateType https://kube-noob.com/attestations/"
        "containment/v1, and the receipt --receipt writes as its predicate, with its payloadDigest, the verdict, "
        "the exit code and signed: false. kube-noob holds no key: sign it with cosign and check it with "
        "--verify-attestation. May be given with --receipt (two files, one payload)",
    )
    pct.add_argument(
        "--attestation-format",
        choices=("statement", "dsse"),
        default=None,
        help="with --attestation: the statement itself (the default), or a DSSE envelope (payloadType "
        "application/vnd.in-toto+json, the statement's bytes in base64, signatures: [] -- unsigned)",
    )
    pct.add_argument(
        "--verify-attestation",
        default=None,
        metavar="FILE",
        help="the --verify-receipt check, on the receipt an attestation --attestation wrote carries (a statement or a "
        "DSSE envelope; signatures are counted and NOT checked -- verify them with cosign first): the same exit "
        "codes, and each reviewed subject's digest must be a manifest file read this run, and each file read a "
        "reviewed subject, or it fails manifests-changed (exit 1). A statement of another _type or predicateType, "
        "whose payloadDigest is not its receipt's, or that differs from the one kube-noob writes for its receipt "
        "is refused (exit 4)",
    )
    pct.add_argument(
        "--max-objects",
        type=int,
        default=None,
        metavar="N",
        help="the most objects one run reads, every item of every list counted (default "
        f"{contain_budget.DEFAULT_MAX_OBJECTS:,}, at most {contain_budget.MAX_OBJECTS_CEILING:,}). Over it the input "
        "is refused (exit 4) and nothing is reported; a value outside the range is exit 2",
    )
    pct.add_argument(
        "--max-bytes",
        type=int,
        default=None,
        metavar="N",
        help="the most bytes of manifest text one run reads, every -f file together (default "
        f"{contain_budget.DEFAULT_MAX_BYTES:,}, at most {contain_budget.MAX_BYTES_CEILING:,}); this command's own "
        "budget, where every other command reads at most 16,000,000. Over it the input is refused (exit 4) before "
        "a file is read, and nothing is reported; a value outside the range is exit 2. It counts manifests only: "
        "an audit log and a sensor's output are read line by line under --time-budget, a CloudTrail file or a file "
        "of --evidence is refused past 512 MiB expanded, an audit policy found in --evidence past 1 MiB, and "
        "--evidence past 1,000 files",
    )
    pct.add_argument(
        "--time-budget",
        type=float,
        default=None,
        metavar="SECONDS",
        help=f"the most seconds one run may take (default {contain_budget.DEFAULT_TIME_BUDGET:,}, "
        f"{contain_budget.default_seconds(fixing=True):,g} with --fix, at most {contain_budget.TIME_BUDGET_CEILING:,}; "
        "time spent waiting on standard input does not count). Over it the run is refused (exit 4) and nothing is "
        "reported, not even for the workloads already assessed; a value outside the range is exit 2",
    )
    pct.add_argument(
        "--since",
        default=None,
        metavar="PREVIOUS",
        help="compare with an earlier review: a JSON report `posture contain --format json` wrote, or the verdicts a "
        "receipt (--receipt) or an attestation (--attestation) binds. Adds a since section: per workload the previous "
        "verdict, this one and the change (worse, better, same, new, gone) with each objective's, the proven paths "
        "that reappeared, the paths the previous file cannot show were absent (a receipt records no paths), the paths "
        "closed (never proof; one whose objective is not decided now is unknown, not closed), the new workloads that "
        "are not contained, and whether the two are comparable (release, assumptions, profile, CNI, evidence). A "
        "workload is compared by Kind/namespace/name: one renamed is gone and new. since.summary counts what got worse "
        "and says regressed: true or false. The exit code is always the assessment's, raised and lowered by nothing. "
        "A file that is not one of those, truncated, of another schema, with a key given twice or over 64 MB is "
        "refused (exit 4)",
    )

    pnp = posub.add_parser(
        "netpol",
        help="Compare what NetworkPolicies allow with the traffic a flow source observed, and propose a "
        "least-privilege NetworkPolicy as a file (read-only)",
        description="Per reviewed workload and direction: the rule paths that were allowed and used, allowed and "
        "never seen, observed and denied (policy drops), and observed and unexplained (a forwarded connection no "
        "NetworkPolicy in the input allows, a peer no selector can name). 'Never seen' is said only over a window "
        "that was stated and that the flow source's own records witness for the workload's pods and nodes; "
        "otherwise the same paths read 'not observed in an unwitnessed window' and nothing is tightened for that "
        "workload. For a workload with a witnessed window and no unexplained connection, a NetworkPolicy keeping "
        "exactly the observed connections (and the DNS its policies allow) is proposed, and written only to "
        "--write-policy FILE: never applied, and kube-noob contacts no cluster. Exit 0 every reviewed workload was "
        "compared over a witnessed window; 5 a window was not witnessed or a connection is unexplained (the report "
        "is still printed); 2 a reviewed workload's current policies cannot be evaluated (an admin-tier policy "
        "without --cni or in force, a Cilium, Calico or OpenShift egress policy, a NetworkPolicy that cannot be "
        "read, a Namespace not in the input) -- then nothing is printed or written. --format json or yaml prints "
        "the report (schema kube-noob/observed-policy v1), --format sarif SARIF 2.1.0.",
    )
    pnp.add_argument("-f", "--file", action="append", default=[], help="YAML file or directory; repeat for several")
    pnp.add_argument(
        "--flows",
        action="append",
        default=[],
        metavar="FILE",
        help="the flow source's output for the window: `hubble observe -o json` (one record per line), every "
        "verdict and both directions, with its lost-events records; repeat for several. GKE and OVN-Kubernetes logs "
        "carry no loss record and are not read: a line that is not a Hubble record leaves every window unwitnessed",
    )
    pnp.add_argument(
        "--flows-unfiltered",
        action="store_true",
        help="assert that --flows was exported with no hubble observe filter (no --namespace, --pod, --label, --port, "
        "--verdict or other selection). No file shows that, so without this flag nothing is 'never seen', nothing "
        "is proposed or written, and the run exits 5. It is recorded as an operator assertion, not as evidence, and "
        "it overrides nothing: records that all share one namespace, pod or port still leave a window unwitnessed",
    )
    pnp.add_argument(
        "--window-start",
        default=None,
        metavar="TIME",
        help="when the observation window starts (2026-12-01T00:00:00Z); needs --window-end",
    )
    pnp.add_argument(
        "--window-end",
        default=None,
        metavar="TIME",
        help="when the observation window ends. Without a window nothing is 'never seen' and nothing is proposed",
    )
    pnp.add_argument(
        "-n",
        "--namespace",
        dest="review_namespaces",
        action="append",
        default=[],
        help="review only the workloads of this namespace; repeat for several. The rest of the input still names "
        "the peers. Default: every workload in the input",
    )
    pnp.add_argument(
        "--cni",
        default=None,
        help="the cluster's CNI as NAME or NAME:VERSION (calico:3.32, ovn-kubernetes, cilium:1.18): with an "
        "AdminNetworkPolicy, BaselineAdminNetworkPolicy or ClusterNetworkPolicy in the input, the run is refused "
        "(exit 2) unless the CNI named is documented as ignoring that tier",
    )
    pnp.add_argument(
        "--write-policy",
        default=None,
        metavar="FILE",
        help="write the proposed NetworkPolicies to FILE (YAML, every string quoted, read back before it is kept): "
        "its header states the window, each flow file and its SHA-256, what each policy replaces and cuts, and what "
        "breaks if the window missed rare traffic. Nothing is written when nothing is proposed. Dry-run it first "
        "(kubectl apply --dry-run=server -f FILE); kube-noob never applies it",
    )

    prc = posub.add_parser(
        "reach",
        help="Blast radius: what one workload reaches if compromised, as text, a JSON graph or Mermaid",
        description="Anchored on one workload: the ServiceAccount whose token its pods mount, the bindings that "
        "name it, what they let it do, the Secrets it may read by RBAC (names and scopes; never their contents), "
        "the node when the pod spec can escape to it, and which namespaces or the whole cluster that covers. What "
        "the input cannot show (a ServiceAccount, Role or binding not in it) is reported as not determined. "
        "--format json|yaml prints the graph (schema kube-noob/blast-radius v1), --format mermaid a flowchart of "
        "it. Example: kube-noob posture reach deployment/web -n shop -f k8s/",
    )
    prc.add_argument(
        "workload",
        help="Kind/name with -n (deployment/web), or Kind/namespace/name as posture scan prints it; a Pod is "
        "scored on its own spec, with its owner chain as context",
    )
    prc.add_argument(
        "-n",
        "--namespace",
        default=None,
        help="the workload's namespace (default: default); with -f also where objects without one are placed, as "
        "kubectl apply -n does",
    )
    prc.add_argument("-f", "--file", action="append", default=[], help="YAML file or directory; repeat for several")
    prc.add_argument("--live", action="store_true", help="read the cluster (read-only, never Secrets)")
    prc.add_argument(
        "--read-namespace",
        dest="read_namespaces",
        action="append",
        default=[],
        help="with --live: read only these namespaces (grants elsewhere are then reported as not determined)",
    )
    prc.add_argument(
        "--require-complete",
        action="store_true",
        help="exit 5 unless the answer is complete: every leg determined, nothing truncated, nothing under notRead "
        "(refused or absent), and -- for files -- --whole-bundle given, since a set of files cannot show the "
        "bindings and Services it leaves out",
    )
    prc.add_argument(
        "--whole-bundle",
        action="store_true",
        help="with -f: assert the files are everything that applies to this workload (its RoleBindings, the "
        "ClusterRoleBindings, its Services, Routes and Ingresses), so an absence in them counts as an answer",
    )

    col = sub.add_parser(
        "collect",
        help="Print the read-only commands that collect what `posture contain` reads, for your platform (runs none)",
        description="Prints one POSIX shell script of read-only commands (get, logs, api-resources, node-logs, "
        "observe, filter-log-events, lookup-events, describe-cluster, log-analytics query, logging read) that writes "
        "DIR/manifests (every kind the containment readers consume, Pods with their status), DIR/evidence (the API "
        "audit log, runtime sensor output, CloudTrail -- only files a reader reads) and DIR/collected-at, then the "
        "`kube-noob posture contain` command that reads them. --format json or yaml prints the same plan as data "
        "(schema kube-noob/collect v1): each step's kind, command, what it writes, which reader reads it, and "
        "whether it is required; each kind the platform cannot supply, with the reason. Reads nothing, runs "
        "nothing, reaches no cluster. Exit 0, or 2 for a value the script could not carry.",
    )
    col.add_argument("--platform", required=True, choices=["kubernetes", "openshift", "eks", "aks", "gke"])
    col.add_argument(
        "--namespace",
        dest="namespaces",
        action="append",
        default=[],
        metavar="NS",
        help="collect the namespaced kinds from this namespace only; repeat for several (cluster-scoped kinds are "
        f"collected whole). posture contain reads at most {contain_budget.DEFAULT_MAX_OBJECTS:,} objects by default, "
        "and the script stops above that",
    )
    col.add_argument(
        "--since", default="24h", metavar="DURATION", help="how far back logs and trails go (24h, 90m, 7d)"
    )
    col.add_argument("--out", default="kube-noob-evidence", metavar="DIR", help="where the script writes")
    col.add_argument("--cluster-name", default=None, metavar="NAME", help="the cluster's name (eks, aks, gke)")
    col.add_argument(
        "--cluster-id",
        default=None,
        metavar="ID",
        help="the AKS cluster's resource ID (aks): the audit query is scoped by it, not by a name two clusters share",
    )
    col.add_argument("--workspace", default=None, metavar="GUID", help="the Log Analytics workspace ID (aks)")
    col.add_argument("--project", default=None, metavar="ID", help="the Google Cloud project ID (gke)")
    col.add_argument(
        "--max-objects",
        type=int,
        default=None,
        metavar="N",
        help=f"the object budget of the posture contain command printed (default "
        f"{contain_budget.DEFAULT_MAX_OBJECTS:,}, at most {contain_budget.MAX_OBJECTS_CEILING:,}): the script stops "
        "above it, and the command carries it",
    )

    opr = sub.add_parser(
        "operators",
        help="Operators installed through OLM: which, at what version, from which catalog and channel (read-only)",
        description="inventory lists the operators OLM installed: package, version, catalog, channel, approval mode, "
        "namespace and the namespaces each serves, phase, a pending upgrade or a Manual approval waiting. It reads "
        "manifests (-f), a must-gather (--must-gather) or the live cluster (--live: ClusterServiceVersions and "
        "Subscriptions only, never Secrets). What it could not read is part of the answer: with no "
        "ClusterServiceVersions it says not determined, never zero operators. issues matches the same operators "
        "against the OpenShift release notes for the cluster's release. Example: kube-noob operators inventory "
        "--must-gather must-gather.tar.gz",
    )
    opsub = opr.add_subparsers(dest="operators_cmd", required=True)
    _patch(opsub, common)
    opi = opsub.add_parser(
        "inventory",
        help="List the OLM-installed operators in manifests (-f), a must-gather (--must-gather) or the cluster "
        "(--live), and say what could not be read",
    )
    opi.add_argument("-f", "--file", action="append", default=[], help="YAML file or directory; repeat for several")
    opi.add_argument("--must-gather", default=None, help="a must-gather directory, or a .tar, .tar.gz or .tgz of one")
    opi.add_argument("--live", action="store_true", help="read the cluster (read-only, never Secrets)")
    opi.add_argument(
        "-n", "--namespace", dest="namespaces", action="append", default=[], help="with --live: only these; repeat"
    )
    opi.add_argument("--top", type=int, default=200, help="operators to show (1-500, default 200)")
    opi.add_argument(
        "--require-complete",
        action="store_true",
        help="exit 5 unless every OLM object the answer needs was read, so a gate never reads a blind or partial "
        "inventory as a complete one",
    )
    opk = opsub.add_parser(
        "issues",
        help="Look the installed operators up in the OpenShift release notes (a lookup, not a vulnerability check "
        "or a gate), from the same inputs as inventory",
        description="A release-note lookup, not a vulnerability check: for about a dozen Red Hat-built operators the "
        "release notes name, it lists the known and fixed issues that use the operator's name, for the cluster's "
        "release (--openshift-version, and the must-gather's or live ClusterVersion, which is read too). Most "
        "operators have no table entry and are listed as not matched (no alias), never as clean; a release outside "
        "the index is not determined; whether an installed operator has a fix is never decided, because the notes "
        "list fixes by OpenShift release. Example: kube-noob operators issues --must-gather must-gather.tar.gz",
    )
    opk.add_argument("-f", "--file", action="append", default=[], help="YAML file or directory; repeat for several")
    opk.add_argument("--must-gather", default=None, help="a must-gather directory, or a .tar, .tar.gz or .tgz of one")
    opk.add_argument("--live", action="store_true", help="read the cluster (read-only, never Secrets)")
    opk.add_argument(
        "-n", "--namespace", dest="namespaces", action="append", default=[], help="with --live: only these; repeat"
    )
    opk.add_argument(
        "--openshift-version",
        default=None,
        help="the cluster's OpenShift version (4.21 or 4.21.9); overrides what the must-gather or cluster says",
    )
    opk.add_argument("--top", type=int, default=200, help="operators to show (1-500, default 200)")
    opk.add_argument(
        "--issues", type=int, default=50, help="issues to show per package (1-200, default 50); the counts are of all"
    )
    opk.add_argument(
        "--require-complete",
        action="store_true",
        help="exit 5 unless the evidence was complete: the inventory read in full, and the cluster's release known, "
        "settled (no update in progress), indexed and OpenShift (not OKD, not plain Kubernetes) -- so a cluster the "
        "release notes do not cover exits 5 too, with the reason. Whether every operator was matched is allMatched "
        "in the JSON, not an exit code",
    )

    cmp_ = sub.add_parser(
        "compliance",
        help="OpenShift Compliance Operator results, read as evidence rather than repeated as a score (offline)",
        description="results reads the Compliance Operator's own objects -- ComplianceCheckResults, ComplianceScans, "
        "ComplianceSuites, Rules, Profiles and TailoredProfiles -- from manifests (-f) or a must-gather "
        "(--must-gather), never from a cluster and never with a credential, and answers with the rules the profile "
        "said would be evaluated, each passing, failing or NOT evaluated. A rule a TailoredProfile disabled, a "
        "NOT-APPLICABLE check, a rule the profile lists that no result names, and a pass from a scan that never "
        "reached DONE are each not evaluated, named with the object that proves it. A suite reporting COMPLIANT over "
        "any of them comes out undetermined, not compliant. Example: kube-noob compliance results --must-gather "
        "must-gather.tar.gz",
    )
    cmpsub = cmp_.add_subparsers(dest="compliance_cmd", required=True)
    _patch(cmpsub, common)
    cmr = cmpsub.add_parser(
        "results",
        help="Read Compliance Operator results in manifests (-f) or a must-gather (--must-gather) and say what was "
        "never evaluated",
    )
    cmr.add_argument("-f", "--file", action="append", default=[], help="YAML file or directory; repeat for several")
    cmr.add_argument("--must-gather", default=None, help="a must-gather directory, or a .tar, .tar.gz or .tgz of one")
    cmr.add_argument("--top", type=int, default=500, help="rules to show (1-5000, default 500)")
    cmr.add_argument(
        "--require-complete",
        action="store_true",
        help="exit 5 unless every rule the profile expected was evaluated and every object the answer needs was "
        "read, so a gate never reads a tailored-out or half-finished suite as a compliant one",
    )

    def snap_source(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("-f", "--file", action="append", default=[], help="YAML file or directory; repeat for several")
        sp.add_argument("--live", action="store_true", help="read the cluster (read-only, never Secrets)")
        sp.add_argument(
            "-n", "--namespace", dest="namespaces", action="append", default=[], help="with --live: only these; repeat"
        )
        sp.add_argument("--platform", choices=PLATFORMS)
        sp.add_argument("--version", dest="pversion", help="OpenShift (4.20) or Kubernetes (1.33) version")
        sp.add_argument("--exceptions", default=None, help="exception list: excepted findings are not counted open")

    pss = posub.add_parser("snapshot", help="Record the objects' hashes and today's findings (no values) to a file")
    snap_source(pss)
    pss.add_argument("-o", "--output", required=True, help="the snapshot file (JSON)")
    pdf = posub.add_parser("diff", help="What changed between two snapshots: objects, new and fixed findings, owners")
    pdf.add_argument("old", help="the earlier snapshot")
    pdf.add_argument("new", help="the later snapshot")
    pdf.add_argument("--markdown", default=None, help="also write the report as Markdown here")
    pdf.add_argument(
        "--html",
        default=None,
        help="write a self-contained HTML report here: one file, no network, nothing the browser "
        "fetches -- for forwarding to a reviewer who will not read JSON",
    )
    prp = posub.add_parser(
        "report",
        help="Snapshot now, compare with the newest snapshot kept, write the report (the daily job)",
        description="Keeps snapshots and reports in --state-dir (default <dataDir>/posture), the newest --keep of "
        "them. Example: kube-noob --cluster-enabled posture report --live",
    )
    snap_source(prp)
    prp.add_argument(
        "--html",
        default=None,
        help="write a self-contained HTML report here: one file, no network, nothing the browser "
        "fetches -- for forwarding to a reviewer who will not read JSON",
    )
    prp.add_argument("--state-dir", default=None, help="where snapshots and reports are kept")
    prp.add_argument("--keep", type=int, default=None, help="snapshots to keep (default posture.keep, 14)")

    wt = sub.add_parser(
        "watch",
        help="Watch namespaces read-only: open, explain and remember incidents (needs cluster access)",
        description="Polls pods, events, deployments and replicasets (get/list only, never Secrets), groups problems "
        "into incidents, explains each new one and records it in the local incident ledger. Example: kube-noob "
        "--cluster-enabled watch -n shop --once",
    )
    wt.add_argument("-n", "--namespace", dest="namespaces", action="append", default=[], help="repeat for several")
    wt.add_argument("--once", action="store_true", help="poll once and exit")
    wt.add_argument("--interval", type=int, default=None, help="seconds between polls (default watch.intervalSeconds)")

    inc = sub.add_parser("incidents", help="Incidents the watch recorded: list, show, or confirm the fix")
    isub = inc.add_subparsers(dest="incidents_cmd")
    _patch(isub, common)
    il = isub.add_parser("list", help="Open incidents (default), or --all")
    il.add_argument("--all", action="store_true", help="include resolved incidents")
    il.add_argument("-n", "--namespace", default=None)
    ish = isub.add_parser("show", help="One incident in full")
    ish.add_argument("incident_id")
    icf = isub.add_parser("confirm", help="Remember the cause and fix that worked (summaries only)")
    icf.add_argument("incident_id")
    icf.add_argument("--cause", required=True)
    icf.add_argument("--fix", required=True)

    alr = sub.add_parser(
        "alerts",
        help="Alertmanager payloads: an evidence report per alert (offline), and the reports a server kept",
        description="report: one evidence report per alert in an Alertmanager payload file, built offline from the "
        "payload and local knowledge (signals, diagnosis, reported issues for the version its labels name, team "
        "memory, read-only next steps), the same report POST /v1/alert-reports returns. list and show read the "
        "reports `kube-noob serve` kept in <dataDir>/alert-reports. Example: kube-noob alerts report -f payload.json",
    )
    asub = alr.add_subparsers(dest="alerts_cmd", required=True)
    _patch(asub, common)
    arp = asub.add_parser("report", help="An evidence report per alert in a payload file (nothing is kept)")
    arp.add_argument("-f", "--file", required=True, help="the payload as JSON: a file, or '-' for stdin")
    alst = asub.add_parser("list", help="The newest reports the server kept")
    alst.add_argument("-n", "--limit", type=int, default=20, help="how many (1-200, default 20)")
    ashw = asub.add_parser("show", help="One kept report by its id")
    ashw.add_argument("report_id")

    dbg = sub.add_parser("debug", help="Collect live read-only evidence for a workload and diagnose it")
    dbg.add_argument("target", help="kind/name, e.g. deployment/orders-api")
    dbg.add_argument("-n", "--namespace", required=True)
    dbg.add_argument("--platform", choices=PLATFORMS)

    bun = sub.add_parser(
        "bundle", help="Write a redacted, read-only diagnostic bundle (Markdown + JSON) for a workload"
    )
    bun.add_argument("target", help="kind/name, e.g. deployment/orders-api")
    bun.add_argument("-n", "--namespace", required=True)
    bun.add_argument("-o", "--out", default="kube-noob-bundle", help="output directory (default: ./kube-noob-bundle)")
    bun.add_argument("--platform", choices=PLATFORMS)

    s = sub.add_parser("search", help="Search local knowledge")
    s.add_argument("query")
    s.add_argument("-n", "--limit", type=int, default=5)
    s.add_argument("--source")

    sub.add_parser("rules", help="List audit rules")
    ex = sub.add_parser("explain", help="Explain a rule")
    ex.add_argument("rule_id")

    lr = sub.add_parser("learn", help="Learning tracks, lessons, exercises, quizzes")
    lsub = lr.add_subparsers(dest="learn_cmd", required=True)
    learner_common = argparse.ArgumentParser(add_help=False, parents=[common])
    learner_common.add_argument("--learner", default=argparse.SUPPRESS, help="Learner id for progress/credits")
    _patch(lsub, learner_common)
    lsub.add_parser("tracks")
    lsn = lsub.add_parser("lesson")
    lsn.add_argument("lesson_id")
    lex = lsub.add_parser("exercise")
    lex.add_argument("exercise_id")
    lsu = lsub.add_parser("submit")
    lsu.add_argument("exercise_id")
    lsu.add_argument("-f", "--file", required=True)
    lme = lsub.add_parser("mechanism")
    lme.add_argument("mechanism_id")
    lme.add_argument("-f", "--file", required=True, help="A manifest file or directory to walk the path against")
    lme.add_argument("--platform", choices=PLATFORMS, default=None)
    lme.add_argument("--version", dest="pversion", help="OpenShift (4.22) or Kubernetes (1.35) version")
    lq = lsub.add_parser("quiz")
    lq.add_argument("question_id")
    lq.add_argument("--choice", type=int)
    lsub.add_parser("progress")
    lr.set_defaults(learner="local")

    lg = sub.add_parser("learning", help="What kube-noob remembers locally (profile, confirmed notes, counters)")
    lgs = lg.add_subparsers(dest="learning_cmd", required=True)
    _patch(lgs, common)
    lgs.add_parser("show", help="Profile, recent notes and the most frequent playbooks/rules")
    ln = lgs.add_parser("note", help="Save a confirmed symptom -> cause -> fix (summaries only, no secrets)")
    ln.add_argument("--symptom", required=True)
    ln.add_argument("--cause", required=True)
    ln.add_argument("--fix", required=True)
    ln.add_argument("--platform", choices=PLATFORMS)
    ln.add_argument("--tag", action="append", default=[], dest="tags")
    lgf = lgs.add_parser("forget", help="Delete a note by id (local-N)")
    lgf.add_argument("note_id")
    lgp = lgs.add_parser("profile", help="Set your platform, versions and team conventions")
    lgp.add_argument("--platform", choices=PLATFORMS)
    for key in ("kubernetes", "openshift", "helm", "rhacs", "rosa"):
        lgp.add_argument(f"--{key}", metavar="X.Y", help=f"{key} version")
    lgp.add_argument("--convention", action="append", dest="conventions", help="repeat for several")

    mem = sub.add_parser(
        "memory",
        help="Your team's fixes as code: reviewed entries in your own repository, validated and matched",
        description="A memory repository holds entries/MEM-<n>.yaml, one per lesson. kube-noob reads it locally and "
        "never uploads, bundles or exports it. Example: kube-noob memory match 'etcd leader changed' --dir ./memory",
    )
    msub = mem.add_subparsers(dest="memory_cmd", required=True)
    _patch(msub, common)
    mi = msub.add_parser("init", help="Scaffold a repository: README, schema, entries/, CI templates (keeps files)")
    mi.add_argument("dir")
    madd = msub.add_parser("add", help="Write a proposed entry (never commits; review it in a pull request)")
    madd.add_argument("dir")
    madd.add_argument("--symptom", required=True)
    madd.add_argument("--cause", required=True)
    madd.add_argument("--fix", required=True)
    madd.add_argument("--kind", choices=["fix", "negative", "runbook"], default="fix")
    madd.add_argument("--signal", action="append", default=[], help="kind:name, e.g. alert:etcdNoLeader (repeat)")
    madd.add_argument("--command", action="append", default=[], dest="commands", help="one command (repeat)")
    madd.add_argument("--platform", choices=PLATFORMS)
    madd.add_argument("--introduced", metavar="X.Y[.Z]")
    madd.add_argument("--fixed-in", dest="fixed_in", metavar="X.Y[.Z]")
    madd.add_argument("--owner", action="append", default=[], dest="owners", help="team or person (repeat)")
    madd.add_argument("--source", action="append", default=[], dest="sources", help="https URL (repeat)")
    mval = msub.add_parser("validate", help="Schema, duplicates, review dates, credentials and the fix verifier")
    mval.add_argument("dir")
    mval.add_argument("--strict", action="store_true", help="passed review dates are errors")
    mm = msub.add_parser("match", help="Entries for an error, an alert payload or a symptom (approved only)")
    mm.add_argument("text", nargs="*", help="the error or symptom, in quotes")
    mm.add_argument("-f", "--file", default=None, help="a file (e.g. an Alertmanager payload), or '-' for stdin")
    mm.add_argument(
        "--dir", action="append", default=[], dest="dirs", help="memory repository (repeat); default: memory.paths"
    )
    mm.add_argument("--version", dest="pversion", help="your OpenShift version: entries fixed there show as retired")
    mm.add_argument("--platform", choices=PLATFORMS)
    mm.add_argument("--operator", action="append", default=[], help="name=version of an installed operator (repeat)")
    mm.add_argument("--include-proposed", action="store_true")
    mm.add_argument("--limit", type=int, default=5)
    mo = msub.add_parser("outcome", help="Record that an entry was applied, and how it went")
    mo.add_argument("dir")
    mo.add_argument("entry_id", metavar="MEM-N")
    mo.add_argument("--result", required=True, choices=["resolved", "partial", "not-resolved"])
    mo.add_argument("--ticket", help="an opaque ticket reference, e.g. INC-4211")
    mo.add_argument("--cluster", help="a cluster label, e.g. prod-east")
    mo.add_argument("--date", dest="when", metavar="YYYY-MM-DD")
    mst = msub.add_parser("stats", help="Entries and outcomes, optionally per cluster, signal or component")
    mst.add_argument("dir")
    mst.add_argument("--by", choices=["cluster", "signal", "component"])
    mimp = msub.add_parser(
        "import",
        help="Turn resolved tickets from a ServiceNow or Jira export into proposed entries (people removed)",
    )
    mimp.add_argument("dir")
    mimp.add_argument(
        "--from",
        dest="ticket_format",
        required=True,
        choices=["servicenow-json", "servicenow-csv", "jira-json", "jira-csv"],
        help="the export's format (--format stays the output format)",
    )
    mimp.add_argument("-f", "--file", required=True, help="the export file, or '-' for stdin")
    mimp.add_argument("--platform", choices=PLATFORMS)
    mimp.add_argument("--owner", default="unassigned")
    mimp.add_argument("--cluster", help="a cluster label for every imported outcome, e.g. prod-east")
    mimp.add_argument("--dry-run", action="store_true", help="show what would be written; write nothing")
    mrp = msub.add_parser(
        "replay",
        help="Would memory have helped? Replay tickets in date order and report hits, misses and useful matches",
    )
    mrp.add_argument("--memory", required=True, help="the memory repository")
    mrp.add_argument("--tickets", required=True, help="the ticket export to replay")
    mrp.add_argument(
        "--from",
        dest="ticket_format",
        required=True,
        choices=["servicenow-json", "servicenow-csv", "jira-json", "jira-csv"],
        help="the export's format (--format stays the output format)",
    )
    mrp.add_argument("--labels", help="YAML: ticket ref -> true/false (was the match useful?)")
    mrp.add_argument("--as-of-ticket-date", action="store_true", help="only entries created before each ticket count")
    mrp.add_argument("--approved-only", action="store_true", help="ignore proposed entries")
    mrp.add_argument("--out", help="directory for report.md and report.json")
    mmig = msub.add_parser("migrate-learning", help="Turn confirmed learning notes into proposed entries (once)")
    mmig.add_argument("dir")
    mmig.add_argument("--owner", default="unassigned")

    ask = sub.add_parser("ask", help="Optional: ask a model you configure, which calls these tools")
    ask.add_argument("question")

    mc = sub.add_parser("mcp", help="Run the MCP server over stdio")
    mc.add_argument(
        "--tools",
        metavar="PROFILE[,PROFILE]",
        help=(
            "offer one named subset of the tools instead of all of them: "
            + ", ".join(tool_profiles.NAMES)
            + ". A profile changes only which tools are listed, never what one answers, and every tool it "
            "withholds is named in the server's instructions with the flag that offers it"
        ),
    )
    sv = sub.add_parser("serve", help="Run the MCP server over streamable HTTP (sidecar/service)")
    sv.add_argument("--host")
    sv.add_argument("--port", type=int)
    sv.add_argument("--allow-unauthenticated", action="store_true")
    sv.add_argument("--watch", action="store_true", help="also run the incident watch (watch.enabled)")

    po = sub.add_parser(
        "portal",
        help="The same answers in a browser, with sign-in, tokens and a versioned API, on your own machine",
        description="Serves a web page where somebody who does not use a terminal asks whether a change breaks "
        "anything, whether a file is safe, and five more questions, and /api/v1 with tokens for scripts. Answers are "
        "saved as text, CSV, JSON or a report. It runs kube-noob on the files it is given, holds no cluster credential "
        "and "
        "applies nothing. The first start prints a code for making the first account. Without HTTPS it serves this "
        "machine only. "
        "Examples: kube-noob portal; kube-noob portal --host 0.0.0.0 --name portal.example.com --tls-cert tls.crt "
        "--tls-key tls.key; kube-noob portal --reset-password anna",
    )
    po.add_argument("--data", default=None, help="the folder for its data (default: under ~/.local/share/kube-noob)")
    po.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this machine only)")
    po.add_argument("--port", type=int, default=8088)
    po.add_argument(
        "--name", action="append", default=[], help="a name that people open it by; repeat. No other is served"
    )
    po.add_argument("--tls-cert", default=None)
    po.add_argument("--tls-key", default=None)
    po.add_argument("--behind-proxy", action="store_true", help="something in front of it does HTTPS")
    po.add_argument("--reset-password", metavar="NAME", default=None, help="ask for a new password for NAME, and stop")

    c = sub.add_parser("corpus", help="Build / inspect the local corpus (network: maintainers & CI)")
    csub = c.add_subparsers(dest="corpus_cmd", required=True)
    _patch(csub, common)
    cb = csub.add_parser("build", help="Ingest public Git sources")
    cb.add_argument("--sources", default="all", help="comma-separated source ids or 'all'")
    cb.add_argument("--limit-per-source", type=int)
    cb.add_argument("--online", action="store_true", help="Required: confirm network ingestion")
    cj = csub.add_parser(
        "jira",
        help="Keep a local copy of Red Hat's public Jira tickets (every status), through its REST API",
        description="Copy every ticket of the chosen projects, whatever its status, into the data folder and index "
        "it for known-issues, diagnose and the incident watch. Paced at one request per second or slower; "
        "--max-requests caps a run and the next run resumes. The copy is not redistributable and never leaves "
        "this machine.",
    )
    cj.add_argument(
        "--projects", help="default (Kubernetes, OpenShift, ROSA, ACM, RHACS), all, or keys such as OCPBUGS,ROX"
    )
    cj.add_argument("--max-requests", type=int, help="request budget for this run (default jira.maxRequests)")
    cj.add_argument("--online", action="store_true")
    cjs = csub.add_parser(
        "jira-snapshot",
        help="Pack the local Jira copy (tickets, sync state, change log) into one file other installs import",
    )
    cjs.add_argument("-o", "--out", default="jira-snapshot.tgz", help="output file (keep it inside your organisation)")
    cjc = csub.add_parser(
        "jira-changes",
        help="Reconcile: tickets fixed, closed, reopened or opened since a date, and the open tickets by project",
    )
    cjc.add_argument("--since", default="2d", help="2d, 36h, 90m or a date such as 2026-10-25 (default 2d)")
    cjc.add_argument("--project", help="one project key, e.g. OCPBUGS")
    cjc.add_argument("--kind", action="append", default=[], help="fixed, not-a-bug, reopened, opened... (repeat)")
    cjc.add_argument("--limit", type=int, default=100)
    cja = csub.add_parser(
        "jira-audit",
        help="What the local Jira copy holds: tickets, comments kept, cut or older tickets, key coverage, and a check "
        "that no people are left in it",
    )
    cja.add_argument("--project", help="one project key, e.g. OCPBUGS")
    cjp = csub.add_parser("jira-projects", help="List the projects on Red Hat's public Jira, marking the default set")
    cjp.add_argument("--online", action="store_true")
    ch = csub.add_parser("history", help="Release timelines from Git tags")
    ch.add_argument("--online", action="store_true")
    cav = csub.add_parser(
        "advisories",
        help="Red Hat CSAF VEX statements (CC BY 4.0) for OpenShift, RHACS, ACM, layered products and RHEL 8/9",
        description="Per CVE: severity, CVSS and each component's status per product (fixed with the erratum, "
        "affected, not affected with the VEX justification, under investigation). Paced one request a second plus "
        "jitter. Examples: kube-noob corpus advisories --online --cves CVE-2023-44487; kube-noob corpus advisories "
        "--online --since 2026-10-27; kube-noob corpus advisories --from-archive csaf_vex.tar.zst",
    )
    cav.add_argument("--online", action="store_true")
    cav.add_argument("--cves", help="comma-separated CVE ids")
    cav.add_argument("--since", help="every CVE whose VEX changed after this date or time (from changes.csv)")
    cav.add_argument("--from-archive", help="a downloaded VEX archive (.tar.zst, .tar.gz or a folder), read offline")
    cav.add_argument("--max-requests", type=int, default=3000)
    cav.add_argument("--replace", action="store_true", help="start the shard over instead of merging")
    cki = csub.add_parser("known-issues", help="Refresh reported OpenShift issues from the release notes (Git)")
    cki.add_argument("--minors", default="4.20,4.21,4.22", help="comma-separated OpenShift minor releases")
    cki.add_argument("--online", action="store_true")
    csub.add_parser("stats")
    csub.add_parser("verify")
    cad = csub.add_parser("add-docs", help="Index your own runbooks (Markdown/AsciiDoc/text folder), offline")
    cad.add_argument("path", help="folder with .md, .adoc, .txt or .rst files (for example a cloned wiki)")
    cad.add_argument("--source", required=True, help="short name, e.g. platform-runbooks")
    cad.add_argument("--base-url", help="link prefix for citations, e.g. https://git.example.com/runbooks/blob/main")
    ci = csub.add_parser(
        "import", help="Import a corpus directory or .tgz (the corpus-refresh artifact, a Jira snapshot, kube-noob-db)"
    )
    ci.add_argument("path")
    ci.add_argument("--key-file", help="the key of a sealed snapshot (default: $KUBE_NOOB_SEED_KEY_FILE)")
    for name, what in (("seal", "Seal"), ("unseal", "Open")):
        cs = csub.add_parser(
            name,
            help=f"{what} a Jira snapshot with your organisation's key (AES-256-GCM, a key file of 16+ characters)",
            description="Example: openssl rand -base64 32 > seed.key && kube-noob corpus seal jira-snapshot.tgz -o "
            "jira-snapshot.tgz.enc --key-file seed.key",
        )
        cs.add_argument("path")
        cs.add_argument("-o", "--output", required=True)
        cs.add_argument("--key-file", help="default: $KUBE_NOOB_SEED_KEY_FILE")
    cdb = csub.add_parser(
        "db-bundle",
        help="Pack what may be shared (redistributable docs, release history, known issues) into kube-noob-db.tgz",
        description="Shards marked not redistributable and every Jira shard are left out; the archive is checked "
        "before it is written. Example: kube-noob corpus db-bundle -o dist/kube-noob-db.tgz",
    )
    cdb.add_argument("-o", "--output", default="kube-noob-db.tgz", help="the archive to write")
    cdc = csub.add_parser(
        "db-check",
        help="Check a kube-noob-db archive or folder: redistributable records on allowed licenses only, no Jira data, "
        "every file listed with its checksum (exit 1 on any problem)",
    )
    cdc.add_argument("path")

    t = sub.add_parser("train", help="Training enforcer, credit system and dataset export")
    tsub = t.add_subparsers(dest="train_cmd", required=True)
    _patch(tsub, common)
    te = tsub.add_parser("export", help="Export SFT + GRPO datasets")
    te.add_argument("--out", default="dataset")
    te.add_argument(
        "--include-restricted",
        action="store_true",
        help="Include non-redistributable corpus records (local/private training only)",
    )
    te.add_argument("--synthetic-limit", type=int)
    tg = tsub.add_parser("grade", help="Grade a completion against a benchmark task")
    tg.add_argument("--task", required=True)
    tg.add_argument("-f", "--file", required=True)
    tb = tsub.add_parser("bench", help="Run the benchmark through the configured LLM")
    tb.add_argument("--tasks", help="comma-separated task ids")
    tb.add_argument("--no-tools", action="store_true")
    tb.add_argument("--out")
    tsub.add_parser("tasks", help="List benchmark tasks")

    sub.add_parser("config", help="Show the effective configuration")
    cmp_p = sub.add_parser(
        "completion",
        help="Print a shell completion script (bash, zsh or fish), generated from this CLI",
        description="Print a completion script for your shell. It is walked off the parser at the moment you run "
        "it, so it lists the commands this build actually has. bash: source <(kube-noob completion bash). "
        'zsh: kube-noob completion zsh > "${fpath[1]}/_kube-noob". fish: kube-noob completion fish > '
        "~/.config/fish/completions/kube-noob.fish",
    )
    cmp_p.add_argument("shell", choices=list(completion.SHELLS))
    sub.add_parser("doctor", help="Show what kube-noob can reach (network, cluster, model); exit 1 on conflicts")
    st = sub.add_parser("selftest", help="Answer a battery of real questions offline and score the results")
    st.add_argument("--category", choices=["kubernetes", "helm", "openshift", "rosa-hcp", "rhacs", "everyday"])
    st.add_argument(
        "--cases",
        help="your own problems instead of the built-in battery: YAML, JSONL, CSV, or plain text (one per line, "
        "or blocks separated by ---)",
    )
    st.add_argument("--gate", type=float, help="with --cases: fail (exit 1) when the pass rate is below this, 0-1")
    st.add_argument("--out", help="with --cases: write report.md and report.json to this folder")
    dc = sub.add_parser(
        "decoy",
        help="A credential that opens nothing and gives away whoever touches it, and whether anybody did",
        description="An intruder looks for credentials first, so this leaves one to be found: a ServiceAccount without "
        "a right and the Secret with its token. The audit log names whoever reads the Secret, and whoever uses the "
        "token, with the address. kube-noob creates nothing: make prints the objects.",
    )
    dcs = dc.add_subparsers(dest="decoy_cmd", required=True, metavar="COMMAND")
    dcm = dcs.add_parser(
        "make",
        help="Print a decoy, after working out that its token opens nothing and who can find it",
        description="Prints the two objects as YAML, and on stderr who could find them. Refuses a name that is taken, "
        "and an account that would have rights through a group that every account is in. Nothing in the objects tells "
        "what they are. Exit codes: 0 harmless, 1 not harmless and made --anyway, 2 a usage error, 4 refused, 5 the "
        "cluster's roles could not all be read. Example: kube-noob --cluster-enabled decoy make shop/deployer > d.yaml",
    )
    dcm.add_argument("decoy", metavar="NAMESPACE/NAME", help="a name that looks worth stealing")
    dcm.add_argument("--anyway", action="store_true", help="make it although every account here has the named rights")
    dcm.add_argument("--context", help="the kubeconfig context to read (default: the current one)")
    dcm.add_argument(
        "-f", "--file", action="append", default=[], help="exported objects instead of a cluster, repeat for several"
    )
    dcc = dcs.add_parser(
        "check",
        help="Whether anybody read the decoy or used its token, by the audit log",
        description="A silence counts only where the log would have spoken: read the Secret once yourself, name "
        "yourself with --tested-by, and quiet then means that the log holds your touch and goes on after it without a "
        "gap. Reading a list that has the Secret in it is said and not counted, since controllers do that. Exit "
        "codes: 0 quiet, 1 touched, 2 a usage error, 4 refused input, 5 not determined. Example: kube-noob decoy "
        "check shop/deployer --audit-log audit.log --tested-by kubernetes-admin",
    )
    dcc.add_argument("decoy", metavar="NAMESPACE/NAME", help="as it was made")
    dcc.add_argument("--audit-log", action="append", required=True, metavar="FILE",
                     help="the API server's audit log (JSON lines); repeat for several files")  # fmt: skip
    dcc.add_argument("--tested-by", action="append", default=[], metavar="USER",
                     help="who read the Secret on purpose, as the log names them")  # fmt: skip
    dcc.add_argument("--expected", action="append", default=[], metavar="USER",
                     help="a tool of yours that reads every Secret by name, such as a backup")  # fmt: skip
    lb = sub.add_parser(
        "lab",
        help="Public outages rebuilt as small clusters: what happened, and what kube-noob says before it does",
        description="Each one is an outage somebody wrote about, with the link, rebuilt from what they wrote. "
        "kube-noob is asked about it as it would have been on that day, and its answer is worked out now and not "
        "written down. It says as well what kube-noob does not see of it, and what in the rebuilding is ours. Offline; "
        "nothing is run. Exit codes: 0 the answer is the one the outage calls for, 1 it is not, 2 a usage error. "
        "Example: kube-noob lab grafana-2019-priorities",
    )
    lb.add_argument("incident", nargs="?", metavar="NAME", help="which one, or 'all' (default: list them)")
    dm = sub.add_parser("demo", help="Offline walkthroughs of common use cases (no network, no cluster)")
    dm.add_argument("scenario", nargs="?", help="scenario name or 'all' (see --list)")
    dm.add_argument("--list", action="store_true", dest="list_demos")
    dm.add_argument(
        "--keep",
        metavar="DIR",
        help="keep what the scenario writes (its sample input, the bundled examples and any report) in DIR, so the "
        "commands it prints can be rerun there; refuses to overwrite",
    )
    exs = sub.add_parser(
        "examples",
        help="List the bundled example files, or copy them to a directory so the commands in the README run",
        description="The README and the docs name files under examples/. They ship inside kube-noob; this writes them "
        "where a command line can name them. Example: kube-noob examples copy examples",
    )
    exs_sub = exs.add_subparsers(dest="examples_cmd", required=True)
    _patch(exs_sub, common)  # `examples list --format json` takes the common options after the subcommand too
    exs_sub.add_parser("list", help="Name each bundled example and what it is for")
    exs_copy = exs_sub.add_parser("copy", help="Write the bundled examples into DIR (created if missing)")
    exs_copy.add_argument("dir", metavar="DIR", help="where to write them, e.g. examples")
    exs_copy.add_argument(
        "--force", action="store_true", help="replace files that already exist (never symbolic links)"
    )
    _one_file_each(p)
    if not every_command:
        # Only the listing is shortened: every command still parses, completes and prints its own --help.
        listed = {c.dest: c for c in sub._choices_actions}
        sub._choices_actions = [listed[name] for name in FIRST_COMMANDS]
    return p


def _settings(a: argparse.Namespace) -> Settings:
    overrides: dict[str, Any] = {}
    if a.web_enabled:
        overrides["webEnabled"] = True
    if a.cluster_enabled:
        overrides["cluster"] = {"enabled": True}
    return load_settings(a.config, overrides)


class _VisibleStream:
    """stdout or stderr, with every TEXT write passed through ``sanitize.visible_lines`` (G279).

    The boundary kube-noob's own text writers share: the text view, ``--compact``, GitHub workflow commands and
    every error message. A name from a manifest or a cluster can no longer move the cursor, write the clipboard
    (OSC 52), hide a link (OSC 8), reorder a line with a bidi override, or crash the print with a lone surrogate;
    a hidden character inside a name is shown as ``<U+200B>``. Documents do not go through it: ``_emit`` (JSON,
    YAML), the manifests ``fix`` and ``generate`` print, ``policy generate`` and ``--format sarif`` write to
    ``_raw_stdout()``, because their encoders already escape what would not print and the bytes must equal what
    ``-o`` writes. Argument parsing (help, usage, argparse's colour) happens before the boundary is in place, and
    the long-running servers (``serve``, ``mcp``, ``admission serve``, ``watch``) are not wrapped at all: their
    logs are uvicorn's and the MCP transport writes to ``.buffer``. Output with none of these characters is
    unchanged.

    It also keeps every line from being read as a GitHub Actions workflow command (``sanitize.CommandGuard``:
    ``##[`` anywhere becomes ``## [``, a line-leading ``::`` becomes ``: :``), always, because a log is replayed.
    The one deliberate exception is :meth:`workflow_command`, which ``gate --github-annotations`` uses for the
    annotations it builds and escapes itself."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self._guard = sanitize.CommandGuard()

    def write(self, text: str) -> int:
        self._inner.write(self._guard.feed(sanitize.visible_lines(text, mark=True)))
        return len(text)

    def workflow_command(self, line: str) -> None:
        """One workflow command kube-noob wrote on purpose, on a line of its own, past the guard (not past
        ``visible_lines``)."""
        held = self._guard.flush()
        if held:
            self._inner.write(held)
        if not self._guard.at_line_start:
            self._inner.write("\n")
        self._inner.write(sanitize.visible_lines(line, mark=True) + "\n")
        self._guard.reset()

    def writelines(self, lines: Any) -> None:
        for line in lines:
            self.write(line)

    def flush(self) -> None:
        held = self._guard.flush()  # a line-leading colon held back until the next character was known
        if held:
            self._inner.write(held)
        self._inner.flush()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


#: Servers whose stdout is a protocol stream or a server log, not an answer: their streams are left alone, and
#: each message is made safe where it is built. `watch` prints text views, so it is wrapped (G279, third review).
_UNWRAPPED = {("serve",), ("portal",), ("mcp",), ("admission", "serve")}


def _is_server(a: argparse.Namespace) -> bool:
    return (a.cmd,) in _UNWRAPPED or (a.cmd, getattr(a, "admission_cmd", None)) in _UNWRAPPED


def _input_limit(a: argparse.Namespace) -> contextlib.AbstractContextManager[None]:
    """How much manifest text this command may read. A server's input arrives in requests, and a request keeps
    the request's cap. Every other command reads files that are already on this machine, so the megabyte that
    guards a request body does not apply to it: one run reads `limits.MAX_LOCAL_BYTES` (G447)."""
    return limits.request() if _is_server(a) else limits.local_files()


def _unexpected(exc: BaseException) -> int:
    """An error kube-noob did not anticipate: one cleaned line on stderr and exit 4 (a kube-noob error, AGENTS.md),
    never a raw traceback a pipeline reads as exit 1 (G279, third review). The traceback is printed only with
    KUBE_NOOB_DEBUG set, and through the same boundary."""
    import traceback

    if os.environ.get("KUBE_NOOB_DEBUG"):
        print("".join(traceback.format_exception(exc)), end="", file=sys.stderr)
    msg = sanitize.one_line(sanitize.yaml_problem(exc) if isinstance(exc, yaml.YAMLError) else str(exc))[:500]
    print(
        _error_line(
            f"error: unexpected {type(exc).__name__}: {msg} (a bug in kube-noob; set KUBE_NOOB_DEBUG=1 for the "
            "traceback)"
        ),
        file=sys.stderr,
    )
    return 4


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    given = sys.argv[1:] if argv is None else argv
    try:
        a = parser.parse_args(argv)  # before the boundary: help and usage are kube-noob's own text, colour and all
    except SystemExit:
        if any(given[i : i + 2] in (["hook", "before"], ["hook", "after"]) for i in range(len(given))):
            return 0  # an agent takes argparse's 2 for "block this command", which these two never do
        raise
    if a.cmd == "hook" and getattr(a, "hook_cmd", None) in {"claude-code", "codex"}:
        # Before the configuration is read and outside the error handling below: the hook answers in the agent's
        # protocol, where 2 blocks and every other non-zero code lets the command through. A configuration error
        # mapped to 4 here would have been a pass.
        try:
            from kube_noob import hook

            options = hook.Options(platform=a.platform, version=a.pversion, fail_on=a.fail_on, agent=a.hook_cmd)
            return hook.main(options=options)
        except BaseException:  # noqa: BLE001 - any failure here is a blocked command, never exit 1 (a pass)
            with contextlib.suppress(Exception):  # stderr may be closed, which makes it None
                sys.stderr.write("kube-noob hook failed; the command is blocked.\n")
            return 2
    if a.cmd == "hook" and getattr(a, "hook_cmd", None) in {"before", "after"}:
        return _hook_proof(a)
    if _is_server(a):
        try:
            return _main(a)
        except Exception as exc:  # noqa: BLE001 -- the outermost entry point: see _unexpected
            out, err = sys.stdout, sys.stderr
            sys.stdout, sys.stderr = _VisibleStream(out), _VisibleStream(err)
            try:
                return _unexpected(exc)
            finally:
                sys.stderr.flush()
                sys.stdout, sys.stderr = out, err
    out, err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = _VisibleStream(out), _VisibleStream(err)
    try:
        try:
            rc = _main(a)
        except Exception as exc:  # noqa: BLE001 -- the outermost entry point: see _unexpected
            rc = _unexpected(exc)
        try:
            sys.stdout.flush()  # writes a colon held back at the start of a line, and whatever is buffered
        except BrokenPipeError:
            return _pipe_closed()  # the reader left: exit 141, never the code of a truncated answer (G279)
        with contextlib.suppress(OSError, ValueError):
            sys.stderr.flush()
        return rc
    finally:
        sys.stdout, sys.stderr = out, err


def _global_defaults(a: argparse.Namespace) -> None:
    for key, value in GLOBAL_DEFAULTS.items():
        if not hasattr(a, key):
            setattr(a, key, value)


def _main(a: argparse.Namespace) -> int:
    _global_defaults(a)
    if (
        a.format == "sarif"
        and a.cmd != "audit"
        and (a.cmd, getattr(a, "posture_cmd", None)) not in {("posture", "contain"), ("posture", "netpol")}
    ):
        # `--format` is shared by every command, so argparse accepts this. Printing YAML under the name would hand
        # a caller a file called .sarif that is not SARIF; the gate writes its own with `gate --sarif PATH`. The
        # containment verdict has its own SARIF (G518); no other posture command does.
        sub = getattr(a, f"{a.cmd}_cmd", None)
        command = f"{a.cmd} {sub}" if isinstance(sub, str) and sub else a.cmd
        print(
            f"error: --format sarif is for `kube-noob audit`, `kube-noob posture contain` and `kube-noob posture "
            f"netpol`; `{command}` has no "
            "findings to put in a SARIF document (the gate writes one with `kube-noob gate --sarif PATH`)",
            file=sys.stderr,
        )
        return 2
    if a.format == "mermaid" and (a.cmd, getattr(a, "posture_cmd", None)) != ("posture", "reach"):
        sub = getattr(a, f"{a.cmd}_cmd", None)
        command = f"{a.cmd} {sub}" if isinstance(sub, str) and sub else a.cmd
        print(
            f"error: --format mermaid is for `kube-noob posture reach`; `{command}` has no graph to draw",
            file=sys.stderr,
        )
        return 2
    if a.format == "html" and (a.cmd, getattr(a, f"{a.cmd}_cmd", None)) not in {
        ("learn", "mechanism"),
        ("posture", "contain"),
    }:
        # The same refusal as `mermaid`, for the same reason: falling through would print YAML under the name, and
        # a caller who redirected it would hold a file called .html that is not a page (G402).
        sub = getattr(a, f"{a.cmd}_cmd", None)
        command = f"{a.cmd} {sub}" if isinstance(sub, str) and sub else a.cmd
        print(
            f"error: --format html is for `kube-noob learn mechanism` and `kube-noob posture contain`; `{command}` "
            "has no page of its own "
            "(the gate and posture reports write a page with their own `--html PATH`)",
            file=sys.stderr,
        )
        return 2
    if a.format == "sarif" and getattr(a, "oscal", False):
        print("error: --oscal and --format sarif each replace the report; ask for one document", file=sys.stderr)
        return 2
    try:
        s = _settings(a)
        if _for_model():
            from kube_noob.knowledge_status import line as knowledge_line

            _MODEL_KNOWLEDGE["line"] = knowledge_line(s.data_dir)
        with _input_limit(a):
            return _dispatch(a, s)
    except _UnreadInput as exc:
        _refuse_unread_input(exc)
        return 5
    except ClarificationNeeded as exc:
        _emit({"status": "needs-clarification", "questions": exc.questions}, "yaml" if a.format == "text" else a.format)
        return 3
    except (ConfigError, FileNotFoundError) as exc:
        print(_error_line(f"error: {exc}"), file=sys.stderr)
        return 2
    except (KubeNoobError, KeyError, ValueError) as exc:
        # All three are exit 4. A KubeNoobError, and pydantic's ValidationError for an argument a model refused, is a
        # deliberate refusal. A bare KeyError or ValueError can be either a refusal or a bug, and the CLI cannot tell
        # which; under KUBE_NOOB_DEBUG they are left to `_unexpected`, which prints the traceback through the output
        # boundary, so a test or a fuzz can tell the two apart by it (G276, G279).
        if not isinstance(exc, KubeNoobError) and not _is_validation_error(exc) and _debug():
            raise
        msg = exc.args[0] if isinstance(exc, KeyError) and exc.args else exc
        if _is_validation_error(exc):
            # pydantic's own text is four lines, quotes the value it refused and links to its documentation.
            msg = refused_arguments(exc)
        print(_error_line(f"error: {msg}"), file=sys.stderr)
        return 4
    except KeyboardInterrupt:
        # Ctrl-C: whatever was half-written has been rolled back by the code that wrote it (examples copy); one line
        # and the shell's own code for an interrupt, never a traceback.
        print("interrupted", file=sys.stderr)
        return 130
    except BrokenPipeError:
        return _pipe_closed()


def _pipe_closed() -> int:
    """`kube-noob ... | head`: the reader went away; exit quietly with 141, like other CLI tools. What is still
    buffered goes to /dev/null, so the interpreter's own flush at exit cannot raise again."""
    devnull = os.open(os.devnull, os.O_WRONLY)
    os.dup2(devnull, sys.stdout.fileno())
    return 141


def _dispatch(a: argparse.Namespace, s: Settings) -> int:
    from kube_noob import toolkit as tk
    from kube_noob.signals import alertmanager

    kit = tk.Toolkit(s)
    fmt = "yaml" if a.format == "text" else a.format
    platform = getattr(a, "platform", None) or s.default_platform
    if getattr(a, "pversion", None) is not None and _takes_ocp_version(a):
        a.pversion = _version_flag(a.pversion)

    if a.cmd == "completion":
        print(completion.script(a.shell, build_parser()), end="")
        return 0
    if a.cmd in {"audit", "validate", "redteam", "fix"}:
        # Before the input is read: a path that cannot hold a receipt is a usage error, and finding it out after a
        # twenty-second audit is finding it out too late.
        receipt_target = _receipt_target(a)
        started = time.monotonic()
        text, unreadable, sources = _manifest_sources(a)
        if unreadable and not getattr(a, "skip_unreadable", False):
            _refuse_unreadable(unreadable)
            return 5
        # Every command of this family, `fix` included: it was the one left out, so `fix -f values.yaml` printed
        # the file back with `score: 90.0` and `fix` on a comment scored 100.0 at exit 0 (G443).
        from kube_noob.audit.engine import refuse_if_not_manifests

        refuse_if_not_manifests(text)
        if a.cmd == "audit":
            from kube_noob.audit.exceptions import ExceptionsError

            exceptions = _read(a.exceptions) if a.exceptions else None
            try:
                rep = kit.audit(
                    tk.AuditIn(
                        manifests=text,
                        platform=platform,
                        version=a.pversion,
                        min_severity=a.min_severity,
                        exceptions=exceptions,
                        partial_bundle=_partial_input(a),
                        cni=a.cni,
                    )
                )
            except ExceptionsError as exc:
                raise ConfigError(f"{a.exceptions}: {exc}") from exc
            # Reaching here with a file unread means `--skip-unreadable` was passed (the refusal above returned 5
            # otherwise), and the row says so, as the gate's does: a reader of the report -- the OSCAL emitter
            # among them -- can then tell a file the caller accepted from one nobody decided about (G343).
            from kube_noob.audit.model import SKIP_UNREADABLE

            rep["unreadable"] = [{**u, "acceptedBy": SKIP_UNREADABLE} for u in unreadable]
            # Before anything is printed or emitted, and before OSCAL and the compact form are built from it:
            # they all carry the line numbers (G251).
            _locate(rep, sources)
            if a.oscal:
                from kube_noob.oscal import assessment_results, check_import_ap

                # The flag REPLACES the report: a caller asking for OSCAL wants a document it can hand to a
                # tool, not a document with a human report printed above it. The exit code is unchanged, so a
                # gate reads the same verdict with the flag as without.
                check_import_ap(a.oscal_import_ap)
                _emit(assessment_results(rep, import_ap=a.oscal_import_ap), "json" if a.format == "text" else fmt)
                # The document names the skipped files in its remarks, and the operator still gets the notice
                # on stderr: a partial audit must not look clean on either channel.
                for b in unreadable:
                    print(f"not read: {b['path']} ({b['why']})", file=sys.stderr)
            elif a.format == "sarif":
                from kube_noob.gate import sarif_of_audit

                # The document carries what was not read and not evaluated as notifications, and the operator
                # still gets the notice on stderr: a partial audit must not look clean on either channel.
                doc = sarif_of_audit(
                    rep,
                    fail_on=a.fail_on,
                    source=a.file,
                    files=[p for p, _ in sources] if sources else (["-"] if a.file == "-" else [a.file]),
                    exceptions_file=a.exceptions if a.exceptions and a.exceptions != "-" else None,
                )
                _write_document(json_document(doc, indent=2) + "\n")  # ASCII, escaped
                for b in unreadable:
                    print(f"not read: {b['path']} ({b['why']})", file=sys.stderr)
            elif a.format == "text":
                _print_report(rep)
                _print_exceptions(rep)
                for step in audit_next_steps(rep, a.file, receipt_module.audit_exit_code(rep, a.fail_on)):
                    print(step)
                for b in unreadable:
                    print(f"not read: {b['path']} ({b['why']})", file=sys.stderr)
            elif a.compact:
                from kube_noob.audit.compact import compact_report

                # Compact the emitted copy only. The exit code below is computed from `rep`, where every finding
                # still carries its severity -- a gate must read the same verdict whether or not this flag is on.
                _emit(compact_report(rep), fmt)
            else:
                _emit(rep, fmt)
            # ONE place for the arithmetic (`receipt.audit_exit_code`): what is returned here is what the receipt
            # records and what a replay recomputes. It reads `summary.verdict`, which `Report.undetermined()`
            # decided -- an undetermined report is exit 1, never 0, whatever --fail-on says (G281 R1; G272,
            # seventh review; G359).
            rc = receipt_module.audit_exit_code(rep, a.fail_on)
            if receipt_target is not None:
                _write_audit_receipt(a, s, receipt_target, rep, text, sources, unreadable, rc, started)
                _receipt_written(receipt_target)
            return rc
        if a.cmd == "validate":
            rep = kit.validate(tk.ManifestsIn(manifests=text, platform=platform, version=a.pversion))
            _locate(rep, sources)
            _print_report(rep) if a.format == "text" else _emit(rep, fmt)
            # The same predicate `audit` uses eleven lines above, and for the same reason: this command wrote
            # `summary.verdict: undetermined` into the report it had just printed and then derived its exit code
            # from the severity counts alone, which are 0 when the only thing wrong is that an object was not
            # read. Measured on a hardened Pod beside an `rbac.k8s.io/v1 ClusterRoleBinding`: `validate` printed
            # `verdict: undetermined`, `verdictReason: "1 ClusterRoleBinding not audited ..."` and exited 0,
            # where `audit` on the same directory exited 1. Two sources of truth for one question in adjacent
            # branches of one `if` -- class 9, and class 25: the arithmetic was moved to one place and this
            # caller kept its copy (G370).
            if receipt_module.audit_undetermined(rep):
                return 1
            return 1 if rep["summary"]["counts"]["high"] + rep["summary"]["counts"]["critical"] else 0
        if a.cmd == "redteam":
            _emit(kit.red_team(tk.ManifestsIn(manifests=text, platform=platform, version=a.pversion)), fmt)
            return 0
        from kube_noob.audit.fixer import FixRefused

        try:
            res = kit.fix(
                tk.FixIn(
                    manifests=text,
                    platform=platform,
                    version=a.pversion,
                    harden=not a.no_harden,
                    partial_bundle=_partial_input(a),
                )
            )
        except FixRefused as exc:
            # Nothing written and nothing printed as output: a file the API server refuses (a key twice) is not
            # one to rewrite last-wins, and a wrapper that merged or lost an `items` occurrence is not one to
            # write back as if it had been read whole (G272, seventh review).
            print(f"error: {exc}", file=sys.stderr)
            # Refused input is 4, not 1: 1 means findings at or above `--fail-on`, and a caller that reads 1 as
            # "the manifest has problems" was told a false thing about a file nothing could read (G382).
            return 4
        if len(sources) > 1:
            # One stream out of several files in, and the file boundaries are gone: a caller who redirected
            # this over their directory would have one file where they had five. Said on stderr, where the
            # summary already goes, rather than refused -- the output is still correct YAML (G251).
            print(
                f"note: {len(sources)} files were read and one stream was written, so the file boundaries are "
                f"not preserved ({', '.join(p for p, _ in sources[:3])}"
                f"{' and more' if len(sources) > 3 else ''}). Run `fix` per file to keep them.",
                file=sys.stderr,
            )
        log = {"changes": res["changes"], "manualFollowUps": res["manualFollowUps"], "after": res["after"]}
        # The third command to re-derive a verdict the report it had just printed already carried, and the one
        # that writes a file for a pipeline to apply. `fix` ended both its branches with an unconditional
        # `return 0` while `after` said `verdict: undetermined` with `1 Rollout not audited`, and while
        # `after.maxSeverity` was `critical` with `privileged: true` still in the bytes it wrote. `audit` on the
        # very file `fix` wrote exits 1 in both cases. `audit_undetermined` reads `summary.verdict` and nothing
        # else, so the summary `kit.fix` already returns is the report it wants -- the same predicate the
        # `validate` branch above calls, not a second copy of the arithmetic (G370, G382; classes 9, 13, 21, 25).
        after = res["after"]
        fix_exit = 1 if receipt_module.audit_undetermined({"summary": after}) else 0
        if not fix_exit:
            counts = after.get("counts") or {}
            fix_exit = 1 if (counts.get("high") or 0) + (counts.get("critical") or 0) else 0
        if a.output:
            Path(a.output).write_text(res["manifests"], encoding="utf-8")
            if a.format == "json":
                # The YAML went to the file, so stdout is free for the document `--format json` asked for: the change
                # log as JSON, where it used to go to stderr as YAML and leave stdout empty (G276).
                _emit({"output": a.output, **log}, "json")
                return fix_exit
        else:  # the document itself, byte for byte what -o writes (its dumper keeps it terminal-safe)
            _write_document(res["manifests"])
        # The summary in the format asked for: `--format json` printed YAML before (G272, seventh review). G276
        # already sends it to stdout as JSON when `--output` freed stdout; this is the other branch of that same
        # decision, where the document went to stdout and the log goes to stderr.
        print(
            json.dumps(log, indent=2, default=str) if fmt == "json" else yaml.safe_dump(log, sort_keys=False),
            file=sys.stderr,
        )
        return fix_exit

    if a.cmd == "protocol":
        bp = _blueprint_file(a.blueprint) if a.blueprint else None
        out = kit.run_protocol(
            tk.ProtocolIn(
                request=a.request,
                manifests=_read(a.file) if a.file else None,
                blueprint=bp,
                platform=getattr(a, "platform", None),
                version=a.pversion,
                apply_fixes=not a.no_fix,
            )
        )
        if a.format == "text" and out.get("status") in {"ready", "blocked"}:
            brief = out["auditValidationBrief"]
            print("## Audit & Validation Brief")
            print(yaml.safe_dump(brief, sort_keys=False), end="")
            print("\n## Production Manifest")
            print(out["productionManifest"], end="")
            print("\n## Red Team Findings & Safeguards")
            print(yaml.safe_dump(out["redTeamFindingsAndSafeguards"], sort_keys=False), end="")
            print("\n## Validate in the cluster")
            print("\n".join(out["validationCommands"]))
        else:
            _emit(out, fmt)
        # `undetermined` is evidence incomplete (5), not a pass: the default here was 0, so the one status that
        # withholds the verdict exited the way `ready` does. A status this table does not know is an internal
        # error (4) for the same reason -- an unrecognised word must not read as a pass (G339).
        return {"ready": 0, "blocked": 1, "needs-clarification": 3, "undetermined": 5}.get(out["status"], 4)

    if a.cmd in {"generate", "helm-chart"}:
        from kube_noob.generate.blueprint import Blueprint

        bp_model = Blueprint.model_validate(_blueprint_from_args(a))
        if a.cmd == "generate":
            out = kit.generate(tk.BlueprintIn(blueprint=bp_model))
            if out["status"] != "ok":
                _emit(out, fmt)
                return 3
            report = {k: out[k] for k in ("assumptions", "prerequisites", "audit")}
            if a.output:
                Path(a.output).write_text(out["manifests"], encoding="utf-8")
                if a.format == "json":
                    # As for `fix -o`: the manifests are in the file, the report is the JSON document (G276).
                    _emit({"output": a.output, **report}, "json")
                    return 0
            else:
                _write_document(out["manifests"])
            print(yaml.safe_dump(report, sort_keys=False), file=sys.stderr)
            return 0
        from kube_noob.generate.helm import generate_chart

        info = generate_chart(bp_model, a.output or ".")
        _emit({k: v for k, v in info.items() if k != "renderedManifests"}, fmt)
        return 0

    if a.cmd == "helm-audit":
        from kube_noob.generate.helm_render import audit_chart

        chart_report, lint = audit_chart(a.chart, a.platform, a.pversion, a.values, a.namespace)
        d = chart_report.as_dict()
        d["chartLint"] = lint
        if a.format == "text":
            _print_report(d)
            for issue in lint:
                print(f"[CHART] {issue}")
        else:
            # The lint issues are already in the document as `chartLint`. Printing them after it as well made the
            # JSON output two things, and no JSON parser reads that (G276).
            _emit(d, fmt)
        # The one place the arithmetic lives (`receipt.audit_exit_code`), as `audit` and the MCP verifier use it.
        # This branch derived the code from `max_severity()` alone, so a chart whose verdict is `undetermined`
        # exited 0 while `audit` on the same objects exits 1 -- G370's own class 25, in a fourth caller that kept
        # its copy of the arithmetic. `helm-audit` has no `--fail-on`, so its threshold is `high`, as before
        # (G384).
        return receipt_module.audit_exit_code(d, "high")

    if a.cmd == "withdrawn":
        return _withdrawn(a, fmt)

    if a.cmd == "insight":
        from kube_noob import insight as insight_mod

        if a.text and a.file is not None:
            raise ConfigError("pass the text or -f, not both")
        if a.file not in (None, "-") and Path(a.file).is_file():
            data = Path(a.file).read_bytes()[: insight_mod.MAX_TEXT]
            kinds = insight_mod.recognise_bytes(data)
            if [k.kind for k in kinds] == ["packet-capture"]:
                pcap: dict[str, Any] = {
                    "kinds": [k.as_dict() for k in kinds],
                    "ran": [],
                    "findings": [],
                    "skipped": [{"kind": "packet-capture", "why": insight_mod.PENDING["packet-capture"]}],
                }
                _emit(pcap, fmt) if a.format != "text" else _print_insight(pcap)
                return 0
            text = data.decode("utf-8", errors="replace")
        else:
            text = "\n".join(a.text) if a.text else _read_text_or_file(a.file if a.file is not None else "-", "insight")
        if len(text.strip()) < 3:
            raise ConfigError("nothing to read: pass the text in quotes, a file with -f, or pipe it in")
        found = kit.insight(tk.InsightIn(text=text[-tk.MAX_DIAGNOSE_TEXT :], platform=a.platform, version=a.pversion))
        if cut := _input_cut(len(text), tk.MAX_DIAGNOSE_TEXT):
            found["inputTruncated"] = cut
        if a.format == "text":
            _print_insight(found)
        else:
            _emit(found, fmt)
        return 0
    if a.cmd == "diagnose":
        if a.text and a.file is not None:
            raise ConfigError("pass the text or -f, not both")
        text = "\n".join(a.text) if a.text else _read_text_or_file(a.file if a.file is not None else "-")
        if len(text.strip()) < 3:
            raise ConfigError("nothing to diagnose: pass the error text in quotes, a file with -f, or pipe it in")
        cut = None
        if len(text) > tk.MAX_DIAGNOSE_TEXT:  # a long Alertmanager payload keeps every alert's labels and summary
            compacted = alertmanager.compact(text)
            cut = None if compacted else _input_cut(len(text), tk.MAX_DIAGNOSE_TEXT)
            text = compacted or text[-tk.MAX_DIAGNOSE_TEXT :]
        result = kit.diagnose(
            tk.DiagnoseIn(text=text, platform=getattr(a, "platform", None), version=getattr(a, "pversion", None))
        )
        if cut:
            result["inputTruncated"] = cut
        if a.format == "text":  # the family's default, as for policy explain, known-issues and insight (G277)
            from kube_noob.debug.diagnose import render_text as diagnose_text

            _tprint(diagnose_text(result))
        else:
            _emit(result, fmt)
        return 0

    if a.cmd == "known-issues":
        if a.text and a.file is not None:
            raise ConfigError("pass the text or -f, not both")
        text = (
            "\n".join(a.text) if a.text else _read_text_or_file(a.file if a.file is not None else "-", "known-issues")
        )
        if len(text.strip()) < 3:
            raise ConfigError("nothing to match: pass the error text in quotes, a file with -f, or pipe it in")
        total = len(text)
        out = kit.known_issues(
            tk.KnownIssuesIn(text=text[-tk.MAX_DIAGNOSE_TEXT :], platform=a.platform, version=a.pversion, limit=a.limit)
        )
        if total > tk.MAX_DIAGNOSE_TEXT and out.get("inputTruncated"):
            from kube_noob.known_issues import truncation

            out["inputTruncated"] = truncation(total)
        if a.format == "text":
            _print_known_issues(out)
        else:
            _emit(out, fmt)
        return 0

    if a.cmd == "ksi":
        # Delegated to the toolkit rather than audited here. Two implementations of one view is what N14 was:
        # this command and the `fedramp_ksi` tool each audited the bundle their own way, so the same files gave
        # two sets of numbers -- and the fix for one would not have been the fix for the other (G246). What the
        # command still owns is its input pipeline: `--skip-unreadable`, and an unreadable file that must exit 5
        # and be named rather than dropped.
        from pydantic import ValidationError

        from kube_noob.audit.exceptions import ExceptionsError

        manifests: str | None = None
        not_read: list[dict[str, str]] = []
        if a.file:
            manifests, not_read = _manifest_input(a)
            if not_read and not a.skip_unreadable:
                _refuse_unreadable(not_read)
                return 5
        try:
            out = kit.fedramp_ksi(
                tk.KsiIn(
                    manifests=manifests,
                    platform=a.platform or s.default_platform,
                    version=a.pversion,
                    cni=a.cni,
                    partial_bundle=_partial_input(a) if a.file else False,
                    indicator=a.indicator,
                    control=a.control,
                    evidenced_only=a.evidenced_only,
                    exceptions=_read(a.exceptions) if a.exceptions else None,
                    min_severity=a.min_severity,
                )
            )
        except ExceptionsError as exc:
            raise ConfigError(f"{a.exceptions}: {exc}") from exc
        except ValidationError as exc:
            # An over-long --indicator or --version used to escape as a raw pydantic error and exit 4, where
            # the same flag with an unknown value exits 2 with a sentence. One front door, one exit code for a
            # bad flag (G249).
            detail = "; ".join(str(e["msg"]).removeprefix("Value error, ") for e in exc.errors())
            raise ConfigError(detail or str(exc)) from exc
        if not_read:
            out["unreadable"] = not_read
        _write_html(a.html, out)
        if a.format == "text":
            _tprint(_ksi_markdown(out, audited=bool(a.file)))
            _print_exceptions(out)
        else:
            _emit(out, fmt)
        # The exception gate decides the exit code here as it does for `audit`: the page already printed
        # "gate: failed" for an expired or refused entry, and saying so while exiting 0 is two answers (G249).
        gate = (out.get("exceptions") or {}).get("gate")
        if out.get("verdict") == "undetermined":
            return 1  # the audit this page projects is undetermined: never 0 (review 5, item 3)
        return 0 if gate is not False else 1

    if a.cmd == "upgrade-risks":
        from pydantic import ValidationError

        try:
            req = tk.UpgradeRisksIn(current=a.from_version, target=a.to_version, arch=a.arch)
        except ValidationError as exc:
            flags = {"current": "--from", "target": "--to", "arch": "--arch"}
            reasons = []
            for e in exc.errors():
                where = ", ".join(flags.get(str(x), str(x)) for x in e["loc"])
                msg = str(e["msg"]).removeprefix("Value error, ")
                reasons.append(f"{where}: {msg}" if where else msg)
            raise ConfigError("; ".join(reasons)) from exc
        out = kit.upgrade_risks(req)
        if a.format == "text":
            _print_upgrade_risks(out)
        else:
            _emit(out, fmt)
        # A target the snapshot does not cover was not looked up: that is incomplete evidence (5), never the 0 of
        # "no risk declared" (G527). Covered with no risk stays 0.
        return 5 if out.get("covered") is False else 0

    if a.cmd == "collect":
        from kube_noob import collect

        pl = collect.plan(
            a.platform,
            namespaces=a.namespaces,
            since=a.since,
            out=a.out,
            cluster=a.cluster_name,
            cluster_id=a.cluster_id,
            workspace=a.workspace,
            project=a.project,
            max_objects=a.max_objects,
        )
        if a.format == "text":
            _write_document(collect.render_text(pl))
        else:
            _emit(pl, fmt)
        return 0

    if a.cmd == "signals":
        if a.text and a.file is not None:
            raise ConfigError("pass the text or -f, not both")
        text = "\n".join(a.text) if a.text else _read_text_or_file(a.file if a.file is not None else "-", "signals")
        if len(text) > tk.MAX_SIGNAL_TEXT:
            text = alertmanager.compact(text) or text[-tk.MAX_SIGNAL_TEXT :]
        out = kit.extract_signals(tk.SignalsIn(text=text))
        if a.format == "text":
            for x in out["signals"]:
                detail = f"  {x['detail']}" if x.get("detail") else ""
                _tprint(f"{x['kind']:15} {x['name']}{detail}")
            for x in out["implied"]:
                _tprint(f"{x['kind']:15} {x['name']}  implied by '{x['detail']}'")
            if out["playbooks"]:
                _tprint(f"playbooks: {', '.join(out['playbooks'])}")
            if not out["signals"] and not out["implied"]:
                print("no signals found")
        else:
            _emit(out, fmt)
        return 0

    if a.cmd == "ticket":
        out = kit.ticket(tk.TicketIn(key=a.key, version=a.pversion))
        if a.format != "text":
            _emit(out, fmt)
        elif not out.get("found"):
            _tprint(out["note"])
        else:
            _tprint(f"{out['id']}  {out['summary']}")
            resolution = out["resolution"] or "Unresolved"
            _tprint(f"  {out['type']} | {out['jiraStatus']} | {resolution} | updated {out['updated'] or 'unknown'}")
            _tprint(f"  {out['status']}")
            _print_ticket_lines(out)
            for link in out.get("related") or []:
                _tprint(f"  {link['relation']} {link['key']}")
            _tprint(f"  {out['url']}  ({out['source']})")
        return 0 if out.get("found") else 1

    if a.cmd == "policy":
        return _policy(a, s, kit, fmt)

    if a.cmd == "posture":
        return _posture(a, s, fmt)
    if a.cmd == "operators":
        return _operators_cmd(a, s, fmt)
    if a.cmd == "receipt":
        return _receipt_cmd(a, s, fmt)
    if a.cmd == "compliance":
        return _compliance_cmd(a, fmt)
    if a.cmd == "credentials":
        return _credentials(a, fmt)
    if a.cmd == "findings":
        return _findings(a, fmt)
    if a.cmd == "exceptions":
        return _exceptions_cmd(a, fmt)
    if a.cmd == "rhacs":
        return _rhacs_cmd(a, s, fmt)
    if a.cmd == "vuln":
        return _vuln_cmd(a, s, fmt)
    if a.cmd == "code":
        return _code_cmd(a, s, fmt)
    if a.cmd == "must-gather":
        from kube_noob.mustgather import analyse, ingest
        from kube_noob.mustgather import report as mg_report

        try:
            bundle = ingest.open_bundle(Path(a.path))
        except ingest.MustGatherError as exc:
            raise ConfigError(str(exc)) from exc
        if a.case_draft and not a.report:
            raise ConfigError("--case-draft needs --report DIR")
        analysis = analyse.analyse(bundle)
        rep = mg_report.build(
            bundle, analysis, data_dir=s.data_dir, memory_dirs=[Path(m) for m in s.memory.paths] or None
        )
        written = []
        if a.report:
            try:
                written = mg_report.write(rep, Path(a.report), draft=a.case_draft)
            except (OSError, ValueError) as exc:
                raise ConfigError(f"--report {a.report}: {exc}") from exc
        from kube_noob import operator_issues, operators
        from kube_noob.mustgather import operators as mg_operators

        olm = mg_operators.collect(bundle)
        inventory = operators.inventory(olm)
        op_issues = operator_issues.for_must_gather(olm, rep["cluster"], data_dir=s.data_dir)
        if a.format == "text":
            text = ingest.render_text(bundle) + "\n" + analyse.render_text(analysis)
            for m in rep["knownIssues"]:
                text += "\n" + _known_issue_line(m)
            if rep["knownIssuesVerdict"] == "not-determined":
                text += f"\nknown issues: not determined: {rep['knownIssuesNote']}"
            from kube_noob.known_issues import coverage_line

            if ki_line := coverage_line(rep.get("knownIssuesCoverage"), listed=bool(rep["knownIssues"])):
                text += f"\n{ki_line}"
            for m in rep["memory"]:
                text += f"\nteam memory [mem:{m['id']}]: {m.get('symptom', '')}"[:300]
            for path in written:
                text += f"\nwrote {path}"
            _tprint(text + "\n" + operators.render_text(inventory) + "\n" + operator_issues.render_text(op_issues))
        else:
            _emit({**bundle.as_dict(), **rep, "operatorInventory": inventory, "operatorKnownIssues": op_issues}, fmt)
        if analyse.failing(analysis, a.fail_on):
            return 1
        # A gate that passes on evidence nobody could read is a false all-clear, and exit 0 cannot say which one it
        # was. 5 rather than 2: 1 is findings at or above --fail-on, and 2, 3 and 4 already mean a config or missing
        # file, a clarification, and a refused input. 5 means the run itself is not trustworthy enough to act on.
        if getattr(a, "require_complete", False) and not analysis.completeness()["complete"]:
            c = analysis.completeness()
            conflicting = c.get("conflictingObjects", 0)
            print(
                f"refusing a clean verdict: {c['analysersRead']} of {c['analysersExpected']} analysers had data and "
                f"{c['unreadableFiles']} file(s) could not be read"
                + (f", and {conflicting} object(s) were collected twice in conflict" if conflicting else ""),
                file=sys.stderr,
            )
            return 5
        return 0
    if a.cmd == "admission":
        return _admission_cmd(a, s, fmt)
    if a.cmd == "build":
        return _build_cmd(a, kit, fmt)
    if a.cmd == "gate":
        return _gate_cmd(a, s, fmt)
    if a.cmd == "watch":
        return _watch(a, s, fmt)

    if a.cmd == "incidents":
        return _incidents(a, kit, fmt)

    if a.cmd == "alerts":
        return _alerts(a, kit, fmt)

    if a.cmd == "bundle":
        from kube_noob.debug.diagnose import bundle_markdown

        kind, _, name = a.target.partition("/")
        if not name:
            raise ConfigError("target must be kind/name, e.g. deployment/orders-api")
        if not s.cluster.enabled:
            raise ConfigError("a bundle needs read-only cluster access: pass --cluster-enabled or set cluster.enabled")
        result = kit.cluster_debug(
            tk.ClusterDebugIn(
                namespace=a.namespace, kind=kind.lower(), name=name, platform=getattr(a, "platform", None)
            )
        )
        bundle_dir = Path(a.out)
        bundle_dir.mkdir(parents=True, exist_ok=True)
        (bundle_dir / "bundle.json").write_text(json_document(result, indent=2, default=str), encoding="utf-8")
        (bundle_dir / "bundle.md").write_text(
            sanitize.defuse_workflow_commands(bundle_markdown(result)), encoding="utf-8"
        )
        _emit(
            {"bundle": str(bundle_dir), "files": ["bundle.md", "bundle.json"], "diagnoses": len(result["diagnoses"])},
            fmt,
        )
        return 0

    if a.cmd == "debug":
        kind, _, name = a.target.partition("/")
        if not name:
            raise ConfigError("target must be kind/name, e.g. deployment/orders-api")
        if not s.cluster.enabled:
            raise ConfigError("live debugging needs cluster access: pass --cluster-enabled or set cluster.enabled")
        _emit(
            kit.cluster_debug(
                tk.ClusterDebugIn(
                    namespace=a.namespace, kind=kind.lower(), name=name, platform=getattr(a, "platform", None)
                )
            ),
            fmt,
        )
        return 0

    if a.cmd == "search":
        _emit(kit.search(tk.SearchIn(query=a.query, limit=a.limit, source=a.source)), fmt)
        return 0
    if a.cmd == "rules":
        _emit(kit.rules(tk.EmptyIn()), fmt)
        return 0
    if a.cmd == "explain":
        _emit(kit.explain(tk.RuleIn(rule_id=a.rule_id)), fmt)
        return 0

    if a.cmd == "learn":
        lc = a.learn_cmd
        if lc == "tracks":
            _emit(kit.tracks(tk.LearnerIn(learner=a.learner)), fmt)
        elif lc == "lesson":
            out = kit.lesson(tk.LessonIn(lesson_id=a.lesson_id, learner=a.learner))
            if a.format == "text":
                print(f"# {out['title']}\n\n{out['content']}\n")
                for c in out["citations"]:
                    print(f"- source: {c.get('title')} {c.get('url') or ''} ({c.get('license')})")
            else:
                _emit(out, fmt)
        elif lc == "exercise":
            _emit(kit.exercise(tk.ExerciseIn(exercise_id=a.exercise_id)), fmt)
        elif lc == "submit":
            res = kit.submit(tk.SubmitIn(exercise_id=a.exercise_id, answer=_read(a.file), learner=a.learner))
            _emit(res, fmt)
            return 0 if res["passed"] else 1
        elif lc == "mechanism":
            from kube_noob.learn import mechanism as _mech

            # The lookup, the audit and the walk live in `Toolkit.mechanism`, which `learn_mechanism` calls too,
            # so the command and the MCP tool cannot drift into two answers about the same path (class 9).
            try:
                walked = kit.mechanism(
                    tk.MechanismIn(
                        mechanism_id=a.mechanism_id,
                        manifests=_read(a.file),
                        platform=a.platform,
                        version=a.pversion,
                        # The command already knows: a directory is a whole namespace, one file is a fragment.
                        # `_partial_input` is the same decision `audit` makes, so the walk and the audit of the
                        # same input agree about what the absence of an object means.
                        partial_bundle=_partial_input(a),
                    )
                )
            except KeyError as exc:
                print(f"error: {exc.args[0]}", file=sys.stderr)
                return 2
            if a.format == "text":
                print(_mech.render(walked))
            elif a.format == "html":
                from kube_noob.learn import mechanism_html as _mech_html

                # A third view of the SAME dict, so it cannot reach a different answer; the lesson is passed only
                # to name the hops after a stop, which `walked` counts and does not list. Written past the text
                # boundary as a document: the page is ASCII and every value in it is already one cleaned line.
                _write_document(_mech_html.render_html(walked, _mech.lessons().get(a.mechanism_id)))
            else:
                _emit(walked, fmt)
            # The walk's own verdict decides, in one place, as everywhere else: 5 when it stopped and reached no
            # verdict about the path, 1 when it finished and a hop is broken, 0 when every observable hop holds.
            return int(walked["exitCode"])
        elif lc == "quiz":
            _emit(kit.quiz(tk.QuizIn(question_id=a.question_id, choice=a.choice, learner=a.learner)), fmt)
        elif lc == "progress":
            _emit(kit.progress(tk.LearnerIn(learner=a.learner)), fmt)
        return 0

    if a.cmd == "learning":
        return _learning(a, kit, fmt)

    if a.cmd == "memory":
        return _memory(a, s, kit, fmt)

    if a.cmd == "ask":
        from kube_noob.agent.loop import Agent

        answer_res = Agent(s).ask(a.question)
        if a.format == "text":
            print(answer_res.answer)
            for n in answer_res.notes:
                print(f"\n[note] {n}", file=sys.stderr)
            if answer_res.invalid_citations:
                print(f"\n[warning] invalid citations: {answer_res.invalid_citations}", file=sys.stderr)
        else:
            _emit(answer_res.as_dict(), fmt)
        return 0

    if a.cmd == "mcp":
        from kube_noob.server.mcp_app import build_server

        # An unknown profile is a usage error (exit 2), never a quiet fall back to all or to none: a server that
        # offered some other set of tools than the one asked for would say so nowhere in the session.
        try:
            profiles = tool_profiles.parse(a.tools)
        except tool_profiles.UnknownProfile as exc:
            raise ConfigError(str(exc)) from exc
        build_server(s, profiles=profiles).run("stdio")
        return 0

    if a.cmd == "portal":
        return _portal(a)

    if a.cmd == "serve":
        import uvicorn

        from kube_noob.server.http import http_app

        if a.host:
            s.server.host = a.host
        if a.port:
            s.server.port = a.port
        from kube_noob.sources import db_bundle
        from kube_noob.sources.jira_snapshot import seed_on_start

        try:  # a pod starts with the public kube-noob-db (docs, known issues) when its image is newer
            db_seeded = db_bundle.seed_on_start(s.data_dir)
        except (OSError, ValueError, KubeNoobError) as exc:
            print(f"kube-noob-db seed not imported: {exc}", file=sys.stderr)
        else:
            if db_seeded:
                print(
                    f"kube-noob-db imported from {db_seeded['seed']} (built {db_seeded['bundle']['builtAt']}): "
                    f"{', '.join(db_seeded['imported'])}",
                    file=sys.stderr,
                )
        try:  # a pod starts with the organisation's Jira copy instead of waiting for a first sync
            seeded = seed_on_start(s.data_dir)
        except (OSError, ValueError, KubeNoobError) as exc:
            print(f"jira seed not imported: {exc}", file=sys.stderr)
        else:
            if seeded:
                print(f"jira seed imported from {seeded['seed']}: {', '.join(seeded['imported'])}", file=sys.stderr)
        app = http_app(s, allow_unauthenticated=a.allow_unauthenticated)
        if a.watch or s.watch.enabled:
            from kube_noob.watch import start_background

            start_background(s)
        if s.jira.sync_enabled:
            from kube_noob.sources.jira import start_background as start_jira_sync

            if s.offline:
                raise ConfigError("jira.syncEnabled downloads tickets; the offline lock forbids it (unset one)")
            sync = start_jira_sync(s)
            print(
                f"jira sync: first run in {sync.first_delay:.0f} s, then every {s.jira.interval_hours} h +/- 10%",
                file=sys.stderr,
            )
        else:
            print("jira sync: off (the copy changes only when a newer seed is imported)", file=sys.stderr)
        if s.posture.report_enabled:
            if not s.cluster.enabled:
                raise ConfigError("posture.reportEnabled reads the cluster: set cluster.enabled (read-only)")
            from kube_noob.drift_schedule import start_background as start_report

            rep = start_report(s)
            print(f"posture report: first in {rep.first_delay:.0f} s, then every 24 h +/- 10%", file=sys.stderr)
        uvicorn.run(
            app,
            host=s.server.host,
            port=s.server.port,
            log_level="info",
            proxy_headers=False,
            server_header=False,
            limit_concurrency=64,  # beyond this, new requests get 503 instead of piling up in memory
            timeout_keep_alive=5,
        )
        return 0

    if a.cmd == "corpus":
        return _corpus(a, s, fmt)
    if a.cmd == "train":
        return _train(a, s, fmt)
    if a.cmd == "config":
        _emit(kit.config_status(tk.EmptyIn()), fmt)
        return 0
    if a.cmd == "selftest" and a.cases:
        from kube_noob.evals import problems

        if a.gate is not None and not 0 <= a.gate <= 1:
            raise ConfigError("--gate is a pass rate from 0 to 1, e.g. 0.9")
        try:
            loaded = problems.load(Path(a.cases))
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
        prep = problems.run_cases(s, loaded, a.gate)
        md = problems.markdown(prep)
        if a.out:
            out_dir = Path(a.out)
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "report.md").write_text(sanitize.defuse_workflow_commands(md), encoding="utf-8")
            (out_dir / "report.json").write_text(json_document(prep, indent=2, ensure_ascii=False) + "\n", "utf-8")
        if a.format == "text":
            _tprint(md.rstrip())
        else:
            _emit(prep, fmt)
        failed = any(r["status"] in {"fail", "error"} for r in prep["results"])
        if prep["gate"] is not None:
            return 0 if prep["gate"]["passed"] else 1
        return 1 if failed else 0
    if a.cmd == "selftest":
        from kube_noob.evals.selftest import run as run_selftest

        rep = run_selftest(s, a.category)
        if a.format == "text":
            print(f"kube-noob self-test: {rep['passed']}/{rep['total']} passed")
            for cat, r in rep["byCategory"].items():
                print(f"  {cat:11} {r['passed']}/{r['total']}")
            for f in rep["failures"]:
                print(f"FAIL {f['id']} ({f['kind']}): {f['detail']}")
        else:
            _emit(rep, fmt)
        return 0 if not rep["failures"] else 1
    if a.cmd == "verify":
        return _verify_cmd(a, s, fmt)
    if a.cmd == "plan":
        return _plan_cmd(a, s, fmt)
    if a.cmd == "rehearse":
        return _rehearse_cmd(a, s, fmt)
    if a.cmd == "undo":
        return _undo_cmd(a, s, fmt)
    if a.cmd == "respond":
        return _respond_cmd(a, s, fmt)
    if a.cmd == "prove":
        return _prove_cmd(a, s, fmt)
    if a.cmd == "drill":
        return _drill_cmd(a, fmt)
    if a.cmd == "agent-box":
        return _agent_box(a, fmt)
    if a.cmd == "hook":
        return _hook_unseen(a, fmt) if a.hook_cmd == "unseen" else _hook_install(a, fmt)
    if a.cmd == "decoy":
        return _decoy_cmd(a, s, fmt)
    if a.cmd == "lab":
        from kube_noob import lab

        if not a.incident:
            rows = lab.listing()
            if a.format == "text":
                _tprint(lab.list_text(rows))
            else:
                _emit({"incidents": rows}, fmt)
            return 0
        names = lab.names() if a.incident == "all" else [a.incident]
        if a.incident != "all" and a.incident not in lab.names():
            raise ConfigError(f"no incident is named {a.incident[:60]}: kube-noob lab lists them")
        with _whole_cluster("lab"):
            done = [lab.run(n) for n in names]
        if a.format == "text":
            _tprint("\n\n".join(lab.text(d) for d in done))
        else:
            _emit({"incidents": done}, fmt)
        return 0 if all(d["asExpected"] for d in done) else 1

    if a.cmd == "demo":
        from kube_noob import demo

        if a.list_demos or not a.scenario:
            if a.format == "text":
                rows = demo.listing()
                aliases = [(old, new) for d in rows for old in d.get("aliases", []) for new in [d["name"]]]
                width = max(len(n) for n in [*(d["name"] for d in rows), *(o for o, _ in aliases)])
                for d in rows:
                    print(f"{d['name']:{width}}  {d['title']}  [{d['for']}]")
                for old, new in aliases:
                    print(f"{old:{width}}  old name of `{new}`, kept so scripts and links keep working")
                print("\nRun: kube-noob demo <name>   or   kube-noob demo all")
            else:
                _emit(demo.listing(), fmt)
            return 0
        if a.keep and a.scenario == "all":
            raise ConfigError("--keep keeps one scenario's files: name one scenario, not 'all'")
        names = list(demo.SCENARIOS) if a.scenario == "all" else [a.scenario]
        for n in names:
            if demo.resolve(n) not in demo.SCENARIOS:
                raise KeyError(f"unknown demo {n!r}; choose from {', '.join(demo.SCENARIOS)} or 'all'")
            demo.run(n, s, keep=Path(a.keep) if a.keep else None)
            print()
        return 0
    if a.cmd == "examples":
        return _examples_cmd(a, fmt)
    if a.cmd == "doctor":
        from kube_noob.knowledge_status import line, status
        from kube_noob.posture import posture, render_text

        report = posture(s)
        # Why here and not in posture(): posture.py ships inside the Claude plugin, which must name no credential
        # variable for a reviewer, and this check has to name one. doctor is CLI-only, so the check lives with it.
        report["conflicts"] = (
            list(report["conflicts"]) + _model_conflicts(s.llm, "llm") + _model_conflicts(s.judge, "judge")
        )
        # posture() set this before the model conflicts existed. Leaving it alone printed `posture: OK` on the
        # first line with `CONFLICT:` on the last, and `"status": "ok"` beside a non-empty list in the JSON --
        # the exact defect this check was added to remove, one line further down the page.
        report["status"] = "conflict" if report["conflicts"] else "ok"
        from kube_noob.containment.receipt import code_digest
        from kube_noob.known_issues import corpus_digest

        identity = {"code": code_digest(), "knownIssues": corpus_digest(s.data_dir)}
        from kube_noob.blobsign import pinned_identity

        identity["releaseKey"] = pinned_identity()
        if a.format == "text":
            print(render_text(report))
            print(f"Knowledge: {line(s.data_dir)}")
            code = identity["code"] or {}
            issues = identity["knownIssues"] or {}
            release = identity["releaseKey"] or {}
            print(f"  code           {code.get('sha256', '(not computed)')} ({code.get('files', 0)} files)")
            print(
                f"  known issues   {issues['sha256']} ({issues['source']}, {issues['files']} files)"
                + (f"; {issues['note']}" if issues.get("note") else "")
            )
            print(
                f"  release key    {release.get('sha256') or '(not computed)'} "
                f"(public, {release.get('algorithm', 'ed25519')})"
            )
        else:
            _emit({**report, "knowledge": status(s.data_dir), "identity": identity}, fmt)
        return 1 if report["conflicts"] else 0
    if a.cmd == "blob":
        return _blob_cmd(a, fmt)
    raise ConfigError(f"unknown command {a.cmd}")


def _blob_cmd(a: argparse.Namespace, fmt: str) -> int:
    """Sign or verify one file. The private key never comes from the package (G591)."""
    from kube_noob import blobsign

    if a.blob_cmd == "key":
        info = blobsign.pinned_identity()
        if a.format == "text":
            if info.get("sha256"):
                print(f"release key    {info['sha256']} (public, {info['algorithm']})")
                print("private key    not in this package")
            else:
                print(f"release key    (not computed) {info.get('note', '')}")
        else:
            _emit(info, fmt)
        return 0 if info.get("sha256") else 5
    if a.blob_cmd == "sign":
        signed = blobsign.sign_blob(Path(a.path), Path(a.key), Path(a.output))
        shown = {k: v for k, v in signed.items() if k != "signature"}
        if a.format == "text":
            print(f"wrote {a.output}")
            print(f"sha256         {signed['sha256']}")
            print(f"public key     {signed['publicKey']}")
        else:
            _emit(shown, fmt)
        return 0
    if a.blob_cmd != "verify":
        raise ConfigError(f"unknown blob command {a.blob_cmd!r}")
    if a.pinned == (a.public_key is not None):
        raise ConfigError("pass --pinned or --public-key, one of them, not both and not neither")
    pem = blobsign.pinned_public_pem() if a.pinned else Path(a.public_key).read_bytes()
    result = blobsign.verify_blob(Path(a.path), Path(a.signature), pem)
    if a.format == "text":
        print(result["reason"])
        if result.get("sha256"):
            print(f"sha256         {result['sha256']}")
        if result.get("publicKey"):
            print(f"public key     {result['publicKey']}")
    else:
        _emit(result, fmt)
    return int(result["code"])


def _model_conflicts(llm: Any, what: str) -> list[str]:
    """What stops this provider answering, worked out without calling anything.

    `doctor` is what someone runs to find out whether the thing is set up, and it printed `posture: OK` with a
    provider configured, no SDK installed and no key set -- while its own help promises "exit 1 on conflicts". Both
    reasons `ask` cannot run are knowable locally: the optional dependency is absent, or the variable holding the
    key is unset. `provider: none` is not a conflict; nothing is meant to run.
    """
    if llm.provider == "none":
        return []
    out: list[str] = []
    if llm.provider == "anthropic" and importlib.util.find_spec("anthropic") is None:
        out.append(
            f"{what}.provider is 'anthropic' but the Anthropic SDK is not installed, so `kube-noob ask` cannot run. "
            "Add it with: uv tool install 'kube-noob[ask]' (a Homebrew install has no way to add the extra)."
        )
    from kube_noob.agent.providers import _PROVIDER_KEY_ENV, key_env

    name = key_env(llm)
    if name is None:
        # No key variable at all is only a conflict for a provider that has a default one. `openai-compatible`
        # points at whatever endpoint the user named -- a local vLLM, an in-cluster model -- and providers.py is
        # explicit that with no apiKeyEnv "the request carries no Authorization header at all". That is the
        # documented no-key path, and the only provider the offline lock allows; refusing it broke a working setup.
        if llm.provider in _PROVIDER_KEY_ENV:
            out.append(
                f"{what}.provider is {llm.provider!r} and no {what}.apiKeyEnv is set, so the request would carry "
                "no credential. Set it to the variable holding this endpoint's key."
            )
    elif not os.environ.get(name):
        out.append(f"{what}.provider is {llm.provider!r} but {name} is not set, so `kube-noob ask` cannot run.")
    return out


def _tprint(text: str = "") -> None:
    """Print text that may echo a manifest or a log. It goes to stdout as it is: the output boundary
    (``_VisibleStream``) cleans and marks it there, once. Cleaning it here first, without marking, removed a
    character inside a name before the boundary could show it (G279, fourth review)."""
    print(text)


def _print_denials(out: dict[str, Any]) -> None:
    for d in out["denials"]:
        name = " / ".join(x for x in (d.get("policy"), d.get("rule")) if x)
        head = (
            f"{d['engineName']}" + (f"  {name}" if name else "") + (f"  ({d['resource']})" if d.get("resource") else "")
        )
        _tprint(("WARN " if d["mode"] == "warn" else "DENY ") + head)
        _tprint(f"  {d['meaning']}")
        if d.get("path"):
            _tprint(f"  at {d['path']}")
        if d.get("readOnlyNextSteps"):
            _tprint("  check (read-only):")
            for step in d["readOnlyNextSteps"]:
                _tprint(f"    {step.get('command') or step.get('instruction')}")
        if d.get("proposedChanges"):
            _tprint("  fix (needs approval):")
            for c in d["proposedChanges"]:
                _tprint(f"    - {c['change']}")
        if d.get("patch"):
            _tprint("  patch:")
            for line in d["patch"].rstrip().splitlines():
                _tprint(f"    {line}")
        if d.get("relatedRules"):
            _tprint(f"  caught before deploy by: {', '.join(d['relatedRules'])} (kube-noob audit)")
        _tprint()
    if out.get("signals"):
        _tprint("signals: " + ", ".join(f"{x['kind']} {x['name']}" for x in out["signals"]))
    _tprint(out.get("summary") or out.get("note", ""))


def _print_reach(out: dict[str, Any]) -> None:
    _tprint(f"{out['verdict'].upper()}  {out['source']} -> {out['destination']}  {out['protocol']} {out['port']}")
    for direction in ("egress", "ingress"):
        r = out[direction]
        # Three states, not two: an undetermined direction is not a denial, and printing it as one would be the
        # same false certainty the JSON now refuses.
        word = "UNKNOWN" if r.get("undetermined") else ("allowed" if r["allowed"] else "DENIED ")
        _tprint(f"  {direction:7} {word}  {r['reason']}")
        for pol in [] if r["allowed"] or r.get("undetermined") else r.get("policies", []):
            for rule in pol.get("rules", []):
                if not rule["allows"]:
                    miss = [x for x, ok in (("peer", rule["peerMatches"]), ("port", rule["portMatches"])) if not ok]
                    _tprint(
                        f"          {pol['policy']} rule {rule['rule']}: allows {rule['peer']} on {rule['ports']} "
                        f"(no match: {', '.join(miss)})"
                    )
    if out.get("undeterminedBy"):
        # The verdict says UNDETERMINED and the two direction lines can both read "allowed", so without this the
        # terminal shows a conclusion with no reason while the JSON carries both `undeterminedBy` and `summary`.
        # A caveat belongs in the surface that is read, not only in the one that is parsed.
        if out.get("readFrom"):  # live: what decided may be a read that failed, not a kind left unevaluated
            _tprint(f"  undetermined by: {', '.join(out['undeterminedBy'])} (the summary below says why)")
        else:
            _tprint(f"  unknown because: {', '.join(out['undeterminedBy'])} is not evaluated here")
    for entry in out.get("inertPolicies", []):
        # The verdict can read ALLOWED while the operator believes an AdminNetworkPolicy is denying it. That gap
        # is the whole finding, so it goes on the line below the verdict, not into the JSON alone.
        _tprint(f"  NOT ENFORCED  {entry['policy']}: {entry['reason']}")
        _tprint(f"                replace it with an equivalent {entry['replacement']}, or remove it")
    for note in out.get("notes") or []:
        _tprint(f"  note: {note}")
    if out.get("summary") and out["verdict"] == "undetermined":
        _tprint(f"  {out['summary']}")
    if out.get("warning"):
        _tprint(f"  warning: {out['warning']}")
    for c in out.get("proposedChanges", []):
        _tprint(f"\n  fix (needs approval): {c['change']}")
        for line in (c.get("manifest") or "").rstrip().splitlines():
            _tprint(f"    {line}")
        if c.get("caveat"):
            # A fix that something unevaluated could override has to carry that where the fix is read, not only
            # in the JSON: the person pasting the manifest is reading this.
            _tprint(f"    caveat: {c['caveat']}")
    _tprint("\n  check (read-only):")
    for step in out.get("readOnlyNextSteps", []):
        _tprint(f"    {step['command']}")
    _tprint("\n  not evaluated: " + "; ".join(out.get("notEvaluated", [])))


def _policy_outage(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    """`kube-noob policy outage` (G613)."""
    from kube_noob import impact, webhooks

    if a.file and (a.cluster_enabled or a.context):
        raise ConfigError("pass -f files, or --cluster-enabled with or without --context, not both")
    if a.complete and not a.file:
        raise ConfigError("--complete says something about -f files; the cluster is read as it is")
    world: impact.World
    if a.file:
        try:
            world = impact.FileWorld("\n---\n".join(_read(f) for f in a.file), a.complete)
        except impact.PlanError as exc:
            raise ConfigError(str(exc)) from exc
    else:
        if not s.cluster.enabled:
            raise ConfigError("pass --cluster-enabled to read the cluster (read-only), or -f with exported objects")
        from kube_noob.debug.cluster import get_backend

        if a.context:
            s = s.model_copy(update={"cluster": s.cluster.model_copy(update={"context": a.context})})
        world = impact.LiveWorld(get_backend(s))
    report = webhooks.outage(world, a.accept)
    if a.format == "text":
        _tprint(webhooks.text(report))
    else:
        _emit(report, fmt)
    return webhooks.exit_code(report)


def _policy_exemptions(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob policy exemptions` (G615)."""
    from kube_noob import exemptions
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    refuse_if_no_objects([d for _, docs in files for d in docs])
    if odd := [n for n in a.platform_namespace if not exemptions.names_a_namespace(n)]:
        raise ConfigError(f"--platform-namespace {odd[0]!r} names no namespace: give a name, or a pattern of one")
    report = exemptions.report(files, a.accept, a.platform_namespace)
    if a.format == "text":
        _tprint(exemptions.text(report))
    else:
        _emit(report, fmt)
    return exemptions.exit_code(report)


def _policy(a: argparse.Namespace, s: Settings, kit: Any, fmt: str) -> int:
    from kube_noob import toolkit as tk

    if a.policy_cmd == "generate":
        return _policy_generate(a, s, fmt)
    if a.policy_cmd == "outage":
        return _policy_outage(a, s, fmt)
    if a.policy_cmd == "exemptions":
        return _policy_exemptions(a, fmt)
    if a.policy_cmd == "migrate-check":
        return _policy_migrate(a, fmt)
    if a.policy_cmd == "compile":
        return _policy_compile(a, fmt)
    if a.policy_cmd == "mutate":
        return _policy_mutate(a, fmt)
    if a.policy_cmd == "verify-images":
        return _policy_verify_images(a, fmt)
    if a.policy_cmd == "test":
        return _policy_test(a, fmt)
    if a.policy_cmd == "admit":
        return _policy_admit(a, fmt)
    if a.policy_cmd == "scan":
        return _policy_scan(a, s, fmt)
    if a.policy_cmd == "images":
        return _policy_images(a, fmt)
    if a.policy_cmd == "ready":
        return _policy_ready(a, fmt)
    if a.policy_cmd == "default-deny":
        return _policy_default_deny(a, fmt)
    if a.policy_cmd == "materialize":
        return _policy_materialize(a, s, fmt)
    if a.policy_cmd == "cleanup":
        return _policy_cleanup(a, s, fmt)
    if a.policy_cmd == "explain":
        if a.text and a.file is not None:
            raise ConfigError("pass the text or -f, not both")
        text = (
            "\n".join(a.text) if a.text else _read_text_or_file(a.file if a.file is not None else "-", "policy explain")
        )
        if len(text.strip()) < 3:
            raise ConfigError("nothing to explain: pass the denial in quotes, a file with -f, or pipe it in")
        out = kit.explain_denial(tk.PolicyExplainIn(text=text, platform=getattr(a, "platform", None)))
        _print_denials(out) if a.format == "text" else _emit(out, fmt)
        return 0
    port: int | str = int(a.port) if str(a.port).isdigit() else a.port
    platform = getattr(a, "platform", None)
    if a.live:
        if a.file:
            raise ConfigError("pass -f manifests or --live, not both")
        if not s.cluster.enabled:
            raise ConfigError("--live needs read-only cluster access: pass --cluster-enabled or set cluster.enabled")
        out = kit.cluster_check_traffic(
            tk.TrafficIn(
                source=a.source,
                destination=a.destination,
                port=port,
                protocol=a.protocol,
                platform=platform,
                cni=a.cni,
            )
        )
    else:
        if not a.file:
            raise ConfigError("pass the NetworkPolicies and workloads with -f (repeat for several), or use --live")
        manifests = "\n---\n".join(_read(f) for f in a.file)
        out = kit.check_network_policy(
            tk.NetpolCheckIn(
                manifests=manifests,
                source=a.source,
                destination=a.destination,
                port=port,
                protocol=a.protocol,
                platform=platform,
                default_namespace=a.default_namespace,
                cni=a.cni,
            )
        )
    _print_reach(out) if a.format == "text" else _emit(out, fmt)
    return 0 if out["verdict"] == "allowed" else 1


def _policy_generate(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob.audit import exceptions as exc_mod
    from kube_noob.generate import policies

    platform = a.platform or s.default_platform or "kubernetes"
    engines = tuple(dict.fromkeys(a.engines)) or policies.ENGINES
    try:
        entries = exc_mod.review(_read(a.exceptions)).entries if a.exceptions else []
        g = policies.generate(
            platform=platform,
            platform_version=a.pversion,
            engines=engines,
            mode=a.mode,
            rules=a.rules or None,
            exclude_namespaces=a.exclude_namespaces,
            exceptions=entries,
            # From the configuration file, like the audit's: which registries are approved is an organisational
            # decision, not a flag a caller picks per invocation (G241, G242).
            allowed_registries=tuple(s.audit.allowed_registries),
            spare_existing=a.spare_existing,
        )
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    text = g.yaml(
        policies.header(
            g, platform=platform, platform_version=a.pversion, mode=a.mode, engines=engines, exceptions=entries,
            spare_existing=a.spare_existing,
        )
    )  # fmt: skip
    if a.output:
        # write_bytes, not write_text: write_text translates newlines on Windows, so the file would be larger
        # than the `bytes` count reported below and a caller's size check would fail on one platform only.
        Path(a.output).write_bytes(text.encode("utf-8"))
    if a.format != "text":
        # A caller that named a file has said where it wants the bytes. Inlining the rendered set as well spent
        # that context twice -- about 96 000 tokens of YAML on the bundled rule set, which made the result with
        # `-o` LARGER than the result without it.
        body: dict[str, Any] = dict(g.summary())
        if a.output:
            body["output"] = a.output
            body["bytes"] = len(text.encode("utf-8"))
        else:
            body["yaml"] = text
        _emit(body, fmt)
        return 0
    if not a.output:
        _write_document(text)  # the document: its dumper escapes every character that would not print
    rules = sorted({row["ruleId"] for row in g.generated})
    lines = [
        f"{len(g.documents)} policies for {len(rules)} rules ({', '.join(engines)}, mode {a.mode}, {platform})"
        + (f" written to {a.output}" if a.output else ""),
        f"{len(g.skipped)} rules not generated (reasons in the file header): "
        + ", ".join(row["ruleId"] for row in g.skipped),
    ]
    partial = [row["ruleId"] for row in g.generated if row["coverage"] == "partial"]
    if partial:
        lines.append(f"partial coverage (see kube-noob.io/limitation): {', '.join(sorted(set(partial)))}")
    for line in lines:
        print(line, file=sys.stdout if a.output else sys.stderr)
    return 0


def _migrate_finding(f: dict[str, Any], indent: str) -> str:
    return f"{indent}{f['verdict']:8} {f['path']} (line {f['line']}) -> {f['mapsTo']}: {f['reason']} [{f['source']}]"


def _print_migrate(report: dict[str, Any], show_files: bool) -> None:
    for p in report["policies"]:
        verdict = p["verdict"] or "nothing to migrate"
        where = f"{p['file']} line {p['line']}" if p.get("file") else f"line {p['line']}"
        _tprint(f"{p['policy']} ({where}): {verdict} -> {', '.join(p['targets'])}")
        for f in p["findings"]:
            _tprint(_migrate_finding(f, "  "))
        for r in p["rules"]:
            _tprint(f"  rule {r['rule']}: {r['verdict']} -> {r['target']}")
            for f in r["findings"]:
                _tprint(_migrate_finding(f, "    "))
            if show_files and r.get("draft"):
                for line in r["draft"].rstrip().splitlines():
                    _tprint(f"      {line}")
        if show_files and p.get("draft"):
            for line in p["draft"].rstrip().splitlines():
                _tprint(f"    {line}")
        if show_files and p.get("fixture"):
            _tprint(f"  kyverno test fixture ({len(p['fixture']['files'])} files):")
            for path, text in p["fixture"]["files"].items():
                _tprint(f"    --- {path}")
                for line in text.rstrip().splitlines():
                    _tprint(f"      {line}")
        _tprint()
    for s in report["skipped"]:
        where = f"{s['file']} line {s['line']}" if s.get("file") else f"line {s['line']}"
        _tprint(f"skipped {s['ref']} ({where}): {s['reason']}")
    summary = report["summary"]
    counts = ", ".join(f"{n} {v}" for v, n in summary["verdicts"].items())
    _tprint(f"{summary['policies']} policies, {summary['rules']} rules: {counts}. {report['note']}")


def _examples_cmd(a: argparse.Namespace, fmt: str) -> int:
    from kube_noob import examples

    if a.examples_cmd == "list":
        rows = examples.listing()
        if a.format != "text":
            _emit(rows, fmt)
            return 0
        width = max(len(r["name"]) for r in rows)
        for r in rows:
            print(f"{r['name']:{width}}  {r['what']}")
        print("\nWrite them where a command can name them: kube-noob examples copy examples")
        return 0
    r = examples.copy_report(Path(a.dir), overwrite=a.force)
    written, present = [p.name for p in r["written"]], [p.name for p in r["present"]]
    if a.format != "text":
        _emit({"directory": a.dir, "written": written, "alreadyPresent": present}, fmt)
        return 0
    if written:
        _tprint(f"wrote {len(written)} files to {a.dir}: {', '.join(written)}")
    if present:
        _tprint(f"already in {a.dir}, unchanged: {', '.join(present)}")
    _tprint("Try:")
    for line in _example_commands(a.dir):
        _tprint(f"  {line}")
    return 0


def _example_commands(directory: str) -> list[str]:
    """The commands `examples copy` suggests, with the directory quoted for a POSIX shell: a name with a space or
    a quote stays one word, and one that starts with `-` is not read as a flag (G277)."""
    import shlex

    d = directory.rstrip("/") or "/"
    if d.startswith("-"):
        d = f"./{d}"

    def path(name: str) -> str:
        return shlex.quote(f"{d}/{name}")

    return [
        "kube-noob policy reach --from web/frontend --to shop/payments --port 9090 -f "
        + path("netpol-admin-tiers.yaml"),
        f"kube-noob policy explain -f {path('denial-multi.txt')}",
        f"kube-noob diagnose -f {path('events-scc.txt')}",
    ]


def _write_migration(report: dict[str, Any], out_dir: str) -> int:
    from kube_noob import kyverno_migrate

    root = Path(out_dir)
    files = kyverno_migrate.output_files(report)
    resolved_root = root.resolve()
    targets: list[tuple[Path, str]] = []
    for rel, text in files.items():
        parts = Path(rel).parts
        path = (root / rel).resolve()
        if Path(rel).is_absolute() or ".." in parts or not path.is_relative_to(resolved_root):
            raise ConfigError(f"refusing to write {rel!r} outside {out_dir}")
        if path.exists():
            raise ConfigError(f"{path} exists: pick a new --output-dir (nothing was written)")
        targets.append((path, text))
    try:
        for path, text in targets:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("x", encoding="utf-8") as fh:  # "x": never replace a file that appeared meanwhile
                fh.write(text)
    except OSError as exc:
        raise ConfigError(f"cannot write under {out_dir}: {exc}") from exc
    return len(targets)


def _yaml_files(paths: list[str]) -> list[tuple[str, str]]:
    """(name, text) per file: '-' is stdin, a directory gives its *.yaml and *.yml files in order."""
    out: list[tuple[str, str]] = []
    for f in paths:
        p = Path(f)
        if f == "-":
            out.append(("-", sys.stdin.read()))
        elif p.is_dir():
            # The audit family's own read of a directory, so a policy behind a link the walk does not follow, or
            # in a chart nobody rendered, is a policy nobody checked: "every policy migrates" over the rest is the
            # answer about less (G350, G444, G445).
            found, bad = _dir_yaml(p)
            if bad:
                raise _UnreadInput(f, bad)
            out += [(str(p / rel), text) for rel, text in found]
        else:
            out.append((str(p), p.read_text(encoding="utf-8")))
    return out


def _objects_of(files: list[tuple[str, str]]) -> list[Any]:
    """The documents of some files, read as kubectl and Kyverno read them. One of Kyverno's own with a key twice is
    refused: Kyverno does not take it, and the last of the two would be a policy or an exception nobody has."""
    from kube_noob.yamlio import fmt_path, load_documents

    out = []
    for name, text in files:
        for d in load_documents(text, as_kubectl=True):
            group = str(d.data.get("apiVersion")).partition("/")[0] if isinstance(d.data, dict) else ""
            if d.duplicate_keys and (group == "kyverno.io" or group.endswith(".kyverno.io")):
                path, line = d.duplicate_keys[0]
                raise ConfigError(f"{name} line {line}: the key {fmt_path(path)} is there twice, and Kyverno does not "
                                  "take the file")  # fmt: skip
            out.append(d.data)
    return out


def _policy_compile(a: argparse.Namespace, fmt: str) -> int:
    from kube_noob import kyverno_compile as kc
    from kube_noob.yamlio import dump_yaml

    plurals = {}
    for said in a.plural:
        kind, _, plural = said.partition("=")
        if not kind or not plural:
            raise ConfigError(f"--plural takes KIND=PLURAL, such as Certificate=certificates, not {said!r}")
        plurals[kind] = plural
    try:
        skipped = [
            n for said in a.exclude_namespaces for n in (kc.KYVERNO_SKIPS if said == "kyverno-defaults" else [said])
        ]
        action = None if a.action == "as-written" else a.action
        held = _config_maps(_objects_of(_yaml_files(a.config_maps)) if a.config_maps else [])
        if a.config_maps and not held:
            raise ConfigError("no ConfigMap among the files of --config-map")
        defaults = "kyverno-defaults" in a.exclude_namespaces
        written = _objects_of(_yaml_files(a.file))
        excepting, about = _policy_exceptions(a.exceptions, written)
        rep = kc.report(
            written,
            plurals,
            action,
            exclude_namespaces=skipped,
            kyverno_kinds=defaults,
            config_maps=held,
            exceptions=excepting,
        )
        from kube_noob import kyverno_mutate as km

        changing = km.report(
            written, plurals, version=a.mutating_api, exclude_namespaces=skipped,
            kyverno_kinds=defaults, config_maps=held, exceptions=excepting,
        )  # fmt: skip
    except kc.Refused as exc:
        raise ConfigError(str(exc)) from exc
    summary = rep["summary"]
    mutating_rules = changing["summary"]
    others = kc.other_rules(written)
    if not summary["rules"] and not mutating_rules["rules"] and not others:
        raise ConfigError("no rule of a kyverno.io ClusterPolicy or Policy among the files")
    # One answer for both kinds of rule: the counts are of all of them, and the mutate rules are counted apart too.
    rep["rules"] += changing["rules"]
    rep["objects"] += changing["objects"]
    for word in ("rules", "compiled", "notCompiled", "objects"):
        summary[word] += mutating_rules[word]
    for reason, count in mutating_rules["reasons"].items():
        summary["reasons"][reason] = summary["reasons"].get(reason, 0) + count
    summary["mutate"] = {k: mutating_rules[k] for k in ("rules", "compiled", "notCompiled")}
    # A rule that is neither is listed with why it is not compiled: the output is not all of its policy.
    rep["rules"] += others
    for word in ("rules", "notCompiled"):
        summary[word] += len(others)
    for row in others:
        summary["reasons"][row["notCompiled"]] = summary["reasons"].get(row["notCompiled"], 0) + 1
    if mutating_rules["compiled"]:
        summary["mutate"]["needs"] = f"MutatingAdmissionPolicy {a.mutating_api}: {km.VERSIONS[a.mutating_api]}"
    text = "".join("---\n" + dump_yaml(o) for o in rep["objects"])
    if a.output:
        Path(a.output).write_bytes(text.encode("utf-8"))
    if a.format != "text":
        body = {"summary": summary, "rules": rep["rules"], **({"notes": about} if about else {})}
        _emit({**body, "output": a.output} if a.output else {**body, "objects": rep["objects"]}, fmt)
    else:
        if not a.output:
            _tprint(text.rstrip("\n"))
        say = print if a.output else (lambda line: print(line, file=sys.stderr))
        validating = summary["rules"] - mutating_rules["rules"] - len(others)
        if validating or not (mutating_rules["rules"] or others):
            say(f"{summary['compiled'] - mutating_rules['compiled']} of {validating} validate rules compiled to "
                f"{summary['objects'] - mutating_rules['objects']} objects")  # fmt: skip
        if mutating_rules["rules"]:
            say(f"{mutating_rules['compiled']} of {mutating_rules['rules']} mutate rules compiled to "
                f"{mutating_rules['objects']} objects")  # fmt: skip
        if mutating_rules["compiled"]:
            say(f"  the mutating policies are {a.mutating_api}: they need {km.VERSIONS[a.mutating_api]}")
        for reason, count in summary["reasons"].items():
            say("  " + sanitize.one_line(f"not compiled ({count}): {reason}"))
        for row in others:
            say("  " + sanitize.one_line(f"{row['policy']} / {row['rule']} is not in the output"))
        for row in rep["rules"]:
            for note in row.get("notes", []):
                say("  " + sanitize.one_line(f"{row['policy']} / {row['rule']}: {note}"))
        for note in about:
            say("  " + sanitize.one_line(f"note: {note}"))
        if a.output:
            say(f"wrote {a.output}; nothing is applied")
    return 1 if summary["notCompiled"] else 0


def _policy_verify_images(a: argparse.Namespace, fmt: str) -> int:
    import calendar

    from kube_noob import cosign_verify as cv
    from kube_noob import kyverno_images as ki
    from kube_noob.yamlio import dump_yaml

    plurals = {}
    for said in a.plural:
        kind, _, plural = said.partition("=")
        if not kind or not plural:
            raise ConfigError(f"--plural takes KIND=PLURAL, such as TaskRun=taskruns, not {said!r}")
        plurals[kind] = plural
    now = int(time.time())
    if a.now:
        try:
            now = calendar.timegm(time.strptime(a.now, "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError as exc:
            raise ConfigError(f"--now takes a time such as 2026-01-02T15:04:05Z, not {a.now!r}") from exc
    stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    evidence = trust = None
    digests: dict[str, str] = {}
    try:
        if a.evidence:
            if not Path(a.evidence).is_dir():
                raise ConfigError(f"--evidence {a.evidence} is not a directory")
            evidence = cv.Evidence(Path(a.evidence))
        if a.trusted_root:
            trust = cv.load_trusted_root(Path(a.trusted_root).read_bytes())
        if a.digests:
            for number, line in enumerate(Path(a.digests).read_text(encoding="utf-8").splitlines(), 1):
                words = line.split()
                if not words or words[0].startswith("#"):
                    continue
                if len(words) != 2 or not re.fullmatch(r"sha256:[a-f0-9]{64}", words[1]):
                    raise ConfigError(f"--digests line {number} is not IMAGE sha256:<64 hex digits>")
                name = str(ki.parse_image(words[0]))
                if "@" in name or digests.setdefault(name, words[1]) != words[1]:
                    raise ConfigError(f"--digests line {number}: an image that has a digest already, or one tag "
                                      "given two digests")  # fmt: skip
    except cv.Unreadable as exc:
        raise KubeNoobError(str(exc)) from exc
    except ki.BadImage as exc:
        raise ConfigError(f"--digests names an image that is not an image reference: {exc}") from exc
    except OSError as exc:
        raise ConfigError(f"a file could not be read: {type(exc).__name__}") from exc
    ctx = ki.Context(evidence, trust, now, digests)
    action = None if a.action == "as-written" else a.action
    where = {"auto": "auto", "inline": "never", "configmap": "always"}[a.digest_list]
    policies = _objects_of(_yaml_files(a.policy))
    excepting, about = _policy_exceptions(a.exceptions, policies, shapes=False)
    rep = ki.report(
        policies, _objects_of(_yaml_files(a.file)), ctx, action, bool(a.output), where, a.param_namespace, plurals,
        stamp, excepting,
    )  # fmt: skip
    if about:
        rep["notes"] = about
    summary = rep["summary"]
    if not summary["rules"]:
        raise ConfigError("no verifyImages rule of a kyverno.io ClusterPolicy or Policy among the policy files")
    objects = rep.pop("objects")
    if a.output:
        text = "".join("---\n" + dump_yaml(o) for o in objects)
        Path(a.output).write_bytes(text.encode("utf-8"))
        rep["output"] = a.output
    rep["checkedAt"] = stamp
    if a.format != "text":
        _emit(rep, fmt)
        return ki.exit_code(rep)
    noted: set[str] = set()
    for row in rep["rules"]:
        name = f"{row['policy']} / {row['rule']}"
        if "notCompiled" in row:
            _tprint(sanitize.one_line(f"not compiled: {name}: {row['notCompiled']}"))
        elif "notWritten" in row:
            _tprint(sanitize.one_line(f"not written: {name}: {row['notWritten']}"))
        for note in row.get("notes", []):
            # The rule Kyverno writes for a controller has the notes of the rule it is written from: once is enough.
            line = f"note ({row['policy']} / {row.get('for', row['rule'])}): {note}"
            if line not in noted:
                noted.add(line)
                _tprint(sanitize.one_line(line))
        if row.get("exceptions"):
            _tprint(sanitize.one_line(f"note ({name}): is not asked where a PolicyException applies: "
                                      f"{', '.join(row['exceptions'])}"))  # fmt: skip
    for line in rep.get("notes", []):
        _tprint(sanitize.one_line(f"note: {line}"))
    for r in rep["images"]:
        what = f"{r['kind']}/{r['name']}" + (f" in {r['namespace']}" if r["namespace"] else "")
        line = f"{r['status']}: {r['image']} of {what} ({r['policy']} / {r['rule']})"
        if r["status"] != ki.VERIFIED:
            line += f": {r.get('reason', '')}: {r.get('detail', '')}"
        elif r.get("resolved"):
            line += f": {r['resolved']}"
        _tprint(sanitize.one_line(line))
    for r in rep["notCovered"]:
        what = f"{r['kind']}/{r['name']}" + (f" in {r['namespace']}" if r["namespace"] else "")
        _tprint(sanitize.one_line(f"not covered by any rule: {r['image']} of {what}"))
    for r in rep["unread"]:
        _tprint(sanitize.one_line(f"not determined: {r['kind']}/{r['name']}: {r['why']}"))
    for why in rep["evidenceProblems"]:
        _tprint(sanitize.one_line(f"evidence not read: {why}"))
    for r in rep["policiesNotRead"]:
        _tprint(sanitize.one_line(f"policy not read: {r['kind'] or 'a document'}/{r['name']}: {r['why']}"))
    for d in rep["digests"]:
        _tprint(sanitize.one_line(f"digest: {d['image']} -> {d['pinned']}"))
    _tprint(
        f"{summary['verified']} verified, {summary['notVerified']} not verified, {summary['notDetermined']} not "
        f"determined, {summary['skipped']} skipped, {summary['notCovered']} not covered by any rule; "
        f"{summary['rules'] - summary['notCompiled']} of {summary['rules']} rules followed; checked for {stamp}"
    )
    if ki.exit_code(rep) == 5 and not summary["verified"] and not summary["notDetermined"]:
        _tprint("no signature was checked: no image of these manifests is one that a rule asks a signature of")
    if a.output:
        _tprint(sanitize.one_line(f"wrote {len(objects)} objects to {a.output}; nothing is applied"))
    return ki.exit_code(rep)


class _OutsideRoot(Exception):
    """A test names a file outside the directory it may read in."""


def _policy_test(a: argparse.Namespace, fmt: str) -> int:
    from kube_noob import kyverno_compile as kc
    from kube_noob import kyverno_exceptions as kexc
    from kube_noob import kyverno_mutate as km
    from kube_noob.yamlio import load_documents

    tests: list[tuple[Path, Path]] = []
    for f in a.file:
        p = Path(f)
        # A test names its policies and resources by path, and the library keeps them one directory up. What a
        # test may reach is the directory the caller named, so a test cannot have another file of the disk read.
        root = Path(a.root) if a.root else p if p.is_dir() else p.resolve().parent.parent
        tests += [(t, root) for t in (sorted(p.rglob("kyverno-test.yaml")) if p.is_dir() else [p])]
    if not tests:
        raise ConfigError("no kyverno-test.yaml among the paths")
    files: list[dict[str, Any]] = []
    for test, root in tests:
        try:
            spec = next(
                (
                    d.data
                    for d in load_documents(test.read_text(encoding="utf-8"), as_kubectl=True)
                    if isinstance(d.data, dict)
                ),
                {},
            )

            def beside(names: Any, here: Path = test.parent, root: Path = root) -> list[Any]:
                named = [here / str(n) for n in (names if isinstance(names, list) else [])]
                for path in named:
                    if not path.resolve().is_relative_to(root.resolve()):
                        raise _OutsideRoot(f"it names a file outside {root} (--root says where a test may read)")
                return _objects_of(_yaml_files([str(path) for path in named]))

            values = beside([spec["variables"]])[0] if spec.get("variables") else None
            excepting = [e for e in beside(spec.get("exceptions")) if kexc.is_exception(e)]
            policies, objects = beside(spec.get("policies")), beside(spec.get("resources"))
            _policy_shapes([*policies, *excepting])
            # Kyverno asks the mutate rules first, and holds what they leave to the validate rules.
            turn = km.InTurn(policies, values, excepting)
            others = [r for r in spec.get("results") or [] if not turn.has(r)]
            rows = kc.run_test(
                {**spec, "results": others}, policies, objects, values, excepting, turn.left if turn.made else None
            )
            # A result about a mutate rule is held to the compiled mutation, and to the patched object the test names.
            rows += km.run_test(spec, policies, objects, lambda name: beside([name]), values, excepting, turn)
            if not rows:
                rows = [{"outcome": "not determined", "why": "no expected result in it, so nothing was held to a rule"}]
        except (_OutsideRoot, ConfigError) as exc:
            rows = [{"outcome": "not determined", "why": str(exc)}]
        except (OSError, ManifestError) as exc:
            rows = [{"outcome": "not determined", "why": f"the test could not be read: {exc}"}]
        files.append({"file": str(test), "results": rows})
    every = [r for f in files for r in f["results"]]
    counts = {k: sum(r["outcome"] == k for r in every) for k in ("ok", "differs", "not determined")}
    if a.format != "text":
        _emit({"summary": counts, "tests": files}, fmt)
    else:
        for f in files:
            for r in f["results"]:
                if r["outcome"] != "ok" and "rule" not in r:  # about the file, not about one result in it
                    _tprint(sanitize.one_line(f"{r['outcome']}: {f['file']}: {r.get('why', '')}"))
                elif r["outcome"] != "ok":
                    where = f"{r.get('policy')} / {r.get('rule')} on {r.get('kind')}/{r.get('resource')}"
                    _tprint(sanitize.one_line(f"{r['outcome']}: {f['file']}: {where}: expected {r.get('expected')}, "
                                              f"got {r.get('got', 'nothing')} ({r.get('why', '')})"))  # fmt: skip
        _tprint(f"{counts['ok']} expected results met, {counts['differs']} differ, "
                f"{counts['not determined']} not determined, in {len(files)} test files")  # fmt: skip
    return 1 if counts["differs"] else 5 if counts["not determined"] else 0


def _policy_shapes(documents: list[Any]) -> None:
    """Refuse a policy or an exception whose shape Kyverno's own schema does not take: a list of letters is no list of
    names, whatever a program makes of it."""
    from kube_noob import kyverno_cleanup as kcl
    from kube_noob import kyverno_compile as kc
    from kube_noob import kyverno_exceptions as kexc
    from kube_noob import kyverno_shape as shape

    for d in documents:
        if kc.is_legacy(d) or kexc.is_exception(d) or kcl.is_cleanup(d):
            said = shape.wrong(d, strict=kexc.is_exception(d))
            if said:
                name = kexc.called(d)
                raise ConfigError(f"{d['kind']} {name} is none that Kyverno takes: {said}")


def _policy_exceptions(paths: list[str], policies: list[Any], shapes: bool = True) -> tuple[list[Any], list[str]]:
    """The PolicyExceptions of ``--exception``, and what a reader of the answer has to know of them. One that lies
    among the policies is not used: it takes a rule away, and Kyverno heeds only those its configuration lets it."""
    from kube_noob import kyverno_exceptions as kexc

    given = _objects_of(_yaml_files(paths)) if paths else []
    _policy_shapes([*(policies if shapes else []), *given])
    used = [d for d in given if kexc.is_exception(d)]
    for d in given:
        if isinstance(d, dict) and d.get("kind") == "PolicyException" and d not in used:
            raise ConfigError(
                f"a PolicyException of {d.get('apiVersion')}: one for a ClusterPolicy or a Policy is "
                f"{' or '.join(kexc.VERSIONS)}"
            )
    if paths and not used:
        raise ConfigError("no PolicyException among the files of --exception")
    names = {kexc.called(e) for e in used}
    beside = [kexc.called(d) for d in policies if kexc.is_exception(d) and kexc.called(d) not in names]
    notes = kexc.reach(used, policies)
    if beside:
        notes.append(
            f"PolicyException {', '.join(beside)} is among the policies and is not used: whether Kyverno heeds an "
            "exception is its configuration. Give its file with --exception to have it followed"
        )
    return used, notes


def _config_maps(objects: list[Any]) -> dict[tuple[str, str], Any]:
    """The ConfigMaps among some objects, by namespace and name."""
    return {
        (str((o.get("metadata") or {}).get("namespace") or "default"), str((o.get("metadata") or {}).get("name"))): o
        for o in objects
        if isinstance(o, dict) and o.get("kind") == "ConfigMap"
    }


def _policy_mutate(a: argparse.Namespace, fmt: str) -> int:
    import difflib

    from kube_noob import kyverno_compile as kc
    from kube_noob import kyverno_mutate as km
    from kube_noob import mutating, vap
    from kube_noob.yamlio import dump_yaml

    given = _objects_of(_yaml_files(a.policy))
    # A ConfigMap that a rule reads is taken from the files, where it is among them.
    among = [d for d in [*given, *_objects_of(_yaml_files(a.file))] if isinstance(d, dict)]
    held = _config_maps(among)
    native = [d for d in given if isinstance(d, dict) and str(d.get("apiVersion", "")).startswith(km.GROUP + "/")]
    excepting, notes = _policy_exceptions(a.exceptions, given)
    afterwards: list[Any] = []
    left_out: list[Any] = []
    for d in given:
        if kc.is_legacy(d):
            made = km.compile_policy(d, config_maps=held, exceptions=excepting)
            native += made.objects
            left_out += [c for c in made.rules if c.refused and c.how != "targets"]
            notes += [f"{c.policy} / {c.rule} is not compiled, so it changes nothing here: {c.refused}"
                      for c in made.rules if c.refused and c.how != "targets"]  # fmt: skip
            # A rule with targets changes objects that are already there. No admission policy does that, and from
            # files it can still be said which of the objects given it would change.
            for e in km.compile_existing(d, exceptions=excepting):
                afterwards.append(e)
                if e.refused:
                    notes.append(f"{e.policy} / {e.rule} is not followed, so it changes nothing here: {e.refused}")
    policies = [d for d in native if d.get("kind") == "MutatingAdmissionPolicy"]
    bindings = [d for d in native if d.get("kind") == "MutatingAdmissionPolicyBinding"]
    if not policies and not afterwards:
        raise ConfigError("no MutatingAdmissionPolicy and no compiled Kyverno mutate rule among the policy files")
    manifests = [d for d in _objects_of(_yaml_files(a.file))
                 if isinstance(d, dict) and d.get("kind") and isinstance(d.get("metadata"), dict)]  # fmt: skip
    if not manifests:
        raise ConfigError("no object among the manifests")
    spaces = {str(vap.meta(d).get("name")): d for d in [*manifests, *given]
              if isinstance(d, dict) and d.get("kind") == "Namespace" and d.get("apiVersion") == "v1"}  # fmt: skip
    rows: list[dict[str, Any]] = []
    existing_rows: list[dict[str, Any]] = []
    left: list[Any] = []
    diffs: list[str] = []
    for o in manifests:
        space = spaces.get(str(vap.meta(o).get("namespace") or ("default" if vap.resource_of(o)[3] else "")))
        got = mutating.mutate_all(policies, bindings, vap.Request(o, namespace=space), among)
        name = str(vap.meta(o).get("name") or vap.meta(o).get("generateName"))
        row: dict[str, Any] = {"kind": str(o.get("kind")), "name": name, "outcome": got.outcome,
                               "namespace": str(vap.meta(o).get("namespace") or "")}  # fmt: skip
        if got.by:
            row["by"] = list(got.by)
        if got.why:
            row["why"] = list(got.why)
        # A rule that is not compiled changes nothing here, and Kyverno might have changed this very object with
        # it: what the object leaves as is then not known, and saying "as it was" would be a guess.
        missing = [c for c in left_out if km._may_share(c.kinds, [str(o.get("kind"))])]
        if missing and got.outcome != "refused":
            row["outcome"] = "undetermined"
            row["why"] = [*row.get("why", []),
                          *(f"{c.policy} / {c.rule} is for this kind and is not compiled: {c.refused}"
                            for c in missing)]  # fmt: skip
        left.append(got.object)
        if got.outcome == "mutated":
            before, after = dump_yaml(o).splitlines(), dump_yaml(got.object).splitlines()
            label = f"{row['kind']}/{name}"
            changed = list(difflib.unified_diff(before, after, f"{label} (as written)", f"{label} (as it leaves)",
                                                lineterm=""))  # fmt: skip
            row["diff"] = changed
            diffs += changed
        rows.append(row)
        if got.outcome in {"refused", "undetermined"}:
            continue  # an object that is not admitted sets nothing off
        for e in afterwards:
            if e.refused and km._may_share(e.kinds, [str(o.get("kind"))]):
                existing_rows.append({"policy": e.policy, "rule": e.rule, "outcome": "undetermined",
                                      "when": f"{row['kind']}/{name}",
                                      "why": f"the rule is not followed: {e.refused}"})  # fmt: skip
        for hit in km.existing(afterwards, got.object, manifests, space):
            hit["when"] = f"{row['kind']}/{name}"
            if hit["outcome"] == "mutated":
                was = next(m for m in manifests if m.get("kind") == hit["kind"]
                           and str(vap.meta(m).get("name")) == hit["name"]
                           and str(vap.meta(m).get("namespace") or "") == hit["namespace"])  # fmt: skip
                label = f"{hit['kind']}/{hit['name']}"
                hit["diff"] = list(difflib.unified_diff(
                    dump_yaml(was).splitlines(), dump_yaml(hit["left"]).splitlines(), f"{label} (as written)",
                    f"{label} (as {hit['policy']} / {hit['rule']} leaves it once {hit['when']} is admitted)",
                    lineterm=""))  # fmt: skip
                diffs += hit["diff"]
            if hit["outcome"] != "unchanged":
                existing_rows.append(hit)
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
    later = {
        word: sum(1 for h in existing_rows if h["outcome"] == word) for word in ("mutated", "refused", "undetermined")
    }
    limits = ["each object is taken as written, as a request to create it: the API server fills in defaults before "
              "it asks a policy, and reads the object back into its kind between two mutations"]  # fmt: skip
    if afterwards:
        limits.append("a rule with targets is read for each object given, against the other objects given: a cluster "
                      "has more objects than these files, and there such a rule needs a controller")  # fmt: skip
    text = "".join("---\n" + dump_yaml(o) for o in left)
    for h in existing_rows:
        if h["outcome"] == "mutated":
            said = f"# {h['kind']}/{h['name']} as {h['policy']} / {h['rule']} leaves it once {h['when']} is admitted"
            text += "---\n" + sanitize.one_line(said) + "\n" + dump_yaml(h["left"])
    if a.output:
        Path(a.output).write_bytes(text.encode("utf-8"))
    if a.format != "text":
        body: dict[str, Any] = {"summary": {"objects": len(rows), "policies": len(policies), **counts},
                                "objects": rows, "notes": notes, "limits": limits}  # fmt: skip
        if afterwards:
            body["summary"]["existing"] = later
            body["existing"] = existing_rows
        _emit({**body, "output": a.output} if a.output else {**body, "left": left}, fmt)
    else:
        if a.diff:
            _tprint("\n".join(diffs))
        elif not a.output:
            _tprint(text.rstrip("\n"))
        say = print if a.output or a.diff else (lambda line: print(line, file=sys.stderr))
        for r in rows:
            if r["outcome"] in {"refused", "undetermined"}:
                where = f"{r['kind']}/{r['name']}"
                say(sanitize.one_line(f"{r['outcome']}: {where}: {'; '.join(r.get('why', []))}"))
        say(f"{len(rows)} objects: " + ", ".join(f"{n} {word}" for word, n in sorted(counts.items())))
        for h in existing_rows:
            if h["outcome"] != "mutated":
                where = f"{h.get('kind', 'the rule')}/{h.get('name', '')} once {h['when']} is admitted"
                say(sanitize.one_line(f"{h['outcome']}: {h['policy']} / {h['rule']}: {where}: {h.get('why', '')}"))
        if afterwards:
            say(f"rules with targets: {later['mutated']} objects changed once another is admitted, "
                f"{later['refused']} refused, {later['undetermined']} not determined")  # fmt: skip
        for line in [*notes, *limits]:
            say(sanitize.one_line(f"note: {line}"))
    refused = counts.get("refused") or later["refused"]
    return 1 if refused else 5 if counts.get("undetermined") or later["undetermined"] else 0


def _policy_admit(a: argparse.Namespace, fmt: str) -> int:
    from kube_noob import kyverno_compile as kc
    from kube_noob import kyverno_mutate as km
    from kube_noob import vap

    given = _objects_of(_yaml_files(a.policy))
    native = [d for d in given if isinstance(d, dict) and str(d.get("apiVersion", "")).startswith(kc.ADMISSION[:28])]
    excepting, notes = _policy_exceptions(a.exceptions, given)
    left_out: list[Any] = []
    for d in given:
        if kc.is_legacy(d):
            for c in kc.compile_policy(d, exceptions=excepting):
                native += c.objects
                if not c.objects:
                    left_out.append(c)
                    notes.append(f"{c.policy} / {c.rule} is not compiled, so it decides nothing here: {c.refused}")
            changing = [r for r, _ in km.autogen_rules(d) if not r["mutate"].get("targets")]
            if changing:
                name = (d.get("metadata") or {}).get("name")
                notes.append(f"{name} has {len(changing)} mutate rules, which Kyverno asks first and are not asked "
                             "here: `policy mutate` says what they leave of an object")  # fmt: skip
    policies = [d for d in native if d.get("kind") == "ValidatingAdmissionPolicy"]
    bindings = [d for d in native if d.get("kind") == "ValidatingAdmissionPolicyBinding"]
    if not policies and not left_out:
        raise ConfigError("no ValidatingAdmissionPolicy and no compiled Kyverno rule among the policy files")
    manifests = _objects_of(_yaml_files(a.file))
    beside = [d for d in given if not kc.is_legacy(d) and d not in native]
    rows = vap.admit(manifests, policies, bindings, not a.no_pods, beside)
    if not rows:
        raise ConfigError("no object among the manifests")
    for r in rows:
        # A rule that is not compiled might have refused this very object: that it is allowed is then not known.
        missing = [c for c in left_out if c.action == "Enforce" and km._may_share(c.kinds, [str(r["kind"])])]
        if missing and r["outcome"] != "denied":
            r["outcome"] = "undetermined"
            r["notDetermined"] = [*r.get("notDetermined", []),
                                  *(f"{c.policy} / {c.rule} is for this kind and is not compiled: {c.refused}"
                                    for c in missing)]  # fmt: skip
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
    body = {"summary": {"objects": len(rows), "policies": len(policies), "bindings": len(bindings), **counts},
            "objects": rows, "notes": notes,
            "limits": ["decided on each object as written: the API server fills in defaults and writes some values "
                       "its own way (a memory of 1024Mi becomes 1Gi) before it asks a policy",
                       "each object is a request to create it: an update or a delete is not asked about"]}  # fmt: skip
    if a.format != "text":
        _emit(body, fmt)
    else:
        for r in rows:
            name = f"{r['kind']}/{r['name']}" + (f" in {r['namespace']}" if r["namespace"] else "")
            _tprint(sanitize.one_line(f"{r['outcome']}: {name}" + (f" ({r['of']})" if r.get("of") else "")))
            for v in r.get("refusedBy", []):
                _tprint("    " + sanitize.one_line(f"{v['policy']}: {v['message']}"))
            for why in r.get("notDetermined", []):
                _tprint("    " + sanitize.one_line(f"not determined: {why}"))
        for line in [*notes, *body["limits"]]:
            _tprint(sanitize.one_line(f"note: {line}"))
    return 1 if counts.get("denied") else 5 if counts.get("undetermined") else 0


def _policy_ready(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob policy ready` (G673)."""
    from kube_noob import policy_ready
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    if not 1 <= a.days <= 365:
        raise ConfigError("--days is a number of days, from 1 to 365")
    with _whole_cluster("policy ready"):
        read = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
        refuse_if_no_objects([d for _, docs in read for d in docs])
        seen = policy_ready.read_log(line for f in a.audit_log for line in _lines(f)) if a.audit_log else None
        report = policy_ready.report(read, seen, a.days, a.every_api_server, a.complete, a.accept)
    _tprint(policy_ready.text(report)) if a.format == "text" else _emit(report, fmt)
    return policy_ready.exit_code(report)


def _policy_default_deny(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob policy default-deny` (G674)."""
    from kube_noob import isolate
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.containment import observed
    from kube_noob.yamlio import load_documents

    _check_cni(a.cni)
    target = Path(a.output_dir) if a.output_dir else None
    if target is not None and target.exists() and (not target.is_dir() or any(target.iterdir())):
        raise ConfigError(
            f"-o {target} is there and not empty: give a new directory, so that no old step is among them"
        )
    for f in a.flows:
        if not Path(f).is_file():
            raise ConfigError(f"--flows names one file of flow records: {f}")
    with _whole_cluster("policy default-deny"):
        read = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
        refuse_if_no_objects([d for _, docs in read for d in docs])
        logs = []
        for f in a.flows:
            with Path(f).open("rb") as handle:
                logs.append(observed.read(f, handle))
        report, files = isolate.report(
            read,
            logs,
            (a.window_start, a.window_end),
            a.flows_unfiltered,
            a.egress,
            a.only_namespaces,
            a.cni,
            a.complete,
            a.accept,
        )
    if target is not None and files:
        (target / "undo").mkdir(parents=True, exist_ok=True)
        for name, body in files.items():
            (target / name).write_text(body, encoding="utf-8")
    where = str(target) if target is not None and files else ""
    _tprint(isolate.text(report, where)) if a.format == "text" else _emit({**report, "written": where or None}, fmt)
    return isolate.exit_code(report)


def _kyverno_inputs(a: argparse.Namespace, s: Settings) -> tuple[list[Any], Any, tuple[str, ...], str]:
    """The policies, where the objects come from, the namespaces left alone, and the time of the run
    (`policy materialize`, `policy cleanup`, G658). Policies and manifests are read as kubectl and Kyverno read
    YAML, so that an unquoted ``n`` or ``0o17`` is here what it is to them."""
    from kube_noob import kyverno_compile as kc
    from kube_noob import kyverno_generate as kg
    from kube_noob import kyverno_vars as kv
    from kube_noob.yamlio import fmt_path, load_documents

    def read(paths: list[str]) -> list[Any]:
        found: list[Any] = []
        for name, text in _yaml_files(paths):
            for d in load_documents(text, as_kubectl=True):
                if d.duplicate_keys:
                    # kubectl takes the last of the two and Kyverno's command line skips the policy: the file
                    # does not say one thing, and no answer follows from it.
                    path, line = d.duplicate_keys[0]
                    raise ConfigError(f"{name} line {line}: the key {fmt_path(path)} is there twice")
                found.append(d.data)
        return found

    policies = read(a.policy)
    if a.at is not None:
        try:
            kv._time(a.at)
        except (kv.KyvernoError, kv.NotFollowed) as exc:
            raise ConfigError(f"--at takes a time as RFC 3339, such as 2026-01-01T00:00:00Z, not {a.at!r}") from exc
    skipped = tuple(
        n for said in a.exclude_namespaces for n in (kc.KYVERNO_SKIPS if said == "kyverno-defaults" else [said])
    )
    if a.file and (a.cluster_enabled or a.context):
        raise ConfigError("pass -f files, or --cluster-enabled with or without --context, not both")
    if a.file:
        # `policy scan` asks as `kyverno apply` does, to which an object without a namespace is one of `default`.
        fallback = "default" if a.policy_cmd == "scan" else ""
        source: Any = kg.FileSource(read(a.file), getattr(a, "namespace", "") or fallback)
        if not source.objects:
            raise ConfigError("no object among the manifests")
    else:
        if not s.cluster.enabled:
            raise ConfigError("pass -f with manifests, or --cluster-enabled to read the cluster (read-only)")
        from kube_noob import impact
        from kube_noob.debug.cluster import get_backend

        if a.context:
            s = s.model_copy(update={"cluster": s.cluster.model_copy(update={"context": a.context})})
        source = kg.LiveSource(impact.LiveWorld(get_backend(s)))
    return policies, source, skipped, a.at


def _policy_scan(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    """`kube-noob policy scan` (G662)."""
    from kube_noob import kyverno_compile as kc
    from kube_noob import kyverno_scan as ks
    from kube_noob import kyverno_vars as kv
    from kube_noob import vap
    from kube_noob.yamlio import dump_yaml

    policies, source, skipped, now = _kyverno_inputs(a, s)
    if a.complete and not a.file:
        raise ConfigError("--complete is about files (-f): a cluster holds all it has")
    excepting, notes = _policy_exceptions(a.exceptions, policies)
    options = ks.Options(a.complete, now, skipped, tuple(excepting))
    try:
        report = ks.scan(policies, source, options)
    except kc.Refused as exc:
        raise ConfigError(str(exc)) from exc
    if not report["rules"]:
        raise ConfigError("no validate rule of a kyverno.io ClusterPolicy or Policy among the policy files")
    if a.report:
        seconds = kv._instant(kv._time(now)) // 1_000_000_000 if now else None
        made = ks.policy_reports(report, a.report_api, seconds)
        Path(a.report).write_bytes("".join("---\n" + dump_yaml(r) for r in made).encode("utf-8"))
    summary = report["summary"]
    notes = [*notes, *report["missed"]]
    limits = ["asked as Kyverno's background scan asks: each object as one that is made now, by nobody"]
    if not source.live:
        limits.append("decided on each object as written: the API server fills in defaults before anybody asks")
    rows = []
    for x in report["results"]:
        meta = vap.meta(x.object)
        called = str(meta.get("name") or f"{meta.get('generateName')}*")
        row = {"policy": x.policy, "rule": x.rule, "result": x.word, "kind": str(x.object.get("kind")),
               "name": called, "namespace": str(meta.get("namespace") or "")}  # fmt: skip
        if x.message:
            row["message"] = x.message
        rows.append(row)
    if a.format != "text":
        body: dict[str, Any] = {"summary": summary, "results": rows, "rules": report["rules"],
                                "notes": notes, "limits": limits}  # fmt: skip
        if report["unread"]:
            body["notRead"] = report["unread"]
        _emit({**body, "report": a.report} if a.report else body, fmt)
        return ks.exit_code(report)
    for r in rows:
        if r["result"] in {"fail", "warn", "error", "undetermined"}:
            where = f"{r['kind']}/{r['name']}" + (f" in {r['namespace']}" if r["namespace"] else "")
            word = "not determined" if r["result"] == "undetermined" else r["result"]
            _tprint(sanitize.one_line(f"{word}: {where}: {r['policy']} / {r['rule']}: {r.get('message', '')}"))
    for line in report["unread"]:
        _tprint(sanitize.one_line(f"not read: {line}"))
    idle = [f"{r['policy']} / {r['rule']}" for r in report["rules"] if not r["objects"] and "notRead" not in r]
    if idle:
        shown = ", ".join(idle[:8]) + (f" and {len(idle) - 8} more" if len(idle) > 8 else "")
        _tprint(sanitize.one_line(f"looked at no object: {shown}"))
    said = ", ".join(f"{summary[w]} {'not determined' if w == 'undetermined' else w}" for w in ks.WORDS if summary[w])
    _tprint(f"{summary['rules']} rules of {summary['policies']} policies on {summary['source']}: {said or 'no result'}")
    if a.report:
        _tprint(f"wrote {a.report}; nothing is applied")
    for line in [*notes, *limits]:
        _tprint(sanitize.one_line(f"note: {line}"))
    return ks.exit_code(report)


def _policy_materialize(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    """`kube-noob policy materialize` (G658)."""
    import dataclasses

    from kube_noob import kyverno_generate as kg
    from kube_noob.yamlio import dump_yaml

    policies, source, skipped, now = _kyverno_inputs(a, s)
    if a.complete and not a.file:
        raise ConfigError("--complete is about files (-f): a cluster holds all it has")
    excepting, about = _policy_exceptions(a.exceptions, policies)
    options = kg.Options(kyverno_labels=a.kyverno_labels, now=now, skip_namespaces=skipped, complete=a.complete,
                         exceptions=tuple(excepting))  # fmt: skip
    report = kg.materialize(policies, source, options)
    if not report["summary"]["rules"]:
        raise ConfigError("no generate rule of a kyverno.io ClusterPolicy or Policy among the policy files")
    checked = kg.check(report, source) if a.check else None
    written: list[str] | None = None
    if a.output_dir:
        try:
            written = kg.write(report, a.output_dir, dump_yaml)
        except FileExistsError as exc:
            raise ConfigError(f"{exc} is there already: nothing is overwritten, give an empty directory") from exc
        except ValueError as exc:
            raise ConfigError(f"nothing is written: {exc}") from exc
    rows = [dataclasses.asdict(r) for r in report["rows"]]
    summary = (checked or report)["summary"]
    if a.format != "text":
        body: dict[str, Any] = {"summary": summary, "rules": report["rules"], "triggers": rows}
        if report["unread"]:
            body["notRead"] = report["unread"]
        if about:
            body["notes"] = about
        if checked is not None:
            body["resources"] = checked["resources"]
        if written is not None:
            body["output"] = {"directory": a.output_dir, "files": written}
            for row in rows:
                row.pop("objects")
        _emit(body, fmt)
        return kg.exit_code(report, checked)
    quiet = bool(a.output_dir or a.check)
    if not quiet:
        _tprint("".join("---\n" + dump_yaml(o) for r in report["rows"] for o in r.objects).rstrip("\n"))
    say = print if quiet else (lambda line: print(line, file=sys.stderr))
    for r in report["rows"]:
        if r.outcome != "generated" or r.unwritten:
            what = {"refused": "not determined", "error": "Kyverno has an error", "nothing": "nothing"}.get(
                r.outcome, r.outcome
            )
            kinds = "/".join(sorted({str(x["kind"]) for x in r.unwritten}))
            noted = f", {len(r.unwritten)} {kinds} not written" if r.unwritten else ""
            say(sanitize.one_line(f"{what}: {r.policy} / {r.rule} on {r.trigger}{noted}: {r.reason}".rstrip(": ")))
    for line in report["unread"]:
        say(sanitize.one_line(f"not read: {line}"))
    for entry in (checked or {}).get("resources", []):
        if entry["state"] != "present":
            where = f"{entry['kind']}/{entry['namespace'] + '/' if entry['namespace'] else ''}{entry['name']}"
            word = {"notDetermined": "not determined", "driftedUnsynchronized": "differs",
                    "additions": "present, with additions"}.get(entry["state"], entry["state"])  # fmt: skip
            said = f"{word}: {where} ({entry['policy']} / {entry['rule']} on {entry['trigger']})"
            say(sanitize.one_line(said + (f": {entry['reason']}" if entry.get("reason") else "")))
    for rule in report["rules"]:
        if rule["refused"]:
            say(sanitize.one_line(f"rule not followed: {rule['policy']} / {rule['rule']}: {rule['refused']}"))
        for note in rule["notes"]:
            say(sanitize.one_line(f"note: {rule['policy']} / {rule['rule']}: {note}"))
    for line in about:
        say(sanitize.one_line(f"note: {line}"))
    say(
        f"{summary['rules']} generate rules on {summary['triggers']} triggers from {summary['source']}: "
        f"{summary['objects']} resources generated, {summary['nothing']} triggers with nothing to generate, "
        f"{summary['errors']} where Kyverno has an error, {summary['notDetermined']} not determined"
        + (
            f", {summary['notWritten']} not written (a Secret, or a copy of what the cluster read masks)"
            if summary["notWritten"]
            else ""
        )
    )
    if checked is not None:
        say(
            f"checked: {summary['present']} present, {summary['missing']} missing, {summary['drifted']} drifted, "
            f"{summary['additions']} present with additions, "
            f"{summary['driftedUnsynchronized']} differing where the rule does not synchronize"
        )
    if written is not None:
        say(f"wrote {len(written)} files under {a.output_dir}; nothing is applied")
    return kg.exit_code(report, checked)


def _policy_cleanup(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    """`kube-noob policy cleanup` (G658)."""
    import dataclasses
    import datetime as dt

    from kube_noob import kyverno_cleanup as kcl

    if a.at is None:
        a.at = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    policies, source, skipped, now = _kyverno_inputs(a, s)
    _policy_shapes([p for p in policies if kcl.is_cleanup(p)])
    if a.complete and not a.file:
        raise ConfigError("--complete is about files (-f): a cluster holds all it has")
    report = kcl.dry_run(policies, source, now, skipped, not a.no_ttl, a.namespace, a.complete)
    summary = report["summary"]
    has_ttl = any(r.policy.startswith("the label") for r in report["rows"])
    if not summary["policies"] and not has_ttl:
        raise ConfigError("no CleanupPolicy or ClusterCleanupPolicy among the policy files, and no TTL label")
    if a.format != "text":
        body = {"summary": summary, "policies": report["policies"],
                "objects": [dataclasses.asdict(r) for r in report["rows"]]}  # fmt: skip
        if report["unread"]:
            body["notRead"] = report["unread"]
        _emit(body, fmt)
        return kcl.exit_code(report)
    words = {"delete": "would delete", "keep": "keeps", "error": "Kyverno has an error", "refused": "not determined"}
    for r in report["rows"]:
        line = f"{words[r.outcome]}: {r.object} ({r.policy})" + (f": {r.reason}" if r.reason else "")
        _tprint(sanitize.one_line(line))
    for line in report["unread"]:
        _tprint(sanitize.one_line(f"not read: {line}"))
    for p in report["policies"]:
        if p["refused"]:
            _tprint(sanitize.one_line(f"policy not followed: {p['policy']}: {p['refused']}"))
    _tprint(
        f"a run at {summary['at']} would delete {summary['wouldDelete']} objects and keep {summary['kept']}; "
        f"{summary['errors']} where Kyverno has an error, {summary['notDetermined']} not determined. "
        "Nothing is deleted."
    )
    return kcl.exit_code(report)


def _policy_migrate(a: argparse.Namespace, fmt: str) -> int:
    from kube_noob import kyverno_migrate

    report = kyverno_migrate.check_files(_yaml_files(a.file), drafts=not a.no_drafts)
    written = _write_migration(report, a.output_dir) if a.output_dir else None
    if a.format != "text":
        _emit({**report, **({"output": {"directory": a.output_dir, "files": written}} if a.output_dir else {})}, fmt)
    else:
        _print_migrate(report, show_files=written is None)
        if written is not None:
            print(f"wrote {written} files under {a.output_dir}")
    return 1 if kyverno_migrate.failing(report, a.fail_on) else 0


def _snapshot_from_args(a: argparse.Namespace, s: Settings) -> dict[str, Any]:
    from kube_noob import drift
    from kube_noob.audit import exceptions as exc

    rev = exc.review(_read(a.exceptions)) if a.exceptions else None
    platform = a.platform or s.default_platform or "kubernetes"
    if a.live:
        if a.file:
            raise ConfigError("pass -f manifests or --live, not both")
        if not s.cluster.enabled:
            raise ConfigError("--live needs read-only cluster access: pass --cluster-enabled or set cluster.enabled")
        from kube_noob.debug.cluster import get_backend

        objects, not_read = drift.collect_live(get_backend(s), a.namespaces or list(s.posture.namespaces))
        for line in not_read[:5]:
            print(f"not read: {line}", file=sys.stderr)
        return drift.snapshot(
            objects, source="live", platform=platform, version=a.pversion, exceptions=rev, not_read=not_read
        )
    if not a.file:
        raise ConfigError("pass the manifests with -f (repeat for several), or --live with --cluster-enabled")
    if a.namespaces:
        raise ConfigError("-n works with --live; with -f every namespace in the files is recorded")
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    docs = load_documents("\n---\n".join(_read(f) for f in a.file))
    # A snapshot of "0 objects, 0 findings" is a baseline every later diff is measured against, and it was
    # written for an empty file, a comment and a Helm values file (G443).
    refuse_if_no_objects(docs)
    return drift.snapshot(
        (d.data for d in docs), source="manifests", platform=platform, version=a.pversion, exceptions=rev
    )


def _print_drift(rep: dict[str, Any]) -> None:
    from kube_noob import drift

    _tprint(drift.markdown(rep))


def _posture_drift(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob import drift
    from kube_noob.audit.exceptions import ExceptionsError

    try:
        if a.posture_cmd == "diff":
            rep = drift.diff(drift.load(Path(a.old)), drift.load(Path(a.new)))
            if a.markdown:
                Path(a.markdown).write_text(sanitize.defuse_workflow_commands(drift.markdown(rep)), encoding="utf-8")
            _write_html(a.html, rep)
            _print_drift(rep) if a.format == "text" else _emit(rep, fmt)
            return 1 if rep.get("verdict") == "undetermined" else 0
        snap = _snapshot_from_args(a, s)
        if a.posture_cmd == "snapshot":
            out = Path(a.output)
            out.write_text(json_document(snap, sort_keys=True), encoding="utf-8")
            out.chmod(0o600)
            summary = {"output": str(out), "objects": len(snap["objects"]), "findings": len(snap["findings"])}
            if a.format == "text":
                n_obj, n_find = summary["objects"], summary["findings"]
                _tprint(f"wrote {out}: {n_obj} objects, {n_find} findings (hashes, no values)")
            else:
                _emit(summary, fmt)
            return 0
        state = Path(a.state_dir) if a.state_dir else s.data_dir / "posture"
        rep, paths = drift.write_report(state, snap, a.keep or s.posture.keep)
        _write_html(a.html, rep)
        if a.format == "text":
            _print_drift(rep)
            _tprint(f"\nwrote {paths['report']} and {paths['markdown']}")
        else:
            _emit({**rep, "files": {k: str(v) for k, v in paths.items()}}, fmt)
        return 1 if rep.get("verdict") == "undetermined" else 0
    except (drift.DriftError, ExceptionsError) as exc:
        raise ConfigError(str(exc)) from exc


def _posture_reach(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob import attack_paths as ap
    from kube_noob import blast_radius as br

    try:
        if a.live:
            if a.file:
                raise ConfigError("pass -f manifests or --live, not both")
            if not s.cluster.enabled:
                raise ConfigError(
                    "--live needs read-only cluster access: pass --cluster-enabled or set cluster.enabled"
                )
            if a.whole_bundle:
                raise ConfigError("--whole-bundle is for -f files; a live read says itself what it could not read")
            from kube_noob.debug.cluster import get_backend

            inv = ap.collect_live(get_backend(s), a.read_namespaces)
            out = br.reach(inv, a.workload, a.namespace, live=True, namespaces_read=a.read_namespaces)
        else:
            if not a.file:
                raise ConfigError("pass the manifests with -f (repeat for several), or --live with --cluster-enabled")
            if a.read_namespaces:
                raise ConfigError("--read-namespace works with --live; with -f every namespace in the files is read")
            out = br.reach_manifests(
                "\n---\n".join(_read(f) for f in a.file), a.workload, a.namespace, whole_bundle=a.whole_bundle
            )
    except (ap.ScanError, br.ReachError) as exc:
        raise ConfigError(str(exc)) from exc
    if a.format == "text":
        _tprint(br.render_text(out))
    elif a.format == "mermaid":
        print(br.to_mermaid(out))
    else:
        _emit(out, fmt)
    if not a.require_complete:
        return 0
    # Incomplete is a leg not determined, a truncated graph, file input not asserted whole -- and anything at all
    # under notRead, refused or absent: a front to a Service the files do not carry in another namespace is not in
    # this workload's graph, and the answer still did not read everything it was given (G276).
    if not out["complete"] or out["notRead"]:
        total = len(out["notRead"]) + int(out.get("notReadWithheld", 0))
        if total:
            refused = len(out["refused"]) + int(out.get("refusedWithheld", 0))
            print(f"incomplete: {total} object(s) not read, {refused} of them refused; see notRead", file=sys.stderr)
        return 5
    return 0


def _posture_tripwires(a: argparse.Namespace, fmt: str) -> int:
    from kube_noob import attack_paths as ap
    from kube_noob.containment import profile, tripwires
    from kube_noob.yamlio import load_documents

    for flag, value in (("--enforce-template", a.enforce_template), ("--enforce-mode", a.enforce_mode)):
        if value is not None and not a.enforce:
            raise ConfigError(f"{flag} needs --enforce: without it the output is the monitor-only Falco rules")
    guard = _guard_mode(a)
    if not a.file:
        raise ConfigError("pass the manifests with -f (repeat for several)")
    prof = profile.load(_read(a.profile)) if a.profile else profile.Profile()
    docs = load_documents("\n---\n".join(_read(f).removeprefix("\ufeff") for f in a.file))
    try:
        ap.refuse_if_no_objects(docs)
    except ap.ScanError as exc:
        raise ConfigError(str(exc)) from exc
    if guard:
        return _posture_guard(a, guard, [d.data for d in docs])
    if a.enforce:
        return _posture_enforce(a, [d.data for d in docs], prof)
    plan = tripwires.compile_documents([d.data for d in docs], prof, canary=a.canary)
    if a.format == "json":
        _emit(plan, fmt)
    else:
        _write_document(tripwires.render(plan))
    return 0


def _guard_mode(a: argparse.Namespace) -> str:
    """Which guardrail `posture tripwires` writes (G540): "tamper", "exec" or "" for the Falco rules or --enforce."""
    chosen = [name for name, on in (("tamper", a.tamper_guard), ("exec", a.exec_gate)) if on]
    if len(chosen) > 1:
        raise ConfigError("--tamper-guard and --exec-gate write different files: give one")
    if chosen and (a.enforce or a.canary):
        raise ConfigError(
            f"--{'tamper-guard' if chosen[0] == 'tamper' else 'exec-gate'} writes no Falco rules or "
            "Tetragon policies: it takes neither --enforce nor --canary"
        )
    if a.guard_enforce and chosen != ["tamper"]:
        raise ConfigError("--guard-enforce needs --tamper-guard")
    if a.break_glass_group is not None and not chosen:
        raise ConfigError("--break-glass-group needs --tamper-guard or --exec-gate")
    if chosen:
        from kube_noob.containment import guardrails

        guardrails.check_group(a.break_glass_group)
    return chosen[0] if chosen else ""


def _posture_guard(a: argparse.Namespace, which: str, data: list[Any]) -> int:
    """`posture tripwires --tamper-guard` or `--exec-gate` (G540): a plan and a file, written and never applied."""
    from kube_noob.containment import guardrails

    if which == "tamper":
        plan = guardrails.tamper_guard(data, a.break_glass_group, enforce=a.guard_enforce)
        text = guardrails.render_tamper(plan)
        uncovered = [n for n in plan["notCovered"] if n["what"]]
        if uncovered:
            print("; ".join(n["reason"] for n in uncovered), file=sys.stderr)
    else:
        plan = guardrails.exec_gate(data, a.break_glass_group)
        text = guardrails.render_exec(plan)
        print(
            f"{len(plan['holders'])} grant(s) of exec, attach or port-forward listed; CONNECT: no admission policy "
            "written (its support was not established offline)",
            file=sys.stderr,
        )
    if a.format == "json":
        _emit(plan, "json")
    else:
        _write_document(text)
    return 0


def _posture_enforce(a: argparse.Namespace, data: list[Any], prof: Any) -> int:
    """`posture tripwires --enforce` (G525): runtime enforcement policy generation. Writes text and nothing else; a
    run that cannot establish every reviewed workload's identity and scope, or would generate nothing, writes nothing
    and exits 2. A workload left out for its verdict or its injected containers is listed, here and in the file."""
    from kube_noob.containment import tripwires

    templates = tripwires.choose_templates(a.enforce_template)
    mode = a.enforce_mode or tripwires.DEFAULT_MODE
    plan = tripwires.compile_enforcement(data, prof, templates, mode=mode, canary=a.canary)

    def listed(rows: list[dict[str, str]]) -> str:
        shown = [f"{tripwires._safe(r['workload'])}: {r['reason']}" for r in rows[:20]]
        return "; ".join(shown) + (f"; and {len(rows) - len(shown)} more" if len(rows) > len(shown) else "")

    if plan["refused"]:
        raise ConfigError(
            "runtime enforcement policy generation refused: the identity or scope of "
            f"{len(plan['refused'])} reviewed workload(s) cannot be established, and nothing was written -- "
            + listed(plan["refused"])
            + ". Review fewer workloads with -f, or give each its own namespace, labels and selector"
        )
    if not plan["policies"]:
        raise ConfigError(
            "runtime enforcement policy generation refused: no reviewed workload got a policy, and an empty file "
            "must not read as enforcement in place"
            + (f" -- {listed(plan['notGenerated'])}" if plan["notGenerated"] else "")
        )
    if plan["notGenerated"]:
        print(
            f"{len(plan['notGenerated'])} workload(s) got no enforcement policy: {listed(plan['notGenerated'])}",
            file=sys.stderr,
        )
    if mode == "enforce":
        print(
            "policy-mode enforce: these policies kill and override. Their scope was "
            + tripwires._SCOPE_CHECKED
            + f". {tripwires._CONFIRM_MODE[0].upper()}{tripwires._CONFIRM_MODE[1:]}.",
            file=sys.stderr,
        )
    print(
        f"policy-mode {mode}; policies per kernel function (kube-noob's limit is {tripwires.MAX_PER_HOOK}): "
        + ", ".join(f"{call} {n}" for call, n in plan["policiesPerHook"].items()),
        file=sys.stderr,
    )
    if a.format == "json":
        _emit(plan, "json")
    else:
        _write_document(tripwires.render_enforcement(plan))
    return 0


def _posture_harden(a: argparse.Namespace, fmt: str) -> int:
    """`posture harden` (G530): runtime profile synthesis. Proposes files and applies nothing; a container whose
    evidence is not complete gets none and is listed with the reason. Exit 5 when no file at all is proposed."""
    from kube_noob import attack_paths as ap
    from kube_noob import limits
    from kube_noob.containment import harden, sensors
    from kube_noob.yamlio import load_documents

    if not a.file:
        raise ConfigError("pass the manifests with -f (repeat for several)")
    if not a.sensor_events:
        raise ConfigError("profiles are written from what a sensor recorded: give its output with --sensor-events FILE")
    for f in a.sensor_events:
        if not Path(f).is_file():
            raise ConfigError(f"--sensor-events names one file of sensor events: {f}")
    if a.collected_at and not a.canary:
        raise ConfigError("--collected-at says when the manifests were collected, for --canary to count from")
    out_dir = Path(a.out) if a.out else None
    if out_dir is not None:
        # A symbolic link is refused whatever it points at, a dangling one included: the files would be written
        # through it, somewhere the command line does not name (rt34 L2).
        if out_dir.is_symlink():
            raise ConfigError(
                "--out names a symbolic link: give the directory itself, so nothing is written through one"
            )
        if (out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir()))) or _is_an_input(out_dir, a.file):
            raise ConfigError(
                "--out names a directory that does not exist yet, or an empty one: nothing is overwritten"
            )
    docs = load_documents("\n---\n".join(_read(f).removeprefix("\ufeff") for f in a.file))
    try:
        ap.refuse_if_no_objects(docs)
    except ap.ScanError as exc:
        raise ConfigError(str(exc)) from exc
    with contextlib.ExitStack() as opened:
        streams: list[Iterable[str]] = [
            limits.timed_lines(
                opened.enter_context(Path(f).open(encoding="utf-8-sig", errors="replace")),
                f"reading the sensor events {f}",
            )
            for f in a.sensor_events
        ]
        sensed = sensors.read(itertools.chain.from_iterable(streams))
    images = []
    if a.image_layout:
        from kube_noob.build import oci

        for d in a.image_layout:
            if not Path(d).is_dir():
                raise ConfigError(f"--image-layout names a directory holding an OCI image layout: {d}")
            try:
                images.extend(oci.filesystems(Path(d)))
            except oci.LayoutError as exc:
                raise ConfigError(f"--image-layout {d}: {exc}") from exc
    plan = harden.compile_profiles(
        [d.data for d in docs],
        sensed,
        images,
        canary=a.canary,
        collected_at=a.collected_at,
        mode=a.profile_mode,
        syscall_policies=tuple(dict.fromkeys(a.syscall_policy)),
    )
    proposed = len(plan["seccomp"]) + len(plan["execAllowlist"])
    too_long = [n for n in plan["notGenerated"] if n["reason"].startswith(harden._PATH_TOO_LONG)]
    if not proposed and too_long:
        raise ConfigError(
            f"no profile can be written: {too_long[0]['reason']} ({harden._safe(too_long[0]['workload'])})"
        )
    written: list[str] = []
    if out_dir is not None and proposed:
        written = _write_all_or_nothing(out_dir, harden.files(plan))
    if a.format == "yaml":
        # Every string quoted, as the policies are: a container named 1e3 or yes must read back as a string under
        # YAML 1.1 too (rt34 L1).
        import yaml

        from kube_noob.containment import tripwires

        _write_document(
            yaml.dump(plan, Dumper=tripwires._PolicyDumper, sort_keys=False, default_flow_style=False, width=4096)
        )
    elif a.format == "json":
        _emit(plan, fmt)
    else:
        lines = list(plan["header"])
        lines += [
            f"seccomp profile: {s['workload']} container {s['container']}: {s['syscalls']} syscall(s) ({s['abi']}), "
            f"localhostProfile {s['localhostProfile']}, sha256:{s['sha256']}"
            for s in plan["seccomp"]
        ]
        lines += [
            f"executable allowlist: {p['workload']} container {p['container']}: "
            f"{p['policy']['metadata']['name']} (monitor)"
            for p in plan["execAllowlist"]
        ]
        lines += [f"written: {out_dir / rel}" for rel in written] if out_dir is not None else []
        if out_dir is None and proposed:
            lines.append("no file was written: give --out DIR to write them, or --format json for the plan")
        print("\n".join(lines))
    if a.profile_mode == "enforce" and plan["seccomp"]:
        print(
            "--profile-mode enforce: under these profiles a call the window did not record fails with EPERM. Run "
            "the log-mode profiles first and read what they log.",
            file=sys.stderr,
        )
    done = plan["summary"]
    # Always, on stderr: a run that proposed some files and left containers out must not read as a whole one.
    print(
        f"{done['proposed']} file(s) proposed ({done['seccompProfiles']} seccomp, {done['execAllowlists']} "
        f"allowlist); {done['containersNotGenerated']} container(s) or workload(s) not generated (see notGenerated)",
        file=sys.stderr,
    )
    if not proposed:
        print(
            "no profile is proposed: the evidence supports none (see refused and notGenerated); nothing was written",
            file=sys.stderr,
        )
        return 5
    return 0


def _write_all_or_nothing(out_dir: Path, files: dict[str, str]) -> list[str]:
    """Every file under ``out_dir``, or none of them: written into a new directory beside it and renamed into place,
    so a write that fails part-way leaves ``out_dir`` as it was, absent or empty (rt34 M3). The rename is the check
    as well: it fails on a directory that gained a file since it was looked at."""
    import shutil
    import tempfile

    parent = out_dir.parent
    if not parent.is_dir():
        raise ConfigError(f"--out: the directory to create it in is not there: {parent}")
    staged = Path(tempfile.mkdtemp(prefix=".kube-noob-harden-", dir=parent))
    try:
        for rel, text in sorted(files.items()):
            target = staged / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        staged.chmod(0o755)
        try:
            os.rename(staged, out_dir)  # onto nothing, or onto an empty directory; never onto one that holds a file
        except OSError as exc:
            raise ConfigError(f"--out could not be put in place, and nothing was written: {exc}") from exc
    except BaseException:
        shutil.rmtree(staged, ignore_errors=True)
        raise
    return sorted(files)


def _posture_netpol(a: argparse.Namespace, fmt: str) -> int:
    """`posture netpol` (G529): what the NetworkPolicies allow against what a flow source observed, and a
    least-privilege proposal written to a file and nowhere else. A reviewed workload whose policies cannot be
    evaluated refuses the run (exit 2) before anything is printed or written."""
    from kube_noob import attack_paths as ap
    from kube_noob.containment import observed, tripwires
    from kube_noob.yamlio import load_documents

    if not a.file:
        raise ConfigError("pass the manifests with -f (repeat for several)")
    if (a.window_start is None) != (a.window_end is None):
        raise ConfigError("a window has a start and an end: give --window-start and --window-end together")
    _check_cni(a.cni)
    target = Path(a.write_policy) if a.write_policy else None
    if target is not None and (a.write_policy == "-" or target.is_dir() or _is_an_input(target, [*a.file, *a.flows])):
        raise ConfigError("--write-policy names a file to write, not standard input, a directory or one of the inputs")
    if target is not None:
        # A file that does not exist yet is no input today and is one tomorrow: written inside a directory given
        # with -f, the next run reads the proposal as a policy in force (rt35 L1).
        real = target.resolve()
        for given in a.file:
            if given != "-" and Path(given).is_dir() and Path(given).resolve() in real.parents:
                raise ConfigError(
                    f"--write-policy {target} is inside {given}, which -f reads: the next run would read the proposal "
                    "as a policy in force; write it somewhere else"
                )
    for f in a.flows:
        if not Path(f).is_file():
            raise ConfigError(f"--flows names one file of flow records: {f}")
    docs = load_documents("\n---\n".join(_read(f).removeprefix("\ufeff") for f in a.file))
    try:
        ap.refuse_if_no_objects(docs)
    except ap.ScanError as exc:
        raise ConfigError(str(exc)) from exc
    logs = []
    for f in a.flows:
        with Path(f).open("rb") as handle:
            logs.append(observed.read(f, handle))
    window = (a.window_start, a.window_end) if a.window_start is not None else None
    doc = observed.compile_documents(
        [d.data for d in docs],
        logs,
        window=window,
        cni=a.cni,
        namespaces=tuple(a.review_namespaces),
        unfiltered=a.flows_unfiltered,
    )
    if doc["refused"]:
        rows = doc["refused"]
        shown = [f"{tripwires._safe(r['workload'])}: {r['reason']}" for r in rows[:20]]
        raise ConfigError(
            f"posture netpol refused: the current policies of {len({r['workload'] for r in rows})} reviewed "
            "workload(s) cannot be evaluated, and nothing was written -- "
            + "; ".join(shown)
            + (f"; and {len(rows) - len(shown)} more" if len(rows) > len(shown) else "")
            + ". Review fewer workloads with -n, name the CNI with --cni, or add what is missing to -f"
        )
    # Rendered, read back and checked before a byte of anything is written.
    text = observed.render_policies(doc) if target is not None and doc["summary"]["proposed"] else None
    doc["written"] = str(target) if text is not None else None
    if a.format == "sarif":
        from kube_noob.containment import export

        page = json_document(export.sarif_observed(doc, files=list(a.file)), indent=2) + "\n"
    if text is not None and target is not None:
        target.write_text(text, encoding="utf-8")
    if a.format == "sarif":
        _write_document(page)
    elif a.format in {"json", "yaml"}:
        _emit(doc, fmt)
    else:
        for line in observed.render_text(doc, doc["written"]):
            _tprint(line)
    return int(doc["exitCode"])


def _is_an_input(target: Path, inputs: list[str]) -> bool:
    """Whether writing ``target`` would overwrite one of the inputs, however either is spelt: a relative or absolute
    path, a symlink, or a file inside a directory given with -f (G505 rt16 F3)."""
    if not target.exists():
        return False
    real = target.resolve()
    for given in inputs:
        if given == "-":
            continue
        p = Path(given).resolve()
        if p == real or (p.is_dir() and p in real.parents):
            return True
    return False


def _scan_files(given: list[str], parse: Callable[[str], Any]) -> list[tuple[str, Any]]:
    """The reports by file. One of a directory that cannot be read is the reason, and one that was named is an error."""
    from kube_noob.vuln.reports import ReportError

    out: list[tuple[str, Any]] = []
    for one in given:
        inside = [one]
        if one != "-" and Path(one).is_dir():
            inside = [str(p) for p in sorted(Path(one).rglob("*.json")) if p.is_file()]
            if not inside:
                raise ConfigError(f"{one} holds no *.json file")
        for name in inside:
            try:
                out.append((name, parse(name)))
            except (ReportError, ConfigError, OSError, UnicodeDecodeError) as exc:
                if name == one:
                    raise
                out.append((name, exc))
    return out


def _workload_places(files: list[str]) -> dict[str, dict[str, Any]]:
    """Workload (`Kind/namespace/name`) -> the file it was read from, the line its document starts on and the
    document's index in that file, for a SARIF location.

    Only what is known. Every document the verdict read is counted, the files inside a directory given with -f
    included, and a name the input holds more than once gets NO location: two objects of one name are two
    workloads, and a file for either would be a guess -- counting only the named files anchored a privileged
    Deployment in a directory at line 1 of another file that held its name (rt24 H3). Standard input is read once
    and has no path, so with it in the input nothing is located at all."""
    from kube_noob import attack_paths as ap
    from kube_noob.yamlio import load_documents

    if "-" in files:
        return {}
    seen: dict[str, int] = {}
    places: dict[str, dict[str, Any]] = {}
    for f in files:
        if Path(f).is_dir():
            texts = [(str(Path(f) / rel), text) for rel, text in _dir_yaml(Path(f))[0]]
        else:
            texts = [(f, _read(f))]
        for path, text in texts:
            # The same text the verdict was just reached from, so it parses; a file that changed since is an error.
            for d in load_documents(text):
                if not isinstance(d.data, dict):
                    continue
                ref = ap._ref(d.data)
                seen[ref] = seen.get(ref, 0) + 1
                places[ref] = {"uri": path, "line": d.start_line, "document": d.index}
    return {ref: at for ref, at in places.items() if seen[ref] == 1}


def _live_world(s: Settings, context: str | None) -> tuple[Any, str | None, str | None]:
    """The cluster a command with this context reaches, read-only, with the context's name and its namespace."""
    from kube_noob import impact
    from kube_noob.debug.cluster import get_backend

    # The context the COMMAND names, or the kubeconfig's current one: a `cluster.context` in kube-noob's own
    # configuration is another cluster than the one kubectl would change.
    backend = get_backend(s.model_copy(update={"cluster": s.cluster.model_copy(update={"context": context})}))
    current = getattr(backend, "current", None)
    if current is None:
        if context is not None:
            raise ConfigError("the in-cluster backend reads this cluster only; the command names a context")
        named = [Path(p) for p in os.environ.get("KUBECONFIG", "").split(os.pathsep) if p]
        if any(p.is_file() for p in named or [Path.home() / ".kube" / "config"]):
            raise ConfigError(
                "kubectl in this pod uses its kubeconfig, which may name another cluster than the one the "
                "in-cluster backend reads: set `cluster.backend: kubectl`"
            )
        return impact.LiveWorld(backend), None, None
    found, namespace = current()
    return impact.LiveWorld(backend), found, namespace


def _files_of(cwd: Path) -> Any:
    """What reads the files a planned command names: `verify`'s own reader, which stays inside the working directory."""

    def read(paths: list[str]) -> list[str]:
        import shlex

        from kube_noob import verify

        got = verify.plan(shlex.join(["kubectl", "apply", *[w for p in paths for w in ("-f", p)]]), cwd=cwd)
        bad = [
            *got.undetermined,
            *[f"{s.uri}: {s.unreadable or s.skip}" for s in got.sources if s.unreadable or s.skip],
        ]
        if bad or not got.sources:
            raise ValueError(f"its files could not be read: {bad[0] if bad else 'there are none'}")
        return [s.text for s in got.sources]

    return read


def _plan_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    """`kube-noob plan` (G607): one command read as text, the objects read from the cluster it names or from files."""
    import shlex

    from kube_noob import impact

    command = a.change[0] if len(a.change) == 1 else shlex.join(a.change)
    if a.file and a.cluster_enabled:
        raise ConfigError("pass -f files or --cluster-enabled, not both")
    if a.complete and not a.file:
        raise ConfigError("--complete says something about -f files; the cluster is read as it is")
    if not a.file and not s.cluster.enabled:
        raise ConfigError(
            "plan compares the command with what is running: pass --cluster-enabled to read the cluster (read-only), "
            "or -f with objects you exported"
        )

    def open_world(context: str | None) -> tuple[impact.World, str | None, str | None]:
        if a.file:
            return impact.FileWorld("\n---\n".join(_read(f) for f in a.file), a.complete), None, None
        return _live_world(s, context)

    if a.keep_undo and a.file:
        raise ConfigError("--keep-undo keeps what is in a live cluster: pass --cluster-enabled, not -f")
    if a.promise and a.file:
        raise ConfigError("--promise is held to a live cluster afterwards: pass --cluster-enabled, not -f")
    if bool(a.rendered) != bool(a.current):
        raise ConfigError("--rendered and --current go together: what the chart makes, and what the release has now")
    if a.rendered and (a.keep_undo or a.promise):
        raise ConfigError("--promise and --keep-undo are not for a release: `helm rollback` takes an upgrade back")
    release = (_read(a.rendered), _read(a.current)) if a.rendered else None
    try:
        with _whole_cluster("plan"):
            result, model = impact.study(command, open_world, _files_of(Path.cwd()), a.strict, release)
    except impact.PlanError as exc:
        raise ConfigError(str(exc)) from exc
    made: dict[str, Any] | None = None
    kept: dict[str, Any] | None = None
    why = no_undo = ""
    if a.keep_undo:
        from kube_noob import undo

        try:
            kept = undo.keep(result, model)
            undo.Shelf(s.data_dir).put(kept)
        except undo.UndoError as exc:
            kept, no_undo = None, str(exc)
    if a.promise:
        from kube_noob import proof

        book = proof.Book(s.data_dir)
        book.keep(None)
        try:
            made = proof.promise(result, model)
            book.keep(made)
        except proof.ProofError as exc:
            made, why = None, str(exc)
    if a.format == "text":
        _tprint(impact.text(result))
        if made is not None:
            _tprint(f"promise {made['id']} is kept: after the command has run, `kube-noob --cluster-enabled prove`")
        if kept is not None:
            _tprint(f"what it takes to undo it is kept: `kube-noob --cluster-enabled undo {kept['id']}`")
    else:
        extra = {"promise": made["id"] if made else None} if a.promise else {}
        extra |= {"undo": kept["id"] if kept else None} if a.keep_undo else {}
        _emit({**result, **extra}, fmt)
    if no_undo:
        print(f"nothing is kept to undo it: {sanitize.visible(no_undo)}", file=sys.stderr)
    if why:
        print(f"no promise is kept: {sanitize.visible(why)}", file=sys.stderr)
    return impact.exit_code(result)


def _undo_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    """`kube-noob undo` (G637)."""
    import datetime as dt

    from kube_noob import undo

    shelf = undo.Shelf(s.data_dir)
    if a.list:
        if a.change or a.agent or a.script:
            raise ConfigError("--list shows what is kept: give nothing else with it")
        rows = [{k: d[k] for k in ("id", "made", "by", "command")} for d in shelf.all()]
        if a.format == "text":
            _tprint(
                "\n".join(f"{r['id']}  {r['made'][:16]}  {r['by']}  {r['command']}" for r in rows) or "nothing is kept"
            )
        else:
            _emit({"kept": rows}, fmt)
        return 0
    if a.agent and a.change:
        raise ConfigError("--agent takes every change of an agent: give no id with it")
    if a.since and not a.agent:
        raise ConfigError("--since goes with --agent")
    if not s.cluster.enabled:
        raise ConfigError(
            "undo compares with what is there now: pass --cluster-enabled to read the cluster (read-only)"
        )
    if a.agent:
        after = dt.datetime.now(dt.UTC) - dt.timedelta(minutes=a.since or 24 * 60)
        docs = [d for d in shelf.all() if d["by"] == undo.HOOK and dt.datetime.fromisoformat(d["made"]) >= after]
        if not docs:
            raise ConfigError("no change of an agent is kept from that time (kube-noob undo --list shows what is)")
    else:
        docs = sorted((shelf.load(i) for i in dict.fromkeys(a.change or [shelf.last()])), key=lambda d: str(d["made"]))
    if len({d["context"] for d in docs}) > 1:
        raise ConfigError("these changes were made with different contexts: put them back one at a time, by id")
    with _whole_cluster("undo"):
        result = undo.undo(docs, _live_world(s, docs[-1]["context"])[0])
    if a.script:
        if result["commands"]:
            sys.stdout.write(undo.script(result))
        print(undo.text(result), file=sys.stderr)
    elif a.format == "text":
        _tprint(undo.text(result))
    else:
        _emit(result, fmt)
    return undo.exit_code(result)


def _decoy_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    """`kube-noob decoy` (G646)."""
    from kube_noob import decoy, impact
    from kube_noob.yamlio import dump_yaml

    ns, slash, name = a.decoy.partition("/")
    # The Secret is named after it with `-token`, and a name is at most 253 characters.
    word = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
    if not slash or not word.match(ns) or not word.match(name):
        raise ConfigError("name it as NAMESPACE/NAME, in lower case letters, digits and dashes")
    if a.decoy_cmd == "check":
        files = [(f, _read(f).split("\n")) for f in a.audit_log]
        result = decoy.check(files, ns, name, a.tested_by, a.expected)
        if a.format == "text":
            _tprint(decoy.text(result))
        else:
            _emit(result, fmt)
        return decoy.exit_code(result)
    if a.file and (a.cluster_enabled or a.context):
        raise ConfigError("pass -f files or a cluster, not both")
    if not a.file and not s.cluster.enabled:
        raise ConfigError("whether it is harmless is worked out from the cluster's roles: pass --cluster-enabled "
                          "(read-only), or -f with the exported roles, bindings and ServiceAccounts")  # fmt: skip
    with _whole_cluster("decoy"):
        world: impact.World
        if a.file:
            try:
                world = impact.FileWorld("\n---\n".join(_read(f) for f in a.file))
            except impact.PlanError as exc:
                raise ConfigError(str(exc)) from exc
        else:
            world = _live_world(s, a.context)[0]
        result = decoy.make(world, ns, name, a.anyway)
    if a.format == "text":
        for i, o in enumerate(result["objects"]):
            _write_document(("---\n" if i else "") + dump_yaml(o, sort_keys=False))
        print(decoy.made(result), file=sys.stderr)
    else:
        _emit(result, fmt)
    return decoy.exit_code(result)


def _respond_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    """`kube-noob respond` (G645)."""
    from kube_noob import impact, respond
    from kube_noob.containment import runtime

    if a.file and (a.cluster_enabled or a.context):
        raise ConfigError("pass -f files or a cluster, not both")
    if a.complete and not a.file:
        raise ConfigError("--complete says something about -f files; the cluster is read as it is")
    if not a.file and not s.cluster.enabled:
        raise ConfigError("respond reads what runs: pass --cluster-enabled (read-only), or -f with exported objects")
    if a.after and not a.audit_log:
        raise ConfigError("--after reads what happened since: give a newer audit log with --audit-log")
    since = runtime.parse_time(a.after) if a.after else None
    log, refused = None, []
    if a.audit_log:
        files = [(f, _read(f).split("\n")) for f in a.audit_log]
        log = runtime.read(files=files)
        refused = respond.knocks(line for _, lines in files for line in lines) if since else []
    saved = None
    if a.pod_file:
        from kube_noob.yamlio import load_documents

        docs = [d.data for d in load_documents(_read(a.pod_file))]
        if len(docs) != 1 or not isinstance(docs[0], dict) or docs[0].get("kind") != "Pod":
            raise ConfigError(f"--pod-file takes the one Pod that `keep` saved: {a.pod_file}")
        saved = docs[0]
    context: str | None = None
    with _whole_cluster("respond"):
        world: impact.World
        if a.file:
            try:
                world = impact.FileWorld("\n---\n".join(_read(f) for f in a.file), a.complete)
            except impact.PlanError as exc:
                raise ConfigError(str(exc)) from exc
        else:
            world, context, _ = _live_world(s, a.context)
        result = respond.respond(world, a.namespace, a.pod.removeprefix("pod/"), log, since, refused, saved, context)
    if a.script:
        sys.stdout.write(respond.script(result, a.script))
        print(respond.text(result), file=sys.stderr)
    elif a.format == "text":
        _tprint(respond.text(result))
    else:
        _emit(result, fmt)
    return respond.exit_code(result)


def _minutes(text: str) -> int:
    """`90m`, `2h` or `3d`, in minutes."""
    m = re.match(r"(\d{1,4})([mhd])\Z", text, re.ASCII)
    if m is None or not int(m[1]):
        raise argparse.ArgumentTypeError("give a time such as 90m, 2h or 3d")
    return int(m[1]) * {"m": 1, "h": 60, "d": 1440}[m[2]]


def _rehearse_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    """`kube-noob rehearse` (G633): every node of a pool drained in the model, none in the cluster."""
    from kube_noob import impact, rehearse

    if a.file and a.cluster_enabled:
        raise ConfigError("pass -f files or --cluster-enabled, not both")
    if a.complete and not a.file:
        raise ConfigError("--complete says something about -f files; the cluster is read as it is")
    if a.node and a.selector:
        raise ConfigError("name the nodes or select them with -l, not both")
    if not a.file and not s.cluster.enabled:
        raise ConfigError("rehearse reads what runs: pass --cluster-enabled (read-only), or -f with exported objects")
    wanted: dict[str, str | None] = {}
    for part in a.selector.split(",") if a.selector else []:
        key, given, value = part.strip().partition("=")
        if not key or key.endswith("!") or " " in part.strip():
            raise ConfigError(f"-l takes labels as k=v or k, separated by commas: {part[:60]!r}")
        wanted[key] = value.removeprefix("=") if given else None
    names = {n.removeprefix("node/") for n in a.node}

    def chosen(node: dict[str, Any]) -> bool:
        labels = impact._strings(impact._sub(node, "metadata", "labels"))
        if names:
            return impact._name(node) in names
        return all(k in labels and v in {None, labels[k]} for k, v in wanted.items())

    try:
        with _whole_cluster("rehearse"):
            world: impact.World
            if a.file:
                world = impact.FileWorld("\n---\n".join(_read(f) for f in a.file), a.complete)
            else:
                world = _live_world(s, None)[0]
            result = rehearse.rehearse(world, chosen, a.surge)
    except impact.PlanError as exc:
        raise ConfigError(str(exc)) from exc
    unknown = sorted(names - {n["node"] for n in result["nodes"]})
    if unknown and result["nodes"]:
        raise ConfigError(f"no node is named {', '.join(unknown)}")
    if a.format == "text":
        _tprint(rehearse.text(result))
    else:
        _emit(result, fmt)
    return rehearse.exit_code(result)


def _prove_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    """`kube-noob prove` (G616)."""
    from kube_noob import proof

    book = proof.Book(s.data_dir)
    if a.record:
        if a.promise or a.case:
            raise ConfigError("--record shows the whole record: pass no promise and no --case with it")
        score = proof.track(*book.entries())
        if a.format == "text":
            _tprint(proof.track_text(score))
        else:
            _emit(score, fmt)
        return 4 if score["broken"] else 0
    if a.case:
        if not a.promise:
            raise ConfigError(
                "--case needs the id of a promise that did not hold (kube-noob prove --record lists them)"
            )
        entry = next((e for e in book.entries()[0] if e["promise"] == a.promise and e["outcome"] == "wrong"), None)
        if entry is None:
            raise ConfigError(f"{a.promise[:40]!r} is not a recorded miss")
        target = Path(a.case)
        if target.exists():
            raise ConfigError(f"{target} exists already")
        receipt_module.write_text(target, proof.case_text(book.load(a.promise), entry))
        _tprint(f"wrote {target}: its names were replaced; read it before you share it")
        return 0
    ident = a.promise or book.last()
    earlier = book.settled(ident)
    if earlier is not None:
        outcome = {**earlier, "made": f"settled {earlier['at']}", "notSeen": []}
    else:
        if not s.cluster.enabled:
            raise ConfigError("prove reads the cluster again (read-only): pass --cluster-enabled")
        doc = book.load(ident)
        ran = book.first_ran(ident)
        outcome = proof.settle(doc, lambda: _live_world(s, doc["context"])[0], a.wait, seen_running=ran)
        outcome = {**outcome, **{k: v for k, v in book.add(doc, outcome).items() if k in outcome}}
    if a.format == "text":
        _tprint(proof.text(outcome))
    else:
        _emit(outcome, fmt)
    return proof.exit_code(outcome)


def _drill_cmd(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob drill` (G543): every input read once, every drill assessed in memory on a copy."""
    import hashlib

    from kube_noob import attack_paths as ap
    from kube_noob.containment import drill, profile, runtime
    from kube_noob.yamlio import load_documents

    known = [d.id for d in drill.DRILLS]
    if a.only == ["list"]:
        for d in drill.DRILLS:
            _tprint(f"{d.id}: {d.attack} [{d.needs}; {d.defence}]")
        return 0
    unknown = [o for o in a.only if o not in known]
    if unknown:
        raise ConfigError(f"no drill named {', '.join(unknown)}; the drills are {', '.join(known)}")
    if not a.file:
        raise ConfigError("pass the manifests with -f (repeat for several)")
    if "-" in a.file:
        raise ConfigError("drill reads its manifests from files, not standard input")
    if a.collected_at:
        runtime.parse_time(a.collected_at)
    if a.audit_policy and not a.audit_log:
        raise ConfigError("--audit-policy says what wrote --audit-log; give the log too")
    if a.audit_policy and not Path(a.audit_policy).is_file():
        raise ConfigError(f"--audit-policy names one file: {a.audit_policy}")
    for flag, files in (("--audit-log", a.audit_log), ("--sensor-events", a.sensor_events)):
        for f in files:
            if not Path(f).is_file():
                raise ConfigError(f"{flag} names one file: {f}")
    text = "\n---\n".join(_read(f).removeprefix("\ufeff") for f in a.file)
    try:
        docs = load_documents(text)
        ap.refuse_if_no_objects(docs)
    except ap.ScanError as exc:
        raise ConfigError(str(exc)) from exc
    prof = profile.load(_read(a.profile)) if a.profile else profile.Profile()

    def lines(files: list[str], encoding: str) -> list[str] | None:
        if not files:
            return None
        out: list[str] = []
        for f in files:
            out += Path(f).read_text(encoding=encoding, errors="replace").splitlines()
        return out

    report = drill.run(
        [d.data for d in docs if isinstance(d.data, dict)],
        prof,
        digest=hashlib.sha256(text.encode()).hexdigest(),
        audit=lines(a.audit_log, "utf-8"),
        sensor=lines(a.sensor_events, "utf-8-sig"),
        since=a.collected_at,
        only=tuple(a.only),
        policy=_read(a.audit_policy) if a.audit_policy else None,
        canary=a.canary,
    ).as_dict()
    if a.format == "text":
        for line in drill.render_text(report):
            _tprint(line)
    else:
        _emit(report, fmt)
    return int(report["exitCode"])


def _posture_contain(a: argparse.Namespace, fmt: str) -> int:
    """`posture contain`, under its own budgets: objects, YAML nodes, bytes and seconds (G524). A budget outside its
    range is refused before anything is read (exit 2); one that runs out refuses the input (exit 4) and nothing is
    reported -- no report, no export, no --fix file, no receipt."""
    from kube_noob.containment import budget

    # --fix reads the manifests again after each pass, so it gets more time by default (rt30 M1).
    fixing = bool(a.fix)
    budget.check(a.max_objects, a.time_budget, fixing=fixing)
    budget.check_bytes(a.max_bytes)
    with budget.applied(a.max_objects, a.time_budget, fixing=fixing, max_bytes=a.max_bytes):
        return _posture_contain_run(a, fmt)


def _posture_contain_run(a: argparse.Namespace, fmt: str) -> int:
    import hashlib

    from kube_noob import attack_paths as ap
    from kube_noob.containment import assess, profile, runtime

    if not a.file:
        raise ConfigError("pass the manifests with -f (repeat for several)")
    if a.profile == "-" and "-" in a.file:
        raise ConfigError("standard input can carry the manifests or the profile, not both")
    if a.file.count("-") > 1:
        raise ConfigError("-f - names standard input once")
    if a.profile and a.profile != "-" and Path(a.profile).is_dir():
        raise ConfigError("--profile names one file, not a directory")
    # Over the byte budget by the files' own sizes: refused here, before any of them -- or the profile, or the
    # evidence -- is read (rt36 L1: a 256 MB file was read whole, 563 MB of memory, and then refused). A directory
    # is counted by its own walk as each file is reached, and standard input can only be counted once it is read.
    sized = 0
    for f in a.file:
        if f != "-" and Path(f).is_file():
            sized += Path(f).stat().st_size
    if sized > limits.local_bytes():
        raise limits.too_large_local(sized, "the manifests given with -f")
    # One document replaces the report (G518). What neither document carries is refused, never dropped: the page
    # is not OSCAL, and the remediation section `--fix` adds has no place in a SARIF or OSCAL file.
    exported = a.oscal or a.format == "sarif"
    if a.oscal and a.format not in {"text", "json", "yaml"}:
        raise ConfigError(f"--oscal writes its document as JSON or YAML, not as {a.format}")
    if a.oscal_import_ap and not a.oscal:
        raise ConfigError("--oscal-import-ap names the plan for --oscal; give --oscal too")
    if exported and a.fix:
        raise ConfigError(
            "--fix adds a remediation section that a SARIF or OSCAL document does not carry; run --fix with "
            "--format text, json, yaml or html"
        )
    if exported and (getattr(a, "receipt", None) or a.verify_receipt):
        raise ConfigError(
            "a receipt binds the report, which a SARIF or OSCAL document replaces; write or check the receipt with "
            "--format text, json, yaml or html, then export in a run of its own"
        )
    if exported and (a.attestation or a.verify_attestation):
        raise ConfigError(
            "an attestation carries a receipt, which binds the report a SARIF or OSCAL document replaces; write or "
            "check the attestation with --format text, json, yaml or html, then export in a run of its own"
        )
    if a.since and a.oscal:
        raise ConfigError(
            "--since adds a comparison that an OSCAL document does not carry; compare with --format text, json, yaml, "
            "html or sarif, and export OSCAL in a run of its own"
        )
    if a.since and (getattr(a, "receipt", None) or a.attestation or a.verify_receipt or a.verify_attestation):
        raise ConfigError(
            "--since is the view between reviews and a receipt or an attestation binds (or holds a run to) the review "
            "itself; write or check those in a run of their own"
        )
    if a.since:
        _refuse_since(a)
    if a.oscal:
        from kube_noob.oscal import check_import_ap

        check_import_ap(a.oscal_import_ap)
    from kube_noob import collect
    from kube_noob.containment import attestation, evidence
    from kube_noob.containment import receipt as contain_receipt

    receipt_target = _receipt_target(a)
    attestation_target = _attestation_target(a, receipt_target)
    held_to = None
    held_statement: tuple[dict[str, Any], dict[str, Any]] | None = None
    verifying = a.verify_receipt or a.verify_attestation
    if a.expect_digest is not None and not (verifying and re.fullmatch(r"[0-9a-f]{64}\Z", a.expect_digest)):
        raise ConfigError(
            "--expect-digest is the 64 lowercase hex digits --receipt or --attestation printed, with "
            "--verify-receipt or --verify-attestation"
        )
    if a.verify_receipt and a.verify_attestation:
        raise ConfigError("--verify-receipt and --verify-attestation hold one run to one review; give one of them")
    if verifying:
        flag = "--verify-receipt" if a.verify_receipt else "--verify-attestation"
        if receipt_target is not None or attestation_target is not None or a.fix:
            raise ConfigError(
                f"{flag} holds the manifests given to a review; write a new receipt or attestation (--receipt, "
                "--attestation, --fix) in a run of its own"
            )
    if a.verify_receipt:
        # Refused before anything is read: a receipt that is not one is never a pass (exit 4; 2 when not there).
        held_to = receipt_module.load(Path(a.verify_receipt))
        contain_receipt.accept(held_to, a.expect_digest)
    elif a.verify_attestation:
        # The same refusal for the receipt an attestation carries, and for the statement around it (G521).
        found_statement, came = attestation.load(Path(a.verify_attestation))
        held_to = attestation.accept(found_statement, a.expect_digest)
        held_statement = (found_statement, came)
    previous = None
    if a.since:
        from kube_noob.containment import since as since_module

        # Refused before anything is assessed, as a receipt is: a previous file that is not one is never a baseline.
        previous = since_module.load(Path(a.since))
    for flag, target, accept_existing, what in (
        ("--receipt", receipt_target, lambda t: contain_receipt.accept(receipt_module.load(t)), "receipt"),
        ("--attestation", attestation_target, lambda t: attestation.accept(attestation.load(t)[0]), "attestation"),
    ):
        if target is not None:
            _refuse_review_target(a, flag, target, accept_existing, what)

    # A `kube-noob collect` run that did not finish is refused before anything is read, and a namespace-scoped one
    # cannot hold all of the RBAC that reaches its workloads, whatever a profile accepts (rt22 H1, H3).
    run = collect.collection([*a.file, *a.evidence])
    withhold: dict[str, str] = {}
    if run is not None and run.get("scope") == "namespaces":
        withhold[collect.RBAC_COMPLETE] = (
            "the input is a kube-noob collect export limited to namespaces "
            + ", ".join(str(n) for n in run.get("namespaces") or [])
            + ": what the rest of the cluster holds is not in it, so the RBAC in the input is not shown to be all of it"
        )
    profile_text = _read(a.profile) if a.profile else None
    prof = profile.load(profile_text) if profile_text is not None else profile.Profile()

    ev = None
    if a.evidence:
        if "-" in a.evidence:
            raise ConfigError("--evidence names a file or a directory of evidence, not standard input")
        flagged: dict[str, str] = {}
        for flag, given in (
            ("--audit-log", a.audit_log),
            ("--sensor-events", a.sensor_events),
            ("--cloud-events", a.cloud_events),
            ("--audit-policy", [a.audit_policy] if a.audit_policy else []),
        ):
            flagged.update({f: f"given with {flag}" for f in given if f != "-"})
        inputs = {f: "a manifest given with -f" for f in a.file if f != "-"}
        if a.profile and a.profile != "-":
            inputs[a.profile] = "the profile"
        ev = evidence.gather(a.evidence, flagged=flagged, inputs=inputs, written=a.fix, ignore=tuple(a.evidence_ignore))
    elif a.evidence_ignore:
        raise ConfigError("--evidence-ignore names files in --evidence that are not evidence; give --evidence too")
    ev_audit = ev.of("audit-log") if ev else []
    ev_sensor = ev.of("sensor-events") if ev else []
    ev_cloud = ev.of("cloud-events") if ev else []
    ev_policy = ev.of("audit-policy") if ev else []
    if len(ev_policy) + bool(a.audit_policy) > 1:
        names = ", ".join(
            [*(["--audit-policy " + a.audit_policy] if a.audit_policy else []), *(f.shown for f in ev_policy)]
        )
        raise ConfigError(f"more than one audit policy ({names}): name the one that wrote the log, and remove the rest")
    if a.collected_at and not (a.audit_log or ev_audit or a.sensor_events or ev_sensor or a.canary or a.oscal):
        raise ConfigError(
            "--collected-at says when the manifests were collected, for --audit-log, --sensor-events or --canary to "
            "count from, or for --oscal to date its document by"
        )
    # Parsed here, before anything is read: a time --oscal dates its document by is refused as a usage error.
    collected_when = runtime.parse_time(a.collected_at) if a.collected_at else None
    policy_digest = ""
    if a.audit_policy and not (a.audit_log or ev_audit):
        raise ConfigError("--audit-policy says what wrote --audit-log; give the log too")
    if ev_policy and not (a.audit_log or ev_audit):
        raise ConfigError(
            f"--evidence holds an audit policy ('{ev_policy[0].shown}') and no audit log for it to describe"
        )
    log = None
    if a.audit_log or ev_audit:
        for f in a.audit_log:
            if not Path(f).is_file():
                raise ConfigError(f"--audit-log names one file of audit events: {f}")
        with contextlib.ExitStack() as files:
            # File by file: each file's own window and silences are judged, so an API server whose log stops is not
            # hidden by another's that goes on (rt36 H3). One file is named by nothing; several by their paths.
            several = len(a.audit_log) + len(ev_audit) > 1
            opened: list[tuple[str, Iterable[str]]] = [
                (
                    f if several else "",
                    limits.timed_lines(
                        files.enter_context(Path(f).open(encoding="utf-8", errors="replace")),
                        f"reading the audit log {f}",
                    ),
                )
                for f in a.audit_log
            ]
            opened += [(f.shown if several else "", evidence.lines(f, "utf-8")) for f in ev_audit]
            log = runtime.read(files=opened, since=a.collected_at)
        if a.audit_policy or ev_policy:
            from kube_noob.containment import auditpolicy

            policy_text = _read(a.audit_policy) if a.audit_policy else evidence.text(ev_policy[0])
            policy_digest = hashlib.sha256(policy_text.encode("utf-8", "replace")).hexdigest()
            policy = auditpolicy.load(policy_text)
            auditpolicy.apply(policy, log)
    sensed = None
    if a.sensor_events or ev_sensor:
        from kube_noob.containment import sensors

        for f in a.sensor_events:
            if not Path(f).is_file():
                raise ConfigError(f"--sensor-events names one file of sensor events: {f}")
        with contextlib.ExitStack() as files:
            empty: list[str] = []

            def lines_of(name: str, lines: Iterable[str]) -> Iterable[str]:
                """The file's lines; its name is kept when none of them holds anything (rt37 M2)."""
                any_line = False
                for line in lines:
                    any_line = any_line or bool(line.strip())
                    yield line
                if not any_line:
                    empty.append(name)

            streams: list[Iterable[str]] = [
                lines_of(
                    f,
                    limits.timed_lines(
                        files.enter_context(Path(f).open(encoding="utf-8-sig", errors="replace")),
                        f"reading the sensor events {f}",
                    ),
                )
                for f in a.sensor_events
            ]
            streams += [lines_of(f.shown, evidence.lines(f, "utf-8-sig")) for f in ev_sensor]
            sensed = sensors.read(itertools.chain.from_iterable(streams))
            sensed.empty = empty
    images = []
    if a.image_layout:
        if sensed is None:
            raise ConfigError(
                "--image-layout is compared with what ran in each pod: give Tetragon's process_exec events with "
                "--sensor-events too"
            )
        from kube_noob.build import oci

        for d in a.image_layout:
            if not Path(d).is_dir():
                raise ConfigError(f"--image-layout names a directory holding an OCI image layout: {d}")
            try:
                images.extend(oci.filesystems(Path(d)))
            except oci.LayoutError as exc:
                raise ConfigError(f"--image-layout {d}: {exc}") from exc
    if a.cloud_cluster and not (a.cloud_events or ev_cloud):
        raise ConfigError("--cloud-cluster names this cluster for --cloud-events; give the records too")
    clouded = None
    if a.cloud_events or ev_cloud:
        from kube_noob.containment import cloud

        for f in a.cloud_events:
            if not Path(f).is_file():
                raise ConfigError(f"--cloud-events names one file of CloudTrail records: {f}")
        # Each file is read whole: CloudTrail writes one JSON object per file (gzip'd), not one per line.
        logs = []
        for name, data in [
            *((f, Path(f).read_bytes()) for f in a.cloud_events),
            *((f.shown, evidence.raw(f)) for f in ev_cloud),
        ]:
            limits.check_time(f"reading the CloudTrail records {name}", evidence=True)
            try:
                logs.append(cloud.read_bytes(data))
            except ValueError as exc:
                raise ConfigError(f"--cloud-events {name}: {exc}") from exc
        clouded = cloud.merge(logs)
    if a.fix_platform != "kubernetes" and not a.fix:
        raise ConfigError("--fix-platform says what --fix writes fixes for; give --fix FILE too")
    if a.fix and (a.fix == "-" or Path(a.fix).is_dir() or _is_an_input(Path(a.fix), a.file)):
        raise ConfigError("--fix names a new file to write the fixed manifests to, not an input or a directory")
    if ev is not None:
        ev.recheck()
    # The same evidence, profile and canary for every read of a set of manifests: the input, and the --fix output
    # a receipt records the verdict of (G517).
    kwargs: dict[str, Any] = {
        "log": log,
        "sensors": sensed,
        "cloud": clouded,
        "clusters": tuple(a.cloud_cluster),
        "images": images,
        "withhold": withhold,
        "evidence": ev.section(
            {
                k
                for k, given in (
                    ("audit-log", a.audit_log),
                    ("sensor-events", a.sensor_events),
                    ("cloud-events", a.cloud_events),
                    ("audit-policy", a.audit_policy),
                )
                if given
            }
        )
        if ev
        else None,
        "canary": a.canary,
        # Without a canary too: Falco's metrics snapshots have to span it to prove anything since (rt37 M3).
        "collected_at": a.collected_at,
        # The exports name each path that holds and the runtime control whose evidence wrote an edge (G518), and
        # --since compares every proven path, not the report's capped lists (G523).
        "keep_edges": exported or previous is not None,
        # The paths --since compares, which the in-pod and RBAC readers may read closed by name (G526).
        "close": since_module.compared(previous) if previous is not None else None,
        # Said beside the verdict, never as it: the exit code is the verdict's (G531).
        "accept_unproven": a.accept_unproven,
    }
    fixed_read: tuple[str, dict[str, Any]] | None = None
    fixed = ""
    try:
        # A byte-order mark is allowed at the start of each file, not in the middle of the joined stream.
        texts = [_read(f).removeprefix("\ufeff") for f in a.file]
        given = "\n---\n".join(texts)
        report = assess.assess_text(given, prof, **kwargs)
        if a.fix:
            from kube_noob.containment import remedy

            fixed, report["remediation"] = remedy.remediate(given, prof, platform=a.fix_platform)
            if receipt_target is not None or attestation_target is not None:
                fixed_read = (fixed, assess.assess_text(fixed, prof, **kwargs))
    except ap.ScanError as exc:
        raise ConfigError(str(exc)) from exc
    code = int(report["exitCode"])
    since_baseline: dict[str, Any] | None = None
    if previous is not None:
        limits.check_time("comparing with the previous review")
        report["since"], since_baseline = since_module.compare(previous, report, owned_by=since_module.owners(given))
        if not exported:
            # The edges were kept to compare with; the report is the one `--format json` always prints.
            for w in report["workloads"]:
                w.pop("edges", None)
                w.pop("everyReason", None)
    if held_to is not None:
        limits.check_time("checking the receipt")
        read_evidence = [
            i
            for i in _contain_receipt_inputs(a, texts, profile_text, ev)
            if str(i.get("role", "")).startswith("evidence")
        ]
        report["receiptCheck"] = contain_receipt.check(
            held_to,
            report=report,
            given=given,
            accepted=sorted(prof.accepted),
            boundary=list(prof.boundary),
            cni=prof.cni,
            profile_sha256=receipt_module.sha256_bytes(profile_text.encode("utf-8")) if profile_text else None,
            read_evidence=read_evidence,
            settings=_contain_receipt_settings(a),
            collection=run,
        )
        if held_statement is not None:
            report["receiptCheck"] = attestation.hold(
                report["receiptCheck"],
                held=held_to,
                came=held_statement[1],
                now=[i for i in _contain_receipt_inputs(a, texts, profile_text, ev) if i.get("role") == "manifest"],
                where=str(a.verify_attestation),
            )
        code = int(report["receiptCheck"]["exitCode"])
        # The top-level exit code is the command's, in every format; the assessment's own is kept beside it, so no
        # renderer says exit 0 while the gate exits 1 (rt23 H3).
        report["assessmentExitCode"], report["exitCode"] = report["exitCode"], code
    if exported:
        # What the caller said about this run and no digest in the report covers: part of the run's identity, so
        # two runs that could reach different verdicts never share an id (rt24 M1).
        report["run"] = {
            "collectedAt": a.collected_at or "",
            "cloudClusters": sorted(a.cloud_cluster),
            "canary": a.canary or "",
            "imageDigests": sorted({d for img in images for d in img.digests}),
            "auditPolicySha256": policy_digest,
            "evidenceIgnore": sorted(a.evidence_ignore),
        }
    # Every document is rendered before anything is written, so the last check of the time budget comes after
    # all the work and before the first byte: a run over it writes no --fix file, no receipt, no attestation and no
    # report (G524, rt30 L5).
    limits.check_time("rendering the report")
    page: str | None = None
    if a.oscal:
        from kube_noob.containment import export

        oscal_doc = export.assessment_results(report, import_ap=a.oscal_import_ap, collected_at=collected_when)
    elif a.format == "sarif":
        from kube_noob.containment import export

        named = ["stdin" if f == "-" else f for f in a.file]
        page = (
            json_document(
                export.sarif(report, where=_workload_places(a.file), files=named, baseline=since_baseline), indent=2
            )
            + "\n"
        )
    elif a.format == "text":
        from kube_noob.containment import remedy

        # The gate's outcome first, when there is one: it is what the exit code says (rt23 H3). Then what changed
        # since the previous review (G523).
        lines = [*contain_receipt.lines(report.get("receiptCheck"))]
        if report.get("since"):
            lines += since_module.lines(report["since"], code)
        lines += assess.render_text(report)
        if a.fix:
            lines += remedy.lines(report.get("remediation"))
    elif a.format == "html":
        from kube_noob.containment import html as contain_html

        # A third view of the SAME dict; the page is ASCII and every value in it is one cleaned line.
        page = contain_html.render_html(report)
    limits.check_time("finishing the review")
    if a.fix:
        Path(a.fix).write_text(fixed, encoding="utf-8")
    if receipt_target is not None or attestation_target is not None:
        # After the --fix file is written: the receipt binds its bytes as they are on disk (G517). Digests of what
        # this run read and wrote, no reading of manifests, so past the last check of the time budget.
        written = contain_receipt.build(
            report=report,
            given=given,
            inputs=_contain_receipt_inputs(a, texts, profile_text, ev),
            settings=_contain_receipt_settings(a),
            profile_sha256=receipt_module.sha256_bytes(profile_text.encode("utf-8")) if profile_text else None,
            collection=run,
            fixed=fixed_read,
        )
        _write_review_records(written, receipt_target, attestation_target, a.attestation_format)
    if a.oscal:
        _emit(oscal_doc, "json" if a.format == "text" else fmt)
    elif page is not None:
        _write_document(page)  # SARIF: ASCII, escaped; HTML: ASCII
    elif a.format == "text":
        for line in lines:
            _tprint(line)
    else:
        _emit(report, fmt)
    return code


def _write_review_records(
    written: dict[str, Any], receipt_target: Path | None, attestation_target: Path | None, form: str | None
) -> None:
    """Write the receipt and the attestation `posture contain` built, and say where, with the digest to keep."""
    from kube_noob.containment import attestation

    digest = written["integrity"]["payloadDigest"]
    absolute = sorted(
        {str(i["path"]) for i in written["payload"]["inputs"] if i["path"] != "-" and Path(i["path"]).is_absolute()}
    )
    if absolute:
        # A path is bound as given: an absolute one names this checkout, and a verification anywhere else does
        # not read it (rt27 M3).
        print(
            f"warning: absolute paths bind this checkout ({len(absolute)}, e.g. {absolute[0]}); a check run "
            "from another checkout will not find them. Use relative paths, from the repository's root.",
            file=sys.stderr,
        )
    if receipt_target is not None:
        receipt_module.write(receipt_target, written)
        print(
            f"wrote {receipt_target}: a containment receipt, payloadDigest {digest}. SHA-256, unsigned -- it binds "
            "what was reviewed and proves nothing about who reviewed it; keep the digest outside the file and "
            f"check it with `kube-noob posture contain --verify-receipt {receipt_target} --expect-digest {digest}` "
            "and the same flags, in another job.",
            file=sys.stderr,
        )
    if attestation_target is not None:
        form = form or "statement"
        receipt_module.write_text(attestation_target, attestation.text(written, form))
        print(
            f"wrote {attestation_target}: an in-toto Statement ({form}) of this review, "
            f"payloadDigest {digest}. Unsigned -- kube-noob holds no key: sign it with cosign, verify the "
            "signature with cosign, then check the content with `kube-noob posture contain --verify-attestation "
            f"{attestation_target} --expect-digest {digest}` and the same flags and relative paths, in another "
            "job.",
            file=sys.stderr,
        )


def _contain_receipt_inputs(
    a: argparse.Namespace, texts: list[str], profile_text: str | None, ev: Any
) -> list[dict[str, Any]]:
    """Every file a `posture contain` run read, bound by the digest of its bytes (G517)."""
    from kube_noob import receipt as rc

    stdin = "read from standard input: its bytes are not a file to read again"
    out: list[dict[str, Any]] = []
    for given, text in zip(a.file, texts, strict=True):
        if given == "-":
            out.append(rc.text_input("-", text, order=len(out), role="manifest", not_retrievable=stdin))
        elif Path(given).is_dir():
            for rel, _text in _dir_yaml(Path(given))[0]:
                out.append(rc.file_input(str(Path(given) / rel), order=len(out), role="manifest"))
        else:
            out.append(rc.file_input(given, order=len(out), role="manifest"))
    if a.profile == "-" and profile_text is not None:
        out.append(rc.text_input("-", profile_text, order=len(out), role="profile", not_retrievable=stdin))
    elif a.profile:
        out.append(rc.file_input(a.profile, order=len(out), role="profile"))
    for kind, files in (
        ("audit-log", a.audit_log),
        ("sensor-events", a.sensor_events),
        ("cloud-events", a.cloud_events),
        ("audit-policy", [a.audit_policy] if a.audit_policy else []),
    ):
        for f in files:
            out.append(rc.file_input(f, order=len(out), role=f"evidence:{kind}"))
    for f in ev.files if ev is not None else []:
        # The digest --evidence took of the bytes it read, not a second read that could see another file.
        out.append(
            {
                "order": len(out),
                "role": f"evidence:{f.kind}",
                "path": f.shown,
                "resolvedPath": str(f.path.resolve()),
                "sha256": f.sha256,
                "bytes": f.size,
            }
        )
    if a.fix:
        out.append(rc.file_input(a.fix, order=len(out), role="fixed-manifests"))
    return out


def _contain_receipt_settings(a: argparse.Namespace) -> dict[str, Any]:
    return {
        "fileArguments": list(a.file),
        "profile": a.profile,
        "evidence": list(a.evidence),
        "evidenceIgnore": list(a.evidence_ignore),
        "auditLog": list(a.audit_log),
        "sensorEvents": list(a.sensor_events),
        "cloudEvents": list(a.cloud_events),
        "auditPolicy": a.audit_policy,
        "cloudClusters": list(a.cloud_cluster),
        "imageLayouts": list(a.image_layout),
        "collectedAt": a.collected_at,
        "canary": a.canary,
        "fix": a.fix,
        "fixPlatform": a.fix_platform,
        # Recorded with the other flags, and compared by nothing: it changes no verdict and no exit code (G531).
        "acceptUnproven": bool(getattr(a, "accept_unproven", False)),
    }


def _refuse_since(a: argparse.Namespace) -> None:
    """Refuse a ``--since`` file that is standard input, an input of this run or inside a directory it reads: the run
    would read the previous report as a manifest or as evidence, and be undetermined because of it (G523)."""
    if a.since == "-":
        raise ConfigError("--since names the previous report's file, not standard input")
    named = [*a.file, *a.evidence, *a.audit_log, *a.sensor_events, *a.cloud_events]
    named += [p for p in (a.profile, a.audit_policy, a.fix) if p]
    real = Path(a.since).resolve()
    under = [g for g in [*a.file, *a.evidence] if g != "-" and Path(g).is_dir() and Path(g).resolve() in real.parents]
    if _is_an_input(Path(a.since), named) or under:
        raise ConfigError(
            "--since names the previous review's file: not an input of this run, not --fix, and not inside a "
            "directory this run reads"
        )


def _attestation_target(a: argparse.Namespace, receipt_target: Path | None) -> Path | None:
    """The path ``--attestation`` names: a file of its own, never the report's stream or the receipt's file (G521)."""
    if a.attestation is None:
        if a.attestation_format is not None:
            raise ConfigError("--attestation-format says how --attestation writes its file; give --attestation too")
        return None
    if a.attestation == "-":
        raise ConfigError(
            "--attestation takes a path: an attestation is a second document and stdout already carries the report"
        )
    target = Path(a.attestation)
    if receipt_target is not None and target.resolve() == receipt_target.resolve():
        raise ConfigError("--receipt and --attestation are two documents: name two files")
    return target


def _refuse_review_target(
    a: argparse.Namespace, flag: str, target: Path, accept_existing: Callable[[Path], object], what: str
) -> None:
    """Refuse a path ``--receipt`` or ``--attestation`` would write that is an input, ``--fix``, a directory or
    inside a directory the run reads, or an existing file that is not a containment ``what`` (G517, G521)."""
    if not target.parent.is_dir():
        # Said before anything is assessed, not after it as a raw error naming a temporary file (rt27 L5).
        raise ConfigError(f"{flag} {target}: the directory {target.parent} does not exist")
    named = [*a.file, *a.evidence, *a.audit_log, *a.sensor_events, *a.cloud_events]
    named += [p for p in (a.profile, a.audit_policy) if p]
    real = target.resolve()
    # Not inside a directory it read either: the next run would read the document as a manifest nobody opened, or
    # as evidence no reader reads, and be undetermined because of the document itself.
    under = [g for g in [*a.file, *a.evidence] if g != "-" and Path(g).is_dir() and Path(g).resolve() in real.parents]
    if target.is_dir() or _is_an_input(target, named) or under or (a.fix and Path(a.fix).resolve() == real):
        raise ConfigError(
            f"{flag} names a new file to write the {what} to: not an input, not --fix, not a directory and "
            "not inside a directory the run reads"
        )
    if target.exists():
        # Only a containment receipt or attestation is replaced: "a new file" must not silently overwrite notes.txt
        # (rt23 L2).
        try:
            accept_existing(target)
        except KubeNoobError as exc:
            raise ConfigError(
                f"{flag} {target} exists and is not a containment {what} this kube-noob wrote, so it "
                "is not replaced; remove it or name another file"
            ) from exc


def _kubelet_files(values: list[str]) -> list[tuple[str, str]]:
    """(node, text) for each `--kubelet-config`: NODE=FILE, FILE (its name is the node's), or a directory of those."""
    ends = (".json", ".yaml", ".yml")
    out: list[tuple[str, str]] = []
    for value in values:
        node, given, path = value.partition("=")
        if not given or "/" in node or Path(value).exists():
            node, path = "", value
        p = Path(path)
        held = [f for f in sorted(p.iterdir()) if not f.name.startswith(".")] if p.is_dir() else [p]
        if p.is_dir() and node:
            raise ConfigError(f"--kubelet-config {value!r}: {path} is a directory, and one node has one file")
        if p.is_dir() and not held:
            raise ConfigError(f"--kubelet-config {value!r}: the directory holds no settings file")
        for f in held:
            if not node and (f.is_dir() or f.suffix not in ends):
                raise ConfigError(
                    f"--kubelet-config: {str(f)!r} is not a .json or .yaml file named after its node; "
                    "NODE=FILE takes any"
                )
            try:
                with f.open("rb") as held_open:
                    raw = held_open.read(limits.MAX_REQUEST_CHARS + 1)
                if len(raw) > limits.MAX_REQUEST_CHARS:
                    raise ConfigError(f"--kubelet-config: {str(f)!r} is over 1 MB, which no kubelet's settings are")
                out.append((node or f.stem, raw.decode("utf-8")))
            except UnicodeDecodeError as exc:
                raise ConfigError(f"--kubelet-config: {str(f)!r} is not UTF-8 text") from exc
    return out


def _whole_cluster(owner: str) -> contextlib.AbstractContextManager[Any]:
    """Room for a whole cluster's export: the parser's own cap is 1,000 objects, and a cluster has more pods (G623)."""
    from kube_noob.containment import budget

    fewer = "export only the kinds this command reads, or fewer namespaces, and run it once for each"
    advice = dict.fromkeys(("object", "YAML node", "byte", "time"), fewer)
    return budget.applied(20_000, 600, owner=owner, advice=advice, max_bytes=128_000_000)


def _posture_nodes(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture nodes` (G618)."""
    from kube_noob import nodes
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    if not a.file and not a.kubelet_config:
        raise ConfigError("pass Node objects with -f, a kubelet's settings with --kubelet-config, or both")
    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    if files:
        refuse_if_no_objects([d for _, docs in files for d in docs])
    settings = [(node, load_documents(text)) for node, text in _kubelet_files(a.kubelet_config)]
    report = nodes.report(files, settings, a.accept, no_overrides=a.no_kubelet_overrides)
    if a.format == "text":
        _tprint(nodes.text(report))
    else:
        _emit(report, fmt)
    return nodes.exit_code(report)


def _drop_ins(folder: str) -> list[tuple[str, Any]]:
    """Every file under a copy of the kubelet's drop-in directory, in the order the kubelet walks it: by name, a folder
    in the place of its name. What is no YAML counts only where the kubelet reads it."""
    from kube_noob.errors import InputTooLarge, ManifestError
    from kube_noob.yamlio import load_documents

    root = Path(folder)
    if not root.is_dir():
        raise ConfigError(f"{folder} is not a directory")
    out: list[tuple[str, Any]] = []
    linked: set[Path] = set()  # files that are read by the name of a link to them
    waiting = [root]
    while waiting:
        at = waiting.pop()
        if at.is_dir() and not at.is_symlink():
            waiting += sorted(at.iterdir(), key=lambda p: os.fsencode(p.name), reverse=True)
            continue
        if len(out) >= 1000:
            raise ConfigError(f"{folder} holds more than 1000 files")
        name = at.relative_to(root).as_posix() if at != root else at.name
        docs = None
        # A link inside the directory is read, as in one that is made of a ConfigMap; one that leads out is not.
        if at.is_file() and at.resolve().is_relative_to(root.resolve()):
            if at.is_symlink() and at.name.endswith(".conf"):
                linked.add(at.resolve())
            try:
                held = _read(str(at))
                if at.name.endswith(".conf") or "KubeletConfiguration" in held:
                    docs = load_documents(held)
            except (ManifestError, UnicodeDecodeError) as exc:
                if at.name.endswith(".conf") or isinstance(exc, InputTooLarge):
                    raise
        out.append((name, docs))
    return [(n, d) for n, d in out if n.endswith(".conf") or not linked or (root / n).resolve() not in linked]


def _posture_kubelet(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture kubelet` (G653)."""
    from kube_noob import kubelet
    from kube_noob.yamlio import load_documents

    if not (a.cmdline or a.kubelet_config or a.drop_ins):
        raise ConfigError(
            "give the kubelet's command line with --cmdline, its file with --kubelet-config, its drop-in directory "
            "with --drop-ins, or several of them"
        )
    from kube_noob.containment import budget

    fewer = "give the files of one kubelet"
    advice = dict.fromkeys(("object", "YAML node", "byte", "time"), fewer)
    with budget.applied(2_000, 60, owner="posture kubelet", advice=advice, max_bytes=16_000_000):
        line = None
        if a.cmdline:  # its bytes may be no text
            line = _read("-") if a.cmdline == "-" else Path(a.cmdline).read_bytes().decode("utf-8", "surrogateescape")
        given = kubelet.Sources(
            cmdline=line,
            config=(a.kubelet_config, load_documents(_read(a.kubelet_config))) if a.kubelet_config else None,
            dropins=_drop_ins(a.drop_ins) if a.drop_ins else None,
            running=(a.configz, load_documents(_read(a.configz))) if a.configz else None,
            wanted=[(f, load_documents(_read(f))) for f in a.declared],
        )
        report = kubelet.report(given, a.accept)
    if a.format == "text":
        _tprint(kubelet.text(report))
    else:
        _emit(report, fmt)
    return kubelet.exit_code(report)


def _posture_host(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture host` (G664)."""
    from kube_noob import host, kubelet, node_runtime
    from kube_noob.containment import budget
    from kube_noob.yamlio import load_documents

    files_of_it = a.cmdline or a.kubelet_config or a.drop_ins
    node = [a.kernel_cmdline, a.vulnerabilities, a.security_modules, a.selinux_enforce]
    if not (any(node) or a.configz or files_of_it or a.file):
        raise ConfigError(
            "give what you saved of the node: --kernel-cmdline, --vulnerabilities, --configz, or several of them; or "
            "MachineConfigs with -f"
        )
    if a.configz and files_of_it:
        raise ConfigError("--configz is what the kubelet runs with: --cmdline, --kubelet-config and --drop-ins are for "
                          "when you have no --configz. `posture kubelet` compares the two")  # fmt: skip
    advice = dict.fromkeys(("object", "YAML node", "byte", "time"), "give the files of one node")
    with budget.applied(20_000, 60, owner="posture host", advice=advice, max_bytes=64_000_000):
        machine_configs = [(name, load_documents(text)) for name, text in _yaml_files(a.file)] if a.file else []
        if a.file and not host.machine_configs(machine_configs):
            raise ConfigError("there is no MachineConfig in what -f names")
        given = None
        if a.configz or files_of_it:
            line = _dump(a.cmdline)
            given = kubelet.Sources(
                cmdline=line[1] if line else None,
                config=(a.kubelet_config, load_documents(_read(a.kubelet_config))) if a.kubelet_config else None,
                dropins=_drop_ins(a.drop_ins) if a.drop_ins else None,
                running=(a.configz, load_documents(_read(a.configz))) if a.configz else None,
            )
        report = host.report(
            host.Sources(
                cmdline=_dump(a.kernel_cmdline),
                holes=_dump(a.vulnerabilities),
                modules=_dump(a.security_modules),
                enforce=_dump(a.selinux_enforce),
                kubelet=given,
                machine_configs=machine_configs,
            ),
            a.accept,
        )
    if a.format == "text":
        _tprint(node_runtime.text(report, "host"))
    else:
        _emit(report, fmt)
    return node_runtime.exit_code(report)


def _dump(path: str | None) -> tuple[str, str] | None:
    """A file as it is: bytes that are no UTF-8 are for the report to say, which then does not judge it."""
    if not path:
        return None
    if path == "-":
        return path, _read(path)
    at = Path(path)
    if not (at.is_file() or at.is_fifo()):  # a pipe is what the shell gives for <(ssh node ...)
        raise ConfigError(f"{path} is no file that can be read")
    with at.open("rb") as f:
        held = f.read(8_000_001)
    if len(held) > 8_000_000:
        raise ConfigError(f"{path} is larger than 8 MB")
    return path, held.decode("utf-8", "surrogateescape")


def _posture_runtime(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture runtime` (G654)."""
    from kube_noob import node_runtime
    from kube_noob.attack_paths import _pod_spec
    from kube_noob.yamlio import load_documents

    if not (a.containerd or a.crio or a.registries or a.signature_policy):
        raise ConfigError(
            "give what the node's runtime uses: --containerd with the output of `containerd config dump`, or --crio "
            "with that of `crio status config`; or --registries or --signature-policy"
        )
    if (a.crictl_info or a.hosts) and not a.containerd:
        raise ConfigError("--crictl-info and --hosts go with --containerd")

    images = list(a.image)
    for _, manifests in _yaml_files(a.file) if a.file else []:
        for d in load_documents(manifests):
            spec = _pod_spec(d.data) if isinstance(d.data, dict) else None
            for kind in ("initContainers", "containers", "ephemeralContainers"):
                boxes = (spec or {}).get(kind)
                images += [str(c.get("image")) for c in boxes or [] if isinstance(c, dict) and c.get("image")]
    if a.file and len(images) == len(a.image):
        raise ConfigError("there is no image in what -f names")

    def hosts(given: str) -> dict[str, str | None]:
        """One copy of a directory of containerd's config_path: each registry's hosts.toml, None where it has none."""
        root = Path(given)
        if not root.is_dir():
            raise ConfigError(f"{given} is not a directory")
        folders = sorted(p for p in root.iterdir() if p.is_dir())
        if len(folders) > 1000:
            raise ConfigError(f"{given} holds more than 1000 registries")
        held: dict[str, str | None] = {}
        for folder in folders:
            at = folder / "hosts.toml"
            if not at.is_file():
                if at.is_symlink() or at.exists():
                    raise ConfigError(f"{at} is no file that can be read")
                held[folder.name] = None
                continue
            held[folder.name] = (_dump(str(at)) or ("", ""))[1]
        if (root / "hosts.toml").exists() or (not any(held.values()) and any(root.glob("*/*/hosts.toml"))):
            raise ConfigError(f"{given} is not the directory config_path names: that one holds a directory for each "
                              "registry, and hosts.toml in there")  # fmt: skip
        return held

    report = node_runtime.report(
        node_runtime.Sources(
            containerd=_dump(a.containerd),
            info=_dump(a.crictl_info),
            crio=_dump(a.crio),
            hosts=[hosts(f) for f in a.hosts],
            registries=[held for f in a.registries if (held := _dump(f))],
            policy=_dump(a.signature_policy),
            images=images,
        ),
        a.accept,
    )
    if a.format == "text":
        _tprint(node_runtime.text(report))
    else:
        _emit(report, fmt)
    return node_runtime.exit_code(report)


def _posture_guards(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture guards` (G619)."""
    from kube_noob import guards
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    refuse_if_no_objects([d for _, docs in files for d in docs])
    report = guards.report(files, a.accept)
    if a.format == "text":
        _tprint(guards.text(report))
    else:
        _emit(report, fmt)
    return guards.exit_code(report)


def _posture_lowered(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture lowered` (G647)."""
    from kube_noob import lowered
    from kube_noob.yamlio import load_documents

    logs = [(f, _read(f).split("\n")) for f in a.audit_log]
    now = [d.data for _, text in _yaml_files(a.file) for d in load_documents(text)] if a.file else None
    was = [d.data for _, text in _yaml_files(a.before) for d in load_documents(text)] if a.before else None
    result = lowered.report(logs, now, was)
    if a.format == "text":
        _tprint(lowered.text(result))
    else:
        _emit(result, fmt)
    return lowered.exit_code(result)


def _agent_box(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob agent-box` (G769)."""
    from kube_noob import agentbox
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import dump_yaml, load_documents

    if a.example:
        print(agentbox.example(), end="")
        return 0
    if not a.box:
        raise ConfigError("give the agent's file, or --example for one to begin with")
    if a.file and not a.check:
        raise ConfigError("-f is the export of the cluster for --check")
    given = load_documents(_read(a.box))
    if len(given) != 1:
        raise ConfigError(f"{a.box}: one agent in one file, and this has {len(given)} documents")
    if given[0].duplicate_keys:
        raise ConfigError(f"{a.box}: a key is there twice")
    box = agentbox.read(given[0].data)
    if a.check:
        if not a.file:
            raise ConfigError("--check needs an export of the cluster (-f)")
        docs = [d for _, text in _yaml_files(a.file) for d in load_documents(text)]
        refuse_if_no_objects(docs)
        r = agentbox.check(box, [d.data for d in docs if isinstance(d.data, dict)], a.accept)
        _tprint(agentbox.text(r)) if a.format == "text" else _emit(r, fmt)
        return agentbox.exit_code(r)
    made = agentbox.documents(box)
    written = "".join("---\n" + dump_yaml(d) for d in made)
    if a.format not in ("text", "yaml"):
        _emit({"command": "agent-box", "agent": box.user, "documents": made, "applied": False,
               "notes": agentbox.told(box)}, fmt)  # fmt: skip
    elif a.output:
        Path(a.output).write_text(written, encoding="utf-8")
        _tprint("\n".join([*agentbox.told(box), f"written to {a.output}, and nothing is applied. Next:",
                           *(f"  {x}" for x in agentbox.steps(box, a.output))]))  # fmt: skip
    else:
        _tprint(written.rstrip("\n"))
    return 0


def _posture_one_node(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture one-node` (G623)."""
    from kube_noob import onenode
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    refuse_if_no_objects([d for _, docs in files for d in docs])
    report = onenode.report(files, a.accept)
    if a.format == "text":
        _tprint(onenode.text(report))
    else:
        _emit(report, fmt)
    return onenode.exit_code(report)


def _posture_placement(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture placement` (G656)."""
    from kube_noob import placement
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    refuse_if_no_objects([d for _, docs in files for d in docs])
    given = placement.Sources(files, _dump(a.containerd), _dump(a.crio))
    report = placement.report(given, a.accept)
    if a.format == "text":
        _tprint(placement.text(report))
    else:
        _emit(report, fmt)
    return placement.exit_code(report)


def _lines(path: str) -> Iterable[str]:
    """A text file line by line: an audit log can be larger than the memory."""
    if path == "-":
        yield from sys.stdin
        return
    if Path(path).is_dir():
        raise ConfigError(f"{path} is a folder: give the files in it by name")
    with Path(path).open(encoding="utf-8", errors="replace") as f:
        yield from f


def _posture_seccomp(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture seccomp` (G643)."""
    from kube_noob import seccomp

    files: list[tuple[str, str | Exception]] = []
    for given in a.file:
        path = Path(given)
        inside = [path]
        if given != "-" and path.is_dir():
            inside = [p for p in sorted(path.rglob("*")) if p.is_symlink() or not p.is_dir()]
            if not inside:
                raise ConfigError(f"{given} holds no file")
        for p in inside:
            name = "stdin" if given == "-" else str(p)
            if p is not path:  # a pod can name any file there, whatever it is called
                if p.is_dir():
                    if not p.resolve().is_relative_to(path.resolve()):
                        files.append((name, ValueError("it is a link to a directory elsewhere, which is not followed")))
                    continue
                if not p.is_file():
                    files.append((name, ValueError("it is no file that can be read")))
                    continue
            try:
                if given != "-" and p.stat().st_size > seccomp.MOST_BYTES:
                    files.append(
                        (name, ValueError(f"it is larger than {seccomp.MOST_BYTES >> 20} MiB and was not read"))
                    )
                    continue
                files.append((name, _read(given if given == "-" else str(p))))
            except (OSError, UnicodeDecodeError) as exc:
                if p is path and isinstance(exc, OSError):
                    raise
                files.append((name, ValueError(f"it cannot be read: {type(exc).__name__}")))
    runtime = {"containerd": seccomp.CONTAINERD, "cri-o": seccomp.CRIO}.get(a.runtime or "", "")
    report = seccomp.report(files, a.accept, runtime)
    if a.format == "text":
        _tprint(seccomp.text(report))
    else:
        _emit(report, fmt)
    return seccomp.exit_code(report)


def _posture_accounts(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture accounts` (G642)."""
    from kube_noob import accounts
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    refuse_if_no_objects([d for _, docs in files for d in docs])
    if a.every_api_server and not a.audit_log:
        raise ConfigError("--every-api-server is about the logs: give them with --audit-log")
    log = accounts.read_log(line for f in a.audit_log for line in _lines(f)) if a.audit_log else None
    report = accounts.report(files, log, a.accept, every_api_server=a.every_api_server)
    if a.format == "text":
        _tprint(accounts.text(report))
    else:
        _emit(report, fmt)
    return accounts.exit_code(report)


def _posture_rights(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture rights` (G683)."""
    from kube_noob import smallest
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    only = smallest.wanted(a.only_accounts)
    if not 0 <= a.days <= 3650:
        raise ConfigError("--days takes a number from 0 to 3650")
    target = Path(a.output_dir) if a.output_dir else None
    if target is not None and target.exists() and (not target.is_dir() or any(target.iterdir())):
        raise ConfigError(f"--output-dir takes a new or an empty folder: {target}")
    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    refuse_if_no_objects([d for _, docs in files for d in docs])
    trail = smallest.read_log(line for f in a.audit_log for line in _lines(f))
    report, out = smallest.report(files, trail, only, a.days, a.every_api_server, a.accept, a.narrow)
    said = smallest.text(report)
    out = out if target is not None else {}
    if target is not None and out:
        target.mkdir(parents=True, exist_ok=True)
        for name, body in out.items():
            (target / name).write_text(body, encoding="utf-8", errors="replace")
        said += f"\nwritten into {target}: {', '.join(out)}"
    report["written"] = [str(target / name) for name in out] if target is not None else []
    _tprint(said) if a.format == "text" else _emit(report, fmt)
    return smallest.exit_code(report)


def _posture_tokens(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture tokens` (G677)."""
    from kube_noob import tokens
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    tokens.number(a.token)  # before anything is read
    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    refuse_if_no_objects([d for _, docs in files for d in docs])
    trail = tokens.read_log(line for f in a.audit_log for line in _lines(f))
    report = tokens.report(files, trail, a.every_api_server, a.accept, a.token)
    _tprint(tokens.text(report)) if a.format == "text" else _emit(report, fmt)
    return tokens.exit_code(report)


def _posture_unguarded(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture unguarded` (G678)."""
    from kube_noob import unguarded
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    refuse_if_no_objects([d for _, docs in files for d in docs])
    report = unguarded.report(files, a.accept)
    _tprint(unguarded.text(report)) if a.format == "text" else _emit(report, fmt)
    return unguarded.exit_code(report)


def _posture_detections(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture detections` (G679)."""
    from kube_noob import detections
    from kube_noob.yamlio import load_documents

    if a.follow and (len(a.log) != 1 or a.accept or a.export or a.format not in ("text", "json")):
        raise ConfigError("--follow takes one --log, a file or '-', and says what comes as text or as json: nothing is "
                          "accepted beforehand")  # fmt: skip
    if not a.follow and (a.again != 300 or a.silence != 300):
        raise ConfigError("--again and --silence belong to --follow")
    if not 10 <= a.again <= 86_400 or not (a.silence == 0 or 5 <= a.silence <= 86_400):
        raise ConfigError("--again takes 10 to 86400 seconds, and --silence 5 to 86400 or 0")
    if a.export:
        if a.rules or a.log or a.map or a.accept:
            raise ConfigError("--export only writes the recordings: give nothing else with it")
        try:
            names_ = detections.export(Path(a.export))
        except OSError as exc:
            raise ConfigError(str(exc)) from exc
        _tprint(f"wrote {len(names_)} files into {a.export}: one audit log for each recording, and index.json, which "
                "holds what was done and the auditID of each request of the attacker")  # fmt: skip
        return 0
    if a.alerts:
        from kube_noob import answerkey

        if a.rules or a.log or a.map or a.accept or a.follow:
            raise ConfigError("--alerts holds the alerts of a tool to the recordings: give nothing else with it")
        scored = answerkey.score(line for f in a.alerts for line in _lines(f))
        _tprint(answerkey.text(scored)) if a.format == "text" else _emit(scored, fmt)
        return answerkey.exit_code(scored)
    if not a.rules and not a.log:
        if a.map or a.accept:
            raise ConfigError("give the rules with -r")
        _tprint(detections.listing())
        return 0
    names = {}
    for x in a.map:
        old, eq, new = x.partition("=")
        whole = old.endswith(".")  # a prefix that a product puts before every field
        if not eq or not old or (not new and not whole) or (new and new.endswith(".") is not whole):
            raise ConfigError("--map takes FIELD=PATH, such as capabilities=requestObject.spec.containers, or a prefix "
                              f"and what stands for it, such as kubernetes.audit.= , and not {x}")  # fmt: skip
        names[old] = new
    files = [(n, load_documents(text)) for n, text in _yaml_files(a.rules)] if a.rules else [
        ("rules.yml", load_documents(detections.own_rules()))]  # fmt: skip
    if a.follow:
        asked = detections._Names(names)
        held = detections.rules(files, asked)[0]
        return _follow(a, held, names, set(names) - asked.used)
    if a.log:
        report = detections.on_a_log(files, names, (line for f in a.log for line in _lines(f)), a.accept)
    else:
        report = detections.report(files, names, a.accept)
    _tprint(detections.text(report)) if a.format == "text" else _emit(report, fmt)
    return detections.exit_code(report)


def _withdrawn(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob withdrawn` (G685)."""
    from kube_noob import withdrawn

    if "" in a.report:
        raise ConfigError("a report without a name: is a variable empty?")
    if folder := next((f for f in [*a.report, a.newer] if f and f != "-" and Path(f).is_dir()), None):
        raise ConfigError(f"{folder} is a folder: give the reports in it by name")
    kept = withdrawn.load(_read(a.newer) if a.newer else None)
    if a.made_with and a.made_with not in kept.commands and not (a.report or a.made_by):
        raise ConfigError(f"the list has nothing about {a.made_with!r}, right or wrong. It has answers of: "
                          f"{', '.join(kept.commands)}")  # fmt: skip
    if bad := [v for v in a.made_by if not re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,4}", v)]:
        raise ConfigError(f"--version takes a version such as 0.14.0, and not {bad[0]!r}")
    only = (a.made_with,) if a.made_with else ()
    asked = [] if a.report else [withdrawn.Made(v, v, only) for v in a.made_by]
    unread = []
    for name, made, silent in withdrawn.from_files((f, _read(f)) for f in a.report):
        if other := next((m for m in made if only and m.commands and a.made_with not in m.commands), None):
            raise ConfigError(f"{name} says that it is of {' or '.join(other.commands)}, and not of {a.made_with}")
        asked += [withdrawn.Made(name, m.version, only or m.commands) for m in made]
        unread += [name] if silent else []
    if a.report and a.made_by:  # what the reports do not say
        if len(a.made_by) > 1 or not unread:
            raise ConfigError("--version beside reports is the one version of those that do not say it"
                              + ("" if unread else ", and each of these does"))  # fmt: skip
        asked += [withdrawn.Made(name, a.made_by[0], only) for name in unread]
        unread = []
    report = withdrawn.report(kept, asked, unread, a.accept, a.made_with)
    _tprint(withdrawn.text(report)) if a.format == "text" else _emit(report, fmt)
    return withdrawn.exit_code(report)


def _follow(a: argparse.Namespace, held: Any, given: dict[str, str], unused: set[str]) -> int:
    """`kube-noob posture detections --follow` (G686)."""
    import io
    import time
    from datetime import UTC, datetime

    from kube_noob import follow

    def wall() -> datetime:
        return datetime.now(UTC)

    def say(x: dict[str, Any]) -> None:
        _write_document((json_document(x) if a.format == "json" else follow.text(x)) + "\n")
        sys.stdout.flush()

    if not any(not r.unread for r in held):
        raise ConfigError("no rule in the files can be run")
    source = follow.Source(a.log[0])
    out = _raw_stdout()
    if isinstance(out, io.TextIOWrapper):
        out.reconfigure(errors="backslashreplace")  # a name that the terminal cannot show ends nothing
    ending = follow.Ending()
    first = follow.begin(held, source, unused)
    follower = follow.Follower(held, say, time.monotonic, wall, a.again, a.silence, given)
    follower.say(first)
    return follow.run(follower, source, ending)


def _lookout_engine(a: argparse.Namespace, say: Any, learn: Any) -> Any:
    from kube_noob import detections, lookout, rhacs_run
    from kube_noob import rhacs_engine as eng
    from kube_noob.yamlio import load_documents

    files = [(n, load_documents(text)) for n, text in _yaml_files(a.rules)] if a.rules else [
        ("rules.yml", load_documents(detections.own_rules()))]  # fmt: skip
    raw = rhacs_run.raw_policies(_yaml_or_json_files(a.policies)) if a.policies else rhacs_run.bundled()
    every = [] if a.no_policies else rhacs_run.read_policies(raw).held
    held = [p for p in every if "RUNTIME" in p.stages and rhacs_run._source(p) == eng.PROCESS]
    keep = Path(a.keep) if a.keep else None
    if keep is not None:
        keep.mkdir(parents=True, exist_ok=True)
        keep.chmod(0o700)
    state = Path(a.state) if getattr(a, "state", None) else None
    return lookout.Engine(
        say, rules=detections.rules(files, detections._Names({}))[0], policies=held,
        usual=lookout.Usual.open(state, learn), keep=keep, least=a.level,
    )  # fmt: skip


def _posture_lookout(a: argparse.Namespace) -> int:
    """`kube-noob posture lookout` (G703)."""
    import threading
    from datetime import UTC, datetime, timedelta

    from kube_noob import follow, lookout, pager
    from kube_noob.yamlio import dump_documents

    if not (a.events or a.audit_log):
        raise ConfigError("give a log: Tetragon's export (--events), the API server's audit log (--audit-log), or both")
    if not a.alertmanager and (a.alertmanager_token or a.alertmanager_ca or a.alert_label):
        raise ConfigError("--alertmanager says where to, and the others are for it")
    more = pager.labels(a.alert_label)
    if a.alertmanager:
        pager.address(a.alertmanager)
    if a.manifest:
        if a.alertmanager_token or a.alertmanager_ca:
            raise ConfigError("--manifest writes no token and no CA into the cluster: print it without them, and add "
                              "both with the volumes they come from")  # fmt: skip
        sends = [a.alertmanager, *(f"{k}={v}" for k, v in more.items())] if a.alertmanager else []
        _write_document(dump_documents(lookout.manifests(a.image, a.events or "", a.audit_log or "", pager=sends)))
        return 0
    if not 0 <= a.learn <= 10_000 or not 0 <= a.silence <= 86_400:
        raise ConfigError("--learn is a number of hours, and --silence one of seconds")
    if a.events == a.audit_log == "-":
        raise ConfigError("only one input can come from stdin")

    one = threading.Lock()  # a line of the delivery does not get into one of an incident

    def write(x: dict[str, Any]) -> None:
        with one:
            _write_document((json_document(x) if a.format == "json" else lookout.said(x)) + "\n")
            sys.stdout.flush()

    out: pager.Pager | None = None
    if a.alertmanager:
        board = pager.Board(more, "+".join(n for n, v in (("events", a.events), ("audit", a.audit_log)) if v))
        token, ca = (Path(x) if x else None for x in (a.alertmanager_token, a.alertmanager_ca))
        out = pager.Pager(a.alertmanager, board, lambda t: write({"kind": "delivery", "what": t}),
                            token=token, ca=ca)  # fmt: skip

    def say(x: dict[str, Any]) -> None:
        write(x)
        if out is not None:
            out.take(x)

    try:
        engine = _lookout_engine(a, say, timedelta(hours=a.learn))
        for what in a.accept:
            engine.usual.accept(what)
        logs = {k: v for k, v in (("events", a.events), ("audit", a.audit_log)) if v}
        sources = {k: follow.Source(v) for k, v in logs.items()}
        ending = follow.Ending()
        learning = engine.usual.learning(datetime.now(UTC))
        say({"kind": "begin", "logs": ", ".join(logs.values()), "rules": len(engine.rules),
             "policies": len(engine.policies), "usual": len(engine.usual.held) - learning,
             "learning": learning})  # fmt: skip
        if out is not None:
            board.goes_on = lambda: {i.id for i in list(engine.open.values())}
            out.start()
        code = lookout.run(engine, sources, ending, silence=a.silence, state=Path(a.state) if a.state else None)
        return code if out is None or out.stop() else code or 5
    except (lookout.WatchError, OSError) as exc:
        raise ConfigError(str(exc)) from exc


def _posture_investigate(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture investigate` (G704)."""
    from datetime import timedelta

    from kube_noob import lookout, rhacs_run

    if a.verify:
        n, wrong = lookout.verify(Path(a.verify))
        _tprint(f"{n} lines are as they were written" + (f", and then {wrong}" if wrong else ""))
        return 1 if wrong else 0
    if not (a.events or a.audit_log):
        raise ConfigError("give a log: Tetragon's export (--events), the API server's audit log (--audit-log), or both")
    if [*a.events, *a.audit_log, a.learned].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    times = []
    for flag, given in (("--after", a.after), ("--before", a.before)):
        times.append(lookout._day(given) if given else None)
        if given and times[-1] is None:
            raise ConfigError(f"{flag}: give a time with its zone, such as 2026-12-31T14:00:00Z")
    space, _, pod = a.pod.rpartition("/") if a.pod else ("", "", "")
    engine = _lookout_engine(a, lambda _: None, timedelta(days=36_500))
    if a.learned:
        for p in rhacs_run.read_processes(_read(a.learned).splitlines()).known.values():
            if p.pod and p.binary:
                box = f"{p.namespace}/{engine._workload(p)}/{p.container}"
                engine.usual.held.setdefault(box, {"from": "1900-01-01T00:00:00Z", "programs": {}})["programs"][
                    p.binary
                ] = 1
    lines = [[x for f in files for x in _read(f).splitlines()] if files else None for files in (a.events, a.audit_log)]
    told = lookout.investigate(engine, *lines, namespace=space, pod=pod, after=times[0], before=times[1])
    _tprint(lookout.text(told)) if a.format == "text" else _emit(told, fmt)
    return lookout.exit_code(told)


def _posture_fixes(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture fixes` (G725)."""
    from kube_noob import fixes
    from kube_noob.yamlio import dump_documents

    if [a.report, *a.file].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    target = Path(a.canary) if a.canary else None
    if target is not None and (target.exists() or target.is_symlink()):
        raise ConfigError(f"--canary: {a.canary} is there already, and nothing is written over it")
    try:
        said, pods = fixes.report(_read(a.report), "\n---\n".join(text for _, text in _yaml_files(a.file)), a.complete)
    except fixes.FixError as exc:
        raise ConfigError(str(exc)) from exc
    if target is not None and pods:
        target.write_text(dump_documents(pods), encoding="utf-8")
    _tprint(fixes.text(said)) if a.format == "text" else _emit(said, fmt)
    if target is not None:
        n = len(pods)
        print(
            f"{n} pod{'' if n == 1 else 's'} written to {a.canary}: read it before you apply it" if pods
            else "no canary is written: nothing is open that one would settle",
            file=sys.stderr,
        )  # fmt: skip
    return fixes.exit_code(said)


def _posture_threads(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture threads` (G706)."""
    from kube_noob import threads
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    if a.script:
        if a.evidence or a.file or a.accept:
            raise ConfigError("--script only prints the script: give nothing else with it")
        sys.stdout.write(threads.script())
        return 0
    if not a.evidence:
        raise ConfigError(
            "give what the script printed on a node. The script: kube-noob posture threads --script > node-threads.sh"
        )
    texts = []
    for name in a.evidence:
        with open(name, "rb") as f:
            held = f.read(threads.MAX_BYTES + 1)
        if len(held) > threads.MAX_BYTES:
            raise ConfigError(f"{name} is larger than {threads.MAX_BYTES // 1024 // 1024} MiB")
        texts.append((name, held.decode("utf-8-sig", "replace")))
    docs = [d for _, text in _yaml_files(a.file) for d in load_documents(text)]
    if a.file:
        refuse_if_no_objects(docs)
    try:
        report = threads.report(texts, [d.data for d in docs], a.accept)
    except threads.NotEvidence as exc:
        raise ConfigError(str(exc)) from None
    _tprint(threads.text(report)) if a.format == "text" else _emit(report, fmt)
    return threads.exit_code(report)


def _posture_sensor(a: argparse.Namespace) -> int:
    """`kube-noob posture sensor` (G708)."""
    from kube_noob import sensor

    for ns in a.refuse:
        if not _DNS_LABEL.fullmatch(ns):
            raise ConfigError(f"--refuse takes the name of a namespace, and not {ns[:60]!r}")
    if a.manifest:
        if not a.image or "@sha256:" not in a.image:
            raise ConfigError(
                "--manifest needs --image with a digest (name@sha256:...): it gets rights over the node, so what runs "
                "there must not change by itself"
            )
        docs = sensor.manifests(a.image, a.refuse)
        sys.stdout.write(yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True))
        return 0
    if not sys.platform.startswith("linux"):
        raise ConfigError("it runs on a Linux node. --manifest prints what puts it there")
    try:
        return sensor.run(Path(a.out) if a.out else None, refuse=a.refuse, seconds=a.seconds)
    except OSError as exc:
        raise ConfigError(f"it cannot start: {exc.strerror}") from None


def _posture_packets(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture packets` (G705)."""
    from kube_noob import packets
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    if [*a.capture, *a.file].count("-") > 1:
        raise ConfigError("only one input can come from stdin")
    docs = [d for _, text in _yaml_files(a.file) for d in load_documents(text)]
    if a.file:
        refuse_if_no_objects(docs)

    def captures() -> Iterator[tuple[str, BinaryIO]]:
        for name in a.capture:
            if name == "-":
                yield "stdin", sys.stdin.buffer
            else:
                with open(name, "rb") as f:
                    yield name, f

    try:
        report = packets.report(captures(), [d.data for d in docs], cni=a.cni, accept=a.accept)
    except packets.NotCapture as exc:
        raise ConfigError(str(exc)) from None
    _tprint(packets.text(report)) if a.format == "text" else _emit(report, fmt)
    return packets.exit_code(report)


def _posture_incidents(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture incidents` (G687)."""
    from kube_noob import detections, joined

    if [*a.audit_log, *a.alerts].count("-") > 1:
        raise ConfigError("standard input can be one of the files and not two")
    alerts = joined.read(line for f in a.alerts for line in _lines(f))
    found = joined.join(alerts, (line for f in a.audit_log for line in _lines(f)) if a.audit_log else None)
    report = joined.report(alerts, found, a.accept)
    _tprint(joined.text(report)) if a.format == "text" else _emit(report, fmt)
    return detections.exit_code(report)


def _posture_queries(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture queries` (G684)."""
    from kube_noob import detections, queries, re2, sanitize
    from kube_noob.yamlio import load_documents

    if a.mapping and a.to == "loki":
        raise ConfigError("--mapping is what an index of Elasticsearch or OpenSearch says of its fields")
    if a.to != "loki" and (a.selector or a.window):
        raise ConfigError("--selector and --window belong to a query of Loki: --for loki")
    selector, window = a.selector or queries.SELECTOR, a.window or "5m"
    one = r'\s*[A-Za-z_]\w*\s*(=~|!~|!=|=)\s*("([^"\\\n]|\\.)*"|`[^`\n]*`)\s*'
    if not re.fullmatch(rf"\{{{one}(,{one})*\}}", selector.strip(), re.ASCII):
        raise ConfigError("--selector takes the labels of the stream, such as '{log_type=\"audit\"}'")
    if all(m[1] in ("!=", "!~") or len(m[2]) == 2 or (m[1] == "=~" and re2.matches(f"^(?:{m[2][1:-1]})$", ""))
           for m in re.finditer(one, selector)):  # fmt: skip
        raise ConfigError("--selector has to say of one label what it is, and not only what it is not")
    if not re.fullmatch(r"[1-9][0-9]{0,4}[smhd]", window):
        raise ConfigError("--window takes a time such as 5m")
    if window.endswith("s") and int(window[:-1]) < 60:
        raise ConfigError("--window has to be a minute at least: the alerts are looked at once a minute")
    if not re.fullmatch(r"([A-Za-z_][\w-]*(\.[A-Za-z_][\w-]*)*)?", a.under, re.ASCII):
        raise ConfigError("--under takes the place of the event in what is kept, such as kubernetes.audit")
    target = Path(a.output_dir) if a.output_dir else None
    if target is not None and target.exists() and (not target.is_dir() or any(target.iterdir())):
        raise ConfigError(f"--output-dir takes a new or an empty folder: {target}")
    given = _yaml_files(a.rules) if a.rules else [("rules.yml", detections.own_rules())]
    held = sanitize.loads_bounded(_read(a.mapping)) if a.mapping else None
    files = [(name, load_documents(text)) for name, text in given]
    report, out = queries.report(files, a.to, a.under, selector.strip(), window, held, a.accept)
    report["written"] = []
    if target is not None and out:
        target.mkdir(parents=True, exist_ok=True)
        for name, what in out.items():
            (target / name).write_text(queries.body(name, what), encoding="utf-8", errors="replace")
        report["written"] = [str(target / name) for name in out]
    if a.format == "text":
        said = queries.text(report)
        _tprint(said + (f"\nwritten into {target}: {', '.join(out)}" if report["written"] else ""))
    else:
        _emit(report, fmt)
    return queries.exit_code(report)


def _posture_left_behind(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture left-behind` (G682)."""
    from kube_noob import leftbehind, tokens
    from kube_noob.containment.runtime import parse_time
    from kube_noob.yamlio import load_documents

    who = [leftbehind.start(w) for w in a.who]
    since = parse_time(a.since) if a.since else None
    if "-" in a.audit_log:
        raise ConfigError("the log is read more than once, which standard input cannot be: give a file")
    lists: dict[tuple[int, int], list[Any]] = {}  # each list as it was exported, since one of all namespaces shows it
    for i, (_, text) in enumerate(_yaml_files(a.file) if a.file else ()):
        for d in load_documents(text):
            lists.setdefault((i, d.list_of if d.list_of >= 0 else -1 - d.index), []).append(d.data)
    now = leftbehind.Now([{"items": held} for held in lists.values()]) if a.file else None
    if now is not None:
        now.taken = parse_time(a.taken) if a.taken else tokens._taken(list(now.held.values()))
    trail = leftbehind.follow(who, lambda: (line for f in a.audit_log for line in _lines(f)), since, now)
    report = leftbehind.report(trail, now, a.accept)
    _tprint(leftbehind.text(report)) if a.format == "text" else _emit(report, fmt)
    return leftbehind.exit_code(report)


def _posture_first_seen(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture first-seen` (G680)."""
    from kube_noob import firstseen
    from kube_noob.containment.runtime import parse_time
    from kube_noob.detections import _count

    since = parse_time(a.since) if a.since else None
    if not a.past and since is None:
        raise ConfigError("give the log of the past with --past, or --since TIME to divide --log there")
    if not a.log and not a.save:
        raise ConfigError("give the log to look at with --log, or --save FILE to keep the past for later")
    if "-" in a.log and not a.past:
        raise ConfigError("--since reads --log twice, which standard input cannot be: give a file")
    if a.save:
        firstseen.may_write(Path(a.save))
    past = firstseen.Past()
    for f in a.past or a.log:
        firstseen.learn(_lines(f), since, past)
    if not a.log:
        if not past.lines:
            raise ConfigError("the past holds no audit event, so there is nothing to keep")
        firstseen.write(Path(a.save), past)
        _tprint(f"wrote {a.save}: what {_count(len(past.accounts), 'account')} did in {_count(past.lines, 'line')}")
        return 0
    report, whole = firstseen.report(past, (line for f in a.log for line in _lines(f)), a.accept, since)
    _tprint(firstseen.text(report)) if a.format == "text" else _emit(report, fmt)
    if a.save:
        firstseen.write(Path(a.save), whole)
    return firstseen.exit_code(report)


def _posture_applied(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture applied` (G634)."""
    from kube_noob import applied
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    if a.script:
        if a.evidence or a.file or a.accept:
            raise ConfigError("--script only prints the script: give nothing else with it")
        sys.stdout.write(applied.script())
        return 0
    if not a.evidence or not a.file:
        raise ConfigError(
            "give what the script printed on a node, and the pods with -f. The script: kube-noob posture applied "
            "--script > node-evidence.sh"
        )
    texts = []
    for name in a.evidence:
        with open(name, "rb") as f:
            held = f.read(applied.MAX_BYTES + 1)
        if len(held) > applied.MAX_BYTES:
            raise ConfigError(f"{name} is larger than {applied.MAX_BYTES // 1024 // 1024} MiB")
        texts.append((name, held.decode("utf-8-sig", "replace")))
    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    refuse_if_no_objects([d for _, docs in files for d in docs])
    try:
        report = applied.report(texts, files, a.accept)
    except applied.NotEvidence as exc:
        raise ConfigError(str(exc)) from None
    if a.format == "text":
        _tprint(applied.text(report))
    else:
        _emit(report, fmt)
    return applied.exit_code(report)


def _posture_images(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture images` (G635)."""
    from kube_noob import running
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    refuse_if_no_objects([d for _, docs in files for d in docs])
    report = running.report(files, a.accept)
    if a.format == "text":
        _tprint(running.text(report))
    else:
        _emit(report, fmt)
    return running.exit_code(report)


def _posture_off_switch(a: argparse.Namespace, fmt: str) -> int:
    """`kube-noob posture off-switch` (G624)."""
    from kube_noob import offswitch
    from kube_noob.attack_paths import refuse_if_no_objects
    from kube_noob.yamlio import load_documents

    files = [(name, load_documents(text)) for name, text in _yaml_files(a.file)]
    refuse_if_no_objects([d for _, docs in files for d in docs])
    report = offswitch.report(files, a.accept)
    if a.format == "text":
        _tprint(offswitch.text(report))
    else:
        _emit(report, fmt)
    return offswitch.exit_code(report)


def _posture(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob import attack_paths as ap

    if a.posture_cmd in {"snapshot", "diff", "report"}:
        return _posture_drift(a, s, fmt)
    if a.posture_cmd == "contain":
        return _posture_contain(a, fmt)
    if a.posture_cmd == "tripwires":
        return _posture_tripwires(a, fmt)
    if a.posture_cmd == "harden":
        return _posture_harden(a, fmt)
    if a.posture_cmd == "netpol":
        return _posture_netpol(a, fmt)
    whole = {
        "nodes": _posture_nodes,
        "kubelet": _posture_kubelet,
        "runtime": _posture_runtime,
        "host": _posture_host,
        "guards": _posture_guards,
        "lowered": _posture_lowered,
        "one-node": _posture_one_node,
        "placement": _posture_placement,
        "off-switch": _posture_off_switch,
        "applied": _posture_applied,
        "images": _posture_images,
        "accounts": _posture_accounts,
        "tokens": _posture_tokens,
        "rights": _posture_rights,
        "unguarded": _posture_unguarded,
        "detections": _posture_detections,
        "queries": _posture_queries,
        "incidents": _posture_incidents,
        "investigate": _posture_investigate,
        "packets": _posture_packets,
        "sensor": lambda a, _: _posture_sensor(a),
        "fixes": _posture_fixes,
        "threads": _posture_threads,
        "lookout": lambda a, _: _posture_lookout(a),
        "first-seen": _posture_first_seen,
        "left-behind": _posture_left_behind,
        "seccomp": _posture_seccomp,
    }
    if run := whole.get(a.posture_cmd):
        if getattr(a, "follow", False):  # it has no end, and so no limit of time
            return run(a, fmt)
        with _whole_cluster(f"posture {a.posture_cmd}"):
            return run(a, fmt)
    if a.posture_cmd == "controls":
        from kube_noob import controls

        cat = controls.catalogue()
        if a.format in {"json", "yaml"}:
            _emit(cat, fmt)
        else:
            _write_document(controls.render_text(cat))
        return 0
    if a.posture_cmd == "reach":
        return _posture_reach(a, s, fmt)

    if not 1 <= a.top <= ap.MAX_PATHS:
        raise ConfigError(f"--top must be 1-{ap.MAX_PATHS}")
    if a.live:
        if a.file:
            raise ConfigError("pass -f manifests or --live, not both")
        if not s.cluster.enabled:
            raise ConfigError("--live needs read-only cluster access: pass --cluster-enabled or set cluster.enabled")
        from kube_noob.debug.cluster import get_backend

        out = ap.scan(ap.collect_live(get_backend(s), a.namespaces), top=a.top)
    else:
        if not a.file:
            raise ConfigError("pass the manifests with -f (repeat for several), or --live with --cluster-enabled")
        if len(a.namespaces or []) > 1:
            raise ConfigError(
                "with -f, -n is the one namespace objects without a namespace are placed in (as kubectl apply -n); "
                "every namespace in the files is scanned"
            )
        try:
            out = ap.scan_manifests(
                "\n---\n".join(_read(f) for f in a.file),
                top=a.top,
                default_namespace=_dns_label((a.namespaces or [None])[0]),
            )
        except ap.ScanError as exc:
            raise ConfigError(str(exc)) from exc
    if a.format == "text":
        from kube_noob.blast_radius import flat

        # Every field can carry a name or a path from the input, and a newline in one printed a forged row: one line
        # each, as the blast radius prints them (G273).
        _tprint(flat(out["summary"]))
        for path in out["paths"]:
            br = path["blastRadius"]
            head = f"#{path['rank']}  score {path['score']}  {flat(path['exposure']['kind'])}"
            _tprint(f"\n{head} -> {flat(br['capability'])} ({flat(br['scope'])})")
            for st in path["steps"]:
                _tprint(f"    {flat(st['from'])} --{flat(st['edge'])}--> {flat(st['to'])}")
                _tprint(f"        {flat(st['evidence'])}")
            _tprint("    fix: " + "; or ".join(flat(f) for f in path["fix"]))
        if out["notRead"]:
            # The JSON caps the list at 50 and counts the rest; the text said neither (G276).
            total = len(out["notRead"]) + int(out.get("notReadWithheld", 0))
            more = f"; and {total - 10} more" if total > 10 else ""
            _tprint(f"\n{total} object(s) not read: " + "; ".join(flat(n) for n in out["notRead"][:10]) + more)
        if out.get("refused"):
            # The part a gate fails on, in the text view as well as the JSON (G221's rule, G276).
            total = len(out["refused"]) + int(out.get("refusedWithheld", 0))
            more = f"; and {total - 10} more" if total > 10 else ""
            listed = "; ".join(flat(n) for n in out["refused"][:10])
            _tprint(f"{total} of them refused (a gate fails on these): {listed}{more}")
        for note in (out.get("assumptions") or [])[:10]:
            _tprint(f"assumed: {flat(note)}")
        if out["secretsIgnored"]:
            _tprint(f"{out['secretsIgnored']} Secret object(s) in the input were ignored, unread.")
        # The input-specific limitations only. The three standing ones are documented; these name objects in THIS
        # scan whose exposure edge could not be traced, and a caveat that lives only in the JSON renderer is the
        # defect G221 was about -- the text reader is the one most likely to act on the number above.
        for line in out["limitations"][len(ap.STANDING_LIMITATIONS) :]:
            _tprint("\nnote: " + flat(line))
    else:
        _emit(out, fmt)
    top_score = out["paths"][0]["score"] if out["paths"] else 0
    # `--require-complete` is the caller saying a partial answer is not an answer, and it says that whether or
    # not a score threshold came with it. Returning 0 here whenever `--fail-above` was absent made the flag do
    # nothing on its own: `posture scan -f x.yaml --require-complete` exited 0 on a Deployment the scan had
    # refused and named under `refused` (G353). `posture reach --require-complete` never needed a second flag.
    if a.fail_above is None and not a.require_complete:
        return 0
    if a.fail_above is not None and top_score > a.fail_above:
        return 1
    # A gate that was refused part of the input cannot pass it: 5, "the evidence was incomplete" (G276). A refused
    # privileged Deployment used to leave total 0 and exit 0. Only a refusal counts by default: a CRD the cluster
    # does not serve or a built-in role the bundle does not carry is normal, and gating on it meant no live scan
    # without KServe and Ray could ever pass. --require-complete gates on those too.
    key = "notRead" if a.require_complete else "refused"
    if out[key]:
        withheld = int(out.get(f"{key}Withheld", 0))
        what = "not read" if a.require_complete else "refused"
        unlisted = f", {withheld} not listed" if withheld else ""
        print(f"incomplete: {len(out[key]) + withheld} object(s) {what}{unlisted}; see {key}", file=sys.stderr)
        return 5
    return 0


_OPERATOR_SUFFIXES = (".yaml", ".yml", ".json")


def _operator_files(
    paths: list[str],
) -> tuple[list[tuple[str, list[Any]]], list[dict[str, str]], list[dict[str, str]]]:
    """Each file parsed on its own. A file named on the command line that cannot be read is refused (exit 2 or 4);
    a file found in a directory that cannot be read is named in the answer and makes it partial, because dropping it
    and answering from the rest is a shorter list that reads as a complete one (G270). In a directory every
    ``.yaml``, ``.yml`` and ``.json`` file is read, whatever the case of its suffix; links are not followed."""
    from kube_noob.operators import duplicate_key_note
    from kube_noob.yamlio import load_documents

    sources: list[tuple[str, list[Any]]] = []
    unreadable: list[dict[str, str]] = []
    refused: list[dict[str, str]] = []
    for given in paths:
        d = Path(given)
        if given == "-" or not d.is_dir():
            docs_in = load_documents(_read(given))
            if (note := duplicate_key_note(docs_in)) is not None:
                refused.append({"path": given, "reason": note})
            sources.append((given, [doc.data for doc in docs_in]))
            continue
        for f in sorted(d.rglob("*")):
            if not f.name.lower().endswith(_OPERATOR_SUFFIXES):
                continue
            rel = str(f.relative_to(d))
            if f.is_symlink() or not f.is_file():
                if f.is_symlink():
                    unreadable.append({"path": rel, "reason": "a link (not followed)"})
                continue
            try:
                docs_in = load_documents(f.read_text(encoding="utf-8"))
                docs = [doc.data for doc in docs_in]
                if (note := duplicate_key_note(docs_in)) is not None:
                    refused.append({"path": rel, "reason": note})
            except (UnicodeDecodeError, OSError) as exc:
                unreadable.append({"path": rel, "reason": f"not readable as UTF-8 text ({type(exc).__name__})"})
                continue
            except ManifestError as exc:
                unreadable.append({"path": rel, "reason": " ".join(str(exc).split())[:300]})
                continue
            sources.append((rel, docs))
        from kube_noob.gate import walk

        # A link to a directory is in no suffix filter, so the loop above never saw it (G444). A link to a file
        # is already listed by the loop, whether or not it resolves.
        unreadable += [
            {"path": str(entry.relative_to(d)), "reason": " ".join(why.split(": ", 1)[-1].split())[:300]}
            for entry, why in walk(d)[1]
            if not (entry.is_symlink() and entry.name.lower().endswith(_OPERATOR_SUFFIXES))
        ]
    return sources, unreadable, refused


def _operators_cmd(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob import operators

    if not 1 <= a.top <= operators.MAX_OPERATORS:
        raise ConfigError(f"--top must be 1-{operators.MAX_OPERATORS}")
    given = [
        name for name, on in (("-f", bool(a.file)), ("--must-gather", bool(a.must_gather)), ("--live", a.live)) if on
    ]
    if len(given) != 1:
        raise ConfigError("pass exactly one of -f manifests, --must-gather PATH or --live (with --cluster-enabled)")
    if a.namespaces and not a.live:
        raise ConfigError("-n works with --live; files and must-gathers are read whole")
    issues = a.operators_cmd == "issues"
    if issues:
        from kube_noob import operator_issues

        if a.openshift_version is not None:
            _version_flag(a.openshift_version, "--openshift-version")
        if not 1 <= a.issues <= operator_issues.MAX_ISSUES_PER_PACKAGE:
            raise ConfigError(f"--issues must be 1-{operator_issues.MAX_ISSUES_PER_PACKAGE}")
        release = operator_issues.Release()
    if a.live:
        if not s.cluster.enabled:
            raise ConfigError("--live needs read-only cluster access: pass --cluster-enabled or set cluster.enabled")
        from kube_noob.debug.cluster import get_backend

        backend = get_backend(s)
        collected = operators.collect_live(backend, a.namespaces)
        if issues:  # read even when a version is given, so a disagreement is said rather than hidden
            release = operator_issues.live_release(backend)
    elif a.must_gather:
        from kube_noob.mustgather import ingest
        from kube_noob.mustgather import operators as mg_operators

        try:
            bundle = ingest.open_bundle(Path(a.must_gather))
        except ingest.MustGatherError as exc:
            raise ConfigError(str(exc)) from exc
        collected = mg_operators.collect(bundle)
        if issues:  # the ClusterVersion is found by the analysers, which read the whole must-gather to find it
            from kube_noob.mustgather import analyse

            release = operator_issues.must_gather_release(analyse.analyse(bundle).as_dict()["cluster"])
    else:
        sources, unreadable, refused = _operator_files(a.file)
        collected = operators.from_sources(sources, unreadable, refused)
    if issues:
        release.given = a.openshift_version
        found = operator_issues.assess(
            collected, release=release, top=a.top, issues_per_package=a.issues, data_dir=s.data_dir
        )
        if a.format == "text":
            _tprint(operator_issues.render_text(found))
        else:
            _emit(found, fmt)
        if a.require_complete and not found["complete"]:
            print(
                f"refusing a complete verdict: the answer is {found['verdict']}, incomplete because "
                f"{'; '.join(found['incompleteBecause'])}",
                file=sys.stderr,
            )
            return 5
        return 0
    out = operators.inventory(collected, top=a.top)
    if a.format == "text":
        _tprint(operators.render_text(out))
    else:
        _emit(out, fmt)
    if a.require_complete and not out["complete"]:
        print(f"refusing a complete verdict: the inventory is {out['verdict']} ({out['summary']})", file=sys.stderr)
        return 5
    return 0


def _compliance_cmd(a: argparse.Namespace, fmt: str) -> int:
    """Compliance Operator results from files or a must-gather. There is no ``--live``: nothing here asks a cluster
    for anything, so the command needs no credential and no allowlist entry."""
    from kube_noob import compliance_results

    if not 1 <= a.top <= compliance_results.MAX_RULES:
        raise ConfigError(f"--top must be 1-{compliance_results.MAX_RULES}")
    given = [name for name, on in (("-f", bool(a.file)), ("--must-gather", bool(a.must_gather))) if on]
    if len(given) != 1:
        raise ConfigError("pass exactly one of -f manifests or --must-gather PATH")
    if a.must_gather:
        from kube_noob.mustgather import compliance as mg_compliance
        from kube_noob.mustgather import ingest

        try:
            bundle = ingest.open_bundle(Path(a.must_gather))
        except ingest.MustGatherError as exc:
            raise ConfigError(str(exc)) from exc
        collected = mg_compliance.collect(bundle)
    else:
        sources, unreadable, refused = _operator_files(a.file)
        collected = compliance_results.from_sources(sources, unreadable, refused)
    out = compliance_results.assess(collected, top=a.top)
    if a.format == "text":
        _tprint(compliance_results.render_text(out))
    else:
        _emit(out, fmt)
    if a.require_complete and not out["complete"]:
        print(
            f"refusing a complete verdict: the answer is {out['verdict']}, incomplete because "
            f"{'; '.join(out['undeterminedBecause'][:5])}",
            file=sys.stderr,
        )
        return 5
    return 0


def _print_poll(result: dict[str, Any]) -> None:
    ch = result["changes"]
    _tprint(
        f"{result['polledAt']}  {', '.join(result['namespaces']) or 'nothing readable'}: "
        f"{len(ch['opened'])} new, {len(ch['reopened'])} back again, {len(ch['resolved'])} resolved, "
        f"{len(result['open'])} open"
    )
    for row in result["open"]:
        _tprint(f"  {row['id']}  {row['headline']}")
    for err in result.get("errors", []):
        _tprint(f"  read failed: {err}")


def _watch(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    import threading

    from kube_noob.debug.cluster import get_backend
    from kube_noob.watch import Watcher, resolve_namespaces

    if not s.cluster.enabled:
        raise ConfigError("watch needs read-only cluster access: pass --cluster-enabled or set cluster.enabled")
    if a.interval is not None:
        if not 15 <= a.interval <= 3600:
            raise ConfigError("--interval must be 15 to 3600 seconds")
        s.watch.interval_seconds = a.interval
    watcher = Watcher(s, get_backend(s), resolve_namespaces(s, a.namespaces), getattr(a, "platform", None))
    if a.once:
        result = watcher.poll()
        _print_poll(result) if a.format == "text" else _emit(result, fmt)
        return 0
    stop = threading.Event()
    try:
        while not stop.is_set():
            result = watcher.poll()
            _print_poll(result) if a.format == "text" else _emit(result, fmt)
            sys.stdout.flush()
            stop.wait(s.watch.interval_seconds)
    except KeyboardInterrupt:
        return 0
    return 0


def _alerts(a: argparse.Namespace, kit: Any, fmt: str) -> int:
    """`alerts report|list|show`. The report is the `alert_report` tool's answer; list and show read the server's
    store and clean what they read, as the GET routes do."""
    from pydantic import ValidationError

    from kube_noob import sanitize
    from kube_noob import toolkit as tk
    from kube_noob.alert_report import render_text

    if a.alerts_cmd == "report":
        text = _read_text_or_file(a.file, "alerts report -f")
        try:
            req = tk.AlertReportIn(payload=text)
        except ValidationError as exc:
            raise ConfigError(
                f"{a.file}: not a payload this command reads (JSON, 2 to {tk.MAX_ALERT_PAYLOAD} characters)"
            ) from exc
        out = kit.alert_report(req)
        if a.format == "text":
            _tprint(render_text(out["report"]))
            _tprint(f"\nnot stored: {out['notStoredReason']}")
        else:
            _emit(out, fmt)
        return 0
    if a.alerts_cmd == "list":
        if not 1 <= a.limit <= 200:
            raise ConfigError("--limit must be 1-200")
        out = sanitize.result(kit.alert_report_list(tk.AlertReportListIn(limit=a.limit)))
        if a.format == "text":
            for row in out["reports"]:
                if row.get("unreadable"):
                    _tprint(f"{row['id']}  unreadable: {row['unreadable']}")
                    continue
                names = ", ".join(row.get("alertnames") or [])
                _tprint(f"{row['id']}  {row.get('receivedAt')}  {row.get('alerts')} alert(s)  {names}")
            _tprint(f"{len(out['reports'])} of {out['total']} kept" + (f" ({out['note']})" if out.get("note") else ""))
        else:
            _emit(out, fmt)
        return 0
    try:
        req_id = tk.AlertReportGetIn(id=a.report_id)
    except ValidationError as exc:
        raise ConfigError(f"{a.report_id[:80]!r} is not a report id") from exc
    out = sanitize.result(kit.alert_report_get(req_id))
    if a.format == "text":
        _tprint(render_text(out["report"], out))
    else:
        _emit(out, fmt)
    return 0


def _incidents(a: argparse.Namespace, kit: Any, fmt: str) -> int:
    from kube_noob import toolkit as tk

    cmd = a.incidents_cmd or "list"
    if cmd == "show":
        out = kit.incident(tk.IncidentIn(id=a.incident_id))
        _emit(out, fmt)
        return 0
    if cmd == "confirm":
        _emit(
            kit.incident_confirm(
                tk.IncidentConfirmIn(id=a.incident_id, cause=a.cause, fix=a.fix, confirmed_by_user=True)
            ),
            fmt,
        )
        return 0
    out = kit.incidents(
        tk.IncidentsIn(
            status="all" if getattr(a, "all", False) else "open", namespace=getattr(a, "namespace", None), limit=100
        )
    )
    if a.format == "text":
        for row in out["incidents"]:
            _tprint(f"{row['id']}  {row['status']:8} x{row['occurrences']}  {row['headline']}")
        if out.get("note"):
            _tprint(out["note"])
    else:
        _emit(out, fmt)
    return 0


def _memory(a: argparse.Namespace, s: Settings, kit: Any, fmt: str) -> int:
    from datetime import date

    from pydantic import ValidationError

    from kube_noob.memory import match as mmatch
    from kube_noob.memory import repo, verify

    cmd = a.memory_cmd
    if cmd == "init":
        out: dict[str, Any] = {"repository": a.dir, **repo.init_repo(Path(a.dir))}
        if a.format == "text":
            for rel in out["created"]:
                _tprint(f"created {rel}")
            for rel in out["kept"]:
                _tprint(f"kept    {rel} (already there)")
            _tprint(f"next: kube-noob memory add {a.dir} --symptom ... --cause ... --fix ...")
        else:
            _emit(out, fmt)
        return 0
    if cmd == "add":
        from kube_noob.debug.steps import classify_step

        signals = []
        for raw in a.signal:
            kind, sep, name = raw.partition(":")
            if not sep:
                raise ConfigError(f"--signal {raw!r}: use kind:name, e.g. alert:etcdNoLeader")
            signals.append({"kind": kind, "name": name})
        fields: dict[str, Any] = {
            "kind": a.kind,
            "signals": signals,
            "symptom": a.symptom,
            "platform": a.platform or s.default_platform or "kubernetes",
            "versions": {k: v for k, v in (("introduced", a.introduced), ("fixedIn", a.fixed_in)) if v},
            "cause": a.cause,
            "fix": {
                "text": a.fix,
                "commands": [
                    {"command": c, "label": "read-only" if classify_step(c) == "read" else "needs-approval"}
                    for c in a.commands
                ],
            },
            "owners": a.owners or ["unassigned"],
            "sources": a.sources,
        }
        try:
            path, entry = repo.add_entry(Path(a.dir), fields)
        except ValidationError as exc:
            raise ValueError(f"entry not written: {repo._reason(exc)}") from None
        out = {"written": str(path), "id": entry.id, "status": entry.status}
        if a.format == "text":
            _tprint(f"wrote {path} ({entry.id}, proposed): review it, then set status: approved")
        else:
            _emit(out, fmt)
        return 0
    if cmd == "validate":
        rep = verify.validate_repo(Path(a.dir), strict=a.strict)
        if a.format == "text":
            for p in rep["errors"] + rep["warnings"]:
                who = p["entry"] or p["file"]
                _tprint(f"{p['level'].upper():7} {who}  {p['check']}: {p['detail']}")
            _tprint(
                f"{rep['entries']} entries ({rep['approved']} approved, {rep['proposed']} proposed, "
                f"{rep['retired']} retired): {len(rep['errors'])} errors, {len(rep['warnings'])} warnings"
            )
        else:
            _emit(rep, fmt)
        return 0 if rep["ok"] else 1
    if cmd == "match":
        if a.text and a.file is not None:
            raise ConfigError("pass the text or -f, not both")
        text = (
            "\n".join(a.text) if a.text else _read_text_or_file(a.file if a.file is not None else "-", "memory match")
        )
        if len(text.strip()) < 3:
            raise ConfigError("nothing to match: pass the error text in quotes, a file with -f, or pipe it in")
        dirs = a.dirs or [str(d) for d in s.memory.paths]
        if not dirs:
            raise ConfigError("pass the memory repository with --dir (repeat for several) or set memory.paths")
        operators: dict[str, str] = {}
        for raw in a.operator:
            name, sep, ver = raw.partition("=")
            if not sep or not name or not ver:
                raise ConfigError(f"--operator {raw!r}: use name=version")
            operators[name] = ver
        out = mmatch.match(
            [Path(d) for d in dirs],
            text,
            version=a.pversion,
            platform=a.platform,
            operators=operators,
            include_proposed=a.include_proposed,
            limit=max(1, min(a.limit, 50)),
        )
        if a.format == "text":
            _print_memory_matches(out)
        else:
            _emit(out, fmt)
        return 0
    if cmd == "outcome":
        when = date.fromisoformat(a.when) if a.when else None
        try:
            entry = repo.add_outcome(Path(a.dir), a.entry_id, a.result, a.ticket, a.cluster, when)
        except ValidationError as exc:
            raise ValueError(f"outcome not recorded: {repo._reason(exc)}") from None
        o = entry.outcomes[-1]
        out = {"id": entry.id, "outcome": o.model_dump(mode="json", exclude_none=True), "outcomes": len(entry.outcomes)}
        if a.format == "text":
            _tprint(f"{entry.id}: recorded {o.result} on {o.date} ({len(entry.outcomes)} outcomes)")
        else:
            _emit(out, fmt)
        return 0
    if cmd == "stats":
        out = mmatch.stats(Path(a.dir), a.by)
        if a.format == "text":
            _tprint(
                f"{out['entries']} entries: "
                + ", ".join(f"{v} {k}" for k, v in out["byStatus"].items())
                + " | outcomes: "
                + ", ".join(f"{v} {k}" for k, v in out["outcomes"].items())
            )
            for g in out.get("groups", []):
                _tprint(
                    f"  {g['key']:40} {len(g['entries'])} entries, applied {g['applied']}, resolved {g['resolved']}"
                )
        else:
            _emit(out, fmt)
        return 0
    if cmd == "replay":
        from kube_noob.memory.importers import MAX_EXPORT
        from kube_noob.memory.replay import load_labels, markdown, replay

        for f in (a.tickets, a.labels):
            if f and not Path(f).is_file():
                raise ConfigError(f"no file {f}")
        if Path(a.tickets).stat().st_size > MAX_EXPORT:
            raise ConfigError(f"{a.tickets} is larger than {MAX_EXPORT // 1_000_000} MB")
        labels = load_labels(Path(a.labels).read_text(encoding="utf-8")) if a.labels else None
        out = replay(
            Path(a.memory),
            a.ticket_format,
            Path(a.tickets).read_text(encoding="utf-8"),
            labels,
            a.as_of_ticket_date,
            include_proposed=not a.approved_only,
        )
        md = markdown(out)
        if a.out:
            target = Path(a.out)
            target.mkdir(parents=True, exist_ok=True)
            (target / "report.md").write_text(sanitize.defuse_workflow_commands(md), encoding="utf-8")
            (target / "report.json").write_text(json_document(out, indent=2) + "\n", encoding="utf-8")
        if a.format == "text":
            print(md, end="")
        else:
            _emit(out, fmt)
        return 0
    if cmd == "import":
        from kube_noob.memory.importers import MAX_EXPORT, import_tickets

        if a.file != "-" and not Path(a.file).is_file():
            raise ConfigError(f"no export file {a.file}")
        if a.file != "-" and Path(a.file).stat().st_size > MAX_EXPORT:
            raise ConfigError(f"{a.file} is larger than {MAX_EXPORT // 1_000_000} MB; export fewer tickets at a time")
        text = sys.stdin.read(MAX_EXPORT + 1) if a.file == "-" else Path(a.file).read_text(encoding="utf-8")
        out = import_tickets(
            Path(a.dir),
            a.ticket_format,
            text,
            a.platform or s.default_platform or "kubernetes",
            a.owner,
            a.cluster,
            a.dry_run,
        )
        if a.format == "text":
            verb = "would write" if a.dry_run else "wrote"
            for c in out["created"]:
                _tprint(f"{c['ticket']} -> {c['entry']} ({c['outcome']}, proposed)")
            for sk in out["skipped"]:
                _tprint(f"{sk['ticket']} skipped: {sk['reason']}")
            _tprint(f"{verb} {len(out['created'])} proposed entries; skipped {len(out['skipped'])} tickets")
        else:
            _emit(out, fmt)
        return 0
    notes = kit.learning.notes()
    out = repo.migrate_learning(Path(a.dir), notes, a.owner, s.default_platform or "kubernetes")
    if a.format == "text":
        for c in out["created"]:
            _tprint(f"{c['note']} -> {c['entry']} (proposed)")
        for sk in out["skipped"]:
            _tprint(f"{sk['note']} skipped: {sk['reason']}")
        if not out["created"] and not out["skipped"]:
            _tprint("no confirmed learning notes to migrate")
    else:
        _emit(out, fmt)
    return 0


def _print_memory_matches(out: dict[str, Any]) -> None:
    for m in out["matches"]:
        head = {"fix": "fix", "runbook": "runbook", "tried, did not work": "tried, did not work", "retired": "retired"}
        _tprint(f"{m['citation']} {head[m['state']]} ({m['status']}): {m['symptom']}")
        if m.get("note"):
            _tprint(f"  {m['note']}")
        by = m["matchedBy"]
        _tprint("  matched by: " + ", ".join(by["signals"] + [f"word {w}" for w in by["words"][:5]]))
        _tprint(f"  cause: {m['cause']}")
        _tprint(f"  fix: {m['fix']['text']}")
        for c in m["fix"]["commands"]:
            _tprint(f"    {'check' if c['label'] == 'read-only' else 'needs approval'}: {c['command']}")
        _tprint(f"  {m['outcomes']['summary']}")
        _tprint(f"  {m['repository']}/{m['file']}")
    if out.get("note"):
        _tprint(out["note"])
    q = out["query"]
    _tprint(
        f"memory: {sum(r['entries'] for r in out['repositories'])} entries in {len(out['repositories'])} "
        f"repositor{'y' if len(out['repositories']) == 1 else 'ies'}"
        + (f"; version {q['version']} ({q.get('versionFrom')})" if q.get("version") else "")
    )


def _learning(a: argparse.Namespace, kit: Any, fmt: str) -> int:
    from kube_noob import toolkit as tk

    lc = a.learning_cmd
    if lc == "show":
        out = kit.learning_summary(tk.EmptyIn())
    elif lc == "note":
        out = kit.learning_note_add(
            tk.LearningNoteIn(
                symptom=a.symptom, cause=a.cause, fix=a.fix, platform=a.platform, tags=a.tags, confirmed_by_user=True
            )
        )
    elif lc == "forget":
        if not kit.learning.forget(a.note_id):
            raise KeyError(f"no note {a.note_id}; see `kube-noob learning show`")
        out = {"forgotten": a.note_id}
    else:
        versions = {
            k: getattr(a, k) for k in ("kubernetes", "openshift", "helm", "rhacs", "rosa") if getattr(a, k, None)
        }
        out = kit.learning_profile_set(
            tk.LearningProfileIn(platform=a.platform, versions=versions, conventions=a.conventions)
        )
    _emit(out, fmt)
    return 0


def _advisories(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob.sources import advisories
    from kube_noob.vuln import csaf

    if a.from_archive:
        if a.cves or a.since:
            raise ConfigError("--from-archive reads every CVE in the archive; drop --cves and --since")
        archive = Path(a.from_archive)
        if not archive.exists():
            raise ConfigError(f"no such archive: {archive}")
        out = advisories.run(s.data_dir, advisories.from_archive(archive), replace=a.replace)
    else:
        if s.offline:
            raise ConfigError("the offline lock is on; read a downloaded archive instead: --from-archive <file>")
        if not (a.online or s.web_enabled):
            raise ConfigError("advisories are downloaded; pass --online (or set webEnabled: true)")
        if bool(a.cves) == bool(a.since):
            raise ConfigError("pass --cves CVE-...,CVE-... or --since <date> (or --from-archive <file>)")
        if not 1 <= a.max_requests <= 50_000:
            raise ConfigError("--max-requests must be 1-50000")
        with advisories.vex_http(s) as http:
            client = advisories.VexClient(http, max_requests=a.max_requests)
            cves = [c.strip().upper() for c in a.cves.split(",") if c.strip()] if a.cves else []
            if a.since:
                cves = client.changed_since(a.since)[: max(0, a.max_requests - 1)]
            docs: list[Any] = []
            missing: list[str] = []
            failed: list[str] = []
            for cve in cves:
                try:
                    doc = client.document(cve)
                except csaf.AdvisoryError as exc:
                    if "budget" in str(exc):
                        failed.append(f"{cve}: {exc}")
                        break
                    failed.append(f"{cve}: {exc}")
                    continue
                (docs.append(doc) if doc is not None else missing.append(cve))
            if failed and not docs:
                raise csaf.AdvisoryError("no VEX document read: " + "; ".join(failed[:5]))
            out = {**advisories.run(s.data_dir, docs, replace=a.replace), "requests": client.requests}
            if missing:
                out["notPublished"] = missing
            if failed:
                out["failed"] = failed
    if a.format == "text":
        _tprint(
            f"{out['source']} ({out['license']}): {out['documents']} documents read, {out['kept']} about the default "
            f"products, {out['malformed']} malformed; the shard holds {out['cves']} CVEs"
        )
        if out.get("notPublished"):
            _tprint("no VEX published for: " + ", ".join(out["notPublished"]))
        for f in out.get("failed", []):
            _tprint(f"failed: {f}")
    else:
        _emit(out, fmt)
    return 0


def _corpus(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    from kube_noob.sources.corpus import read_manifest, verify, write_shard

    cc = a.corpus_cmd
    if cc == "advisories":
        return _advisories(a, s, fmt)
    if cc in {"build", "jira", "jira-projects", "history", "known-issues"} and s.offline:
        raise ConfigError(
            "the offline lock is on (offline: true / KUBE_NOOB_OFFLINE); corpus downloads are blocked. "
            "Import a prepared corpus instead: kube-noob corpus import <dir-or-tgz>"
        )
    if cc in {"build", "jira", "jira-projects", "history", "known-issues"} and not (a.online or s.web_enabled):
        raise ConfigError("corpus ingestion uses the network; pass --online (or set webEnabled: true)")
    if cc == "known-issues":
        import tempfile

        from kube_noob.sources.release_notes import fetch, snapshot

        minors = [m.strip() for m in a.minors.split(",") if m.strip()]
        with tempfile.TemporaryDirectory(prefix="kube-noob-rn-") as tmp:
            records, commits = fetch(minors, Path(tmp))
        out_dir = s.data_dir / "known_issues"
        out_dir.mkdir(parents=True, exist_ok=True)
        target = out_dir / "openshift-release-notes.json"
        target.write_text(json_document(snapshot(records, commits), ensure_ascii=False) + "\n", encoding="utf-8")
        _emit({"file": str(target), "issues": len(records), "commits": commits}, fmt)
        return 0
    if cc == "build":
        from kube_noob.sources.git_ingest import ingest
        from kube_noob.sources.registry import GIT_SOURCES, by_id

        sources = GIT_SOURCES if a.sources == "all" else tuple(by_id(x.strip()) for x in a.sources.split(","))
        summary = {}
        from kube_noob.sources.pacing import pause

        for i, src in enumerate(sources):
            if i:
                pause()  # jittered gap between clones from the same host
            try:
                recs = list(ingest(src, limit=a.limit_per_source))
                summary[src.source_id] = write_shard(s.data_dir, f"git-{src.source_id}", recs)["records"]
            except KubeNoobError as exc:
                summary[src.source_id] = f"error: {exc}"
            print(f"{src.source_id}: {summary[src.source_id]}", file=sys.stderr)
        _emit({"dataDir": str(s.data_dir), "sources": summary}, fmt)
        return 0 if all(isinstance(v, int) for v in summary.values()) else 4
    if cc in {"jira", "jira-projects"}:
        from kube_noob.jira_catalog import DEFAULT_PROJECTS
        from kube_noob.sources.jira import JiraClient, jira_http, run_sync

        email, api_token = os.environ.get("JIRA_EMAIL"), os.environ.get("JIRA_API_TOKEN")
        if bool(email) != bool(api_token):
            raise ConfigError("Set both JIRA_EMAIL and JIRA_API_TOKEN for an authenticated pull, or neither")
        auth = (email, api_token) if email and api_token else None
        if cc == "jira-projects":
            with jira_http(s, s.jira.base_url) as http:
                projects = JiraClient(http, s.jira.base_url, auth=auth, max_requests=20).projects()
            rows = [{**p, "default": p["key"] in DEFAULT_PROJECTS} for p in projects]
            if a.format == "text":
                for r in rows:
                    _tprint(f"{'*' if r['default'] else ' '} {r['key']:12} {r['name']}")
                print(f"{len(rows)} projects; * = in the default set (kube-noob corpus jira --online)")
            else:
                _emit({"projects": rows}, fmt)
            return 0
        if a.max_requests is not None and not 1 <= a.max_requests <= 100_000:
            raise ConfigError("--max-requests must be 1 to 100000")
        out = run_sync(s, a.projects, a.max_requests, auth)
        if a.format == "text":
            for p in out["projects"]:
                state = "complete" if p.get("complete") else "partial, resumes next run"
                extra = f" ({p['error']})" if p.get("error") else ""
                _tprint(f"{p['project']:10} +{p['fetched']:<6} {p['total']:>7} tickets  {state}{extra}")
            if out["skipped"]:
                print(f"not reached this run (budget): {', '.join(out['skipped'])}")
            idx = out.get("index") or {}
            print(
                f"{out['requests']} requests ({out.get('commentRequests', 0)} for comments), {out['retries']} retries; "
                f"index: {idx.get('tickets', 0)} tickets retrieved {idx.get('asOf')}"
            )
            changed = out.get("changes") or {}
            if changed:
                counts = ", ".join(f"{n} {k}" for k, n in changed.items())
                print(f"changes recorded: {counts} (kube-noob corpus jira-changes --since 1d)")
        else:
            _emit(out, fmt)
        errors = [p for p in out["projects"] if p.get("error")]
        return 4 if errors and len(errors) == len(out["projects"]) else 0
    if cc == "history":
        from kube_noob.sources import pacing
        from kube_noob.sources.history import minor_timeline, tags_with_dates, timeline_record
        from kube_noob.sources.registry import HISTORY_REPOS

        recs = []
        for i, (name, repo) in enumerate(HISTORY_REPOS.items()):
            if i:
                pacing.pause(pacing.CLONE_PAUSE)  # clones from the same host spaced by a random pause
            try:
                tl = minor_timeline(tags_with_dates(repo))
                recs.append(timeline_record(name, repo, tl))
                print(f"{name}: {len(tl)} minors", file=sys.stderr)
            except KubeNoobError as exc:
                print(f"{name}: error {exc}", file=sys.stderr)
        _emit(write_shard(s.data_dir, "history", recs), fmt)
        return 0
    if cc == "stats":
        from kube_noob.knowledge.store import get_store

        _emit({"manifest": read_manifest(s.data_dir), "index": get_store(s.data_dir).stats()}, fmt)
        return 0
    if cc == "add-docs":
        from kube_noob.sources.org_docs import ingest_org_docs

        _emit(ingest_org_docs(Path(a.path), s.data_dir, a.source, a.base_url), fmt)
        return 0
    if cc == "jira-audit":
        from kube_noob import jira_audit

        report = jira_audit.audit(s.data_dir, a.project)
        if a.format == "text":
            for line in jira_audit.text_report(report):
                _tprint(line)
        else:
            _emit(report, fmt)
        return 0 if report.get("available") is not False else 1
    if cc == "jira-snapshot":
        from kube_noob.sources.jira_snapshot import export_snapshot

        out = export_snapshot(s.data_dir, Path(a.out))
        if a.format == "text":
            project_list = ", ".join(out["projects"])
            _tprint(
                f"{out['snapshot']}: {out['tickets']} tickets ({project_list}), {out['changes']} changes, "
                f"last sync {out['lastSync']}, {out['bytes'] // 1_000_000} MB"
            )
            _tprint(out["note"])
        else:
            _emit(out, fmt)
        return 0
    if cc == "jira-changes":
        from kube_noob import ticket_changes

        try:
            since = ticket_changes.parse_since(a.since)
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
        res = ticket_changes.changes(s.data_dir, since, a.project, a.kind, max(1, min(a.limit, 5000)))
        opened = ticket_changes.open_summary(s.data_dir, a.project)
        if a.format == "text":
            _print_ticket_changes(res, opened)
        else:
            _emit({**res, "openTickets": opened}, fmt)
        return 0
    if cc == "import":
        from kube_noob.sources import db_bundle, seal
        from kube_noob.sources.corpus import import_corpus

        where = Path(a.path)
        if not where.exists():
            raise ConfigError(f"no such file or folder: {where}")
        if where.is_file() and seal.is_sealed(where):
            import tempfile

            secret = seal.read_secret(a.key_file)
            s.data_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=s.data_dir, prefix=".unseal-") as tmp:
                plain = Path(tmp) / "snapshot.tgz"
                seal.unseal(where, plain, secret)
                out = (
                    db_bundle.import_bundle(plain, s.data_dir)
                    if db_bundle.is_bundle(plain)
                    else import_corpus(plain, s.data_dir)
                )
            _emit({**out, "sealed": True}, fmt)
        elif db_bundle.is_bundle(where):
            _emit(db_bundle.import_bundle(where, s.data_dir), fmt)
        else:
            _emit(import_corpus(where, s.data_dir), fmt)
        return 0
    if cc in {"seal", "unseal"}:
        from kube_noob.sources import seal

        where = Path(a.path)
        if not where.is_file():
            raise ConfigError(f"no such file: {where}")
        secret = seal.read_secret(a.key_file)
        done = (seal.seal if cc == "seal" else seal.unseal)(where, Path(a.output), secret)
        if a.format == "text":
            _tprint(f"wrote {a.output} ({done['bytes']} bytes, {done['chunks']} chunks)")
        else:
            _emit({"output": a.output, **done}, fmt)
        return 0
    if cc == "db-bundle":
        from kube_noob.sources import db_bundle

        out = db_bundle.build(s.data_dir, Path(a.output))
        if a.format == "text":
            _tprint(
                f"wrote {out['bundle']} ({out['bytes'] / 1_000_000:.1f} MB, sha256 {out['sha256'][:16]}...): "
                f"{out['records']} records in {len(out['shards'])} shards, {out['knownIssueFiles']} known-issue files"
            )
            _tprint("licenses: " + ", ".join(f"{n} {k}" for k, n in out["licenses"].items()))
            if out["leftOut"]:
                _tprint("left out (not redistributable or Jira): " + ", ".join(out["leftOut"]))
        else:
            _emit(out, fmt)
        return 0
    if cc == "db-check":
        from kube_noob.sources import db_bundle

        where = Path(a.path)
        if not where.exists():
            raise ConfigError(f"no such file or folder: {where}")
        problems = db_bundle.check_archive(where)
        if a.format == "text":
            _tprint(f"{where}: ok" if not problems else f"{where}: {len(problems)} problems")
            for p in problems:
                _tprint(f"  {p}")
        else:
            _emit({"ok": not problems, "problems": problems}, fmt)
        return 1 if problems else 0
    problems = verify(s.data_dir)
    _emit({"ok": not problems, "problems": problems}, fmt)
    return 0 if not problems else 1


def _train(a: argparse.Namespace, s: Settings, fmt: str) -> int:
    tc = a.train_cmd
    if tc == "export":
        from kube_noob.evals.export import export_grpo, export_sft
        from kube_noob.knowledge.store import get_store

        out = Path(a.out)
        res = {
            "sft": export_sft(out / "sft.jsonl", get_store(s.data_dir), a.include_restricted, a.synthetic_limit),
            "grpo": export_grpo(out / "grpo_prompts.jsonl"),
        }
        _emit(res, fmt)
        return 0
    if tc == "grade":
        from kube_noob.evals.reward import grade_by_id
        from kube_noob.knowledge.store import get_store

        _emit(grade_by_id(a.task, _read(a.file), get_store(s.data_dir)).as_dict(), fmt)
        return 0
    if tc == "tasks":
        from kube_noob.evals.reward import benchmark

        _emit([{"id": t["id"], "type": t.get("type"), "prompt": t["prompt"]} for t in benchmark().values()], fmt)
        return 0
    from kube_noob.evals.runner import run_benchmark

    rep = run_benchmark(s, a.tasks.split(",") if a.tasks else None, use_tools=not a.no_tools)
    if a.out:
        Path(a.out).write_text(json_document(rep, indent=2, default=str), encoding="utf-8")
    _emit({k: v for k, v in rep.items() if k != "results"} if a.out else rep, fmt)
    return 0


if __name__ == "__main__":
    sys.exit(main())
