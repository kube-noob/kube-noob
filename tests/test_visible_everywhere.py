"""Invisible characters do not reach terminal or file output from any module (G279).

`sanitize.visible` (G270) works on Unicode categories. Eleven modules kept their own hand-written control-character
lists, which missed U+061C (Arabic letter mark), U+00AD (soft hyphen), the tag block (U+E0000-U+E007F) and the bidi
overrides and isolates. MCP results pass through `sanitize.clean`, so the gap was terminal and file output: text,
Markdown job summaries, SARIF, HTML, tickets. Each test puts those characters into the untrusted field one module
echoes and checks the output; the last one fails if a twelfth module writes its own list again.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from kube_noob import sanitize

#: The characters the private lists missed, and the bidi override every list should have had.
HOSTILE_CHARS = (
    "\u061c",  # ARABIC LETTER MARK (Cf)
    "\u00ad",  # SOFT HYPHEN (Cf)
    "\U000e0041",  # TAG LATIN CAPITAL LETTER A (Cf)
    "\U000e007f",  # CANCEL TAG (Cf)
    "\u202e",  # RIGHT-TO-LEFT OVERRIDE (Cf)
    "\u2066",  # LEFT-TO-RIGHT ISOLATE (Cf)
    "\u200b",  # ZERO WIDTH SPACE (Cf)
    "\x1b",  # ESC
)
HOSTILE = "x" + "x".join(HOSTILE_CHARS) + "x"


def _clean(text: str) -> bool:
    return not any(ch in text for ch in HOSTILE_CHARS)


# ------------------------------------------------------------------------------------------- the shared helper


def test_the_shared_variants_keep_what_each_caller_needs() -> None:
    assert sanitize.visible("a \u202eb") == "a b"  # in prose, format characters go without a space
    assert sanitize.visible("a\u202eb") == "a<U+202E>b"  # inside a name, marked (fourth review)
    assert sanitize.visible_lines("a\u202eb\nc\td\re") == "a<U+202E>b\nc\td e"
    assert sanitize.visible_squeezed("a\r\n\u202e\u061cb  c") == "a b  c"
    assert sanitize.visible("a/\x07b", replacement="?") == "a/?b"
    assert sanitize.has_invisible("ls\u202e") and sanitize.has_invisible("ls\t-l")
    assert not sanitize.has_invisible("ls\t-l", keep="\t") and not sanitize.has_invisible("oc get pods -n shop")
    for text in ("plain text", "na\u00efve caf\u00e9 \u2192 \u2713 \u65e5\u672c\u8a9e", "  two  spaces  ", ""):
        for fn in (sanitize.visible, sanitize.visible_lines, sanitize.visible_squeezed):
            assert fn(text) == text, (fn.__name__, text)


# ------------------------------------------------------------------------------------------- the eleven modules


def test_cli_terminal_lines(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    """`_tprint` leaves the cleaning to the output boundary (fourth review), so it is tested through it."""
    import sys

    from kube_noob.cli import _tprint, _VisibleStream

    monkeypatch.setattr(sys, "stdout", _VisibleStream(sys.stdout))
    _tprint(f"name {HOSTILE}\nsecond line\twith a tab")
    out = capsys.readouterr().out
    assert _clean(out) and out.endswith("second line\twith a tab\n")


NETPOL = """
apiVersion: v1
kind: Namespace
metadata: {name: shop}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: orders, namespace: shop}
spec:
  template:
    metadata: {labels: {app: orders}}
    spec: {containers: [{name: c, image: o, ports: [{containerPort: 8080}]}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  template:
    metadata: {labels: {app: web}}
    spec: {containers: [{name: c, image: w}]}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: "deny%s"
  namespace: shop
spec: {podSelector: {}, policyTypes: [Ingress]}
"""


@pytest.mark.parametrize(
    "written",
    [
        HOSTILE.replace("\x1b", "\\e"),  # the characters as they are (YAML spells ESC as \e)
        # JSON-style escapes: YAML decodes "\udb40\udc41" to two LONE surrogates, which made print() raise and
        # the command exit 4 with "surrogates not allowed" instead of answering
        json.dumps(HOSTILE)[1:-1],
    ],
)
def test_netpol_policy_names_in_the_text_view(tmp_path: Path, capsys: pytest.CaptureFixture[str], written: str) -> None:
    from kube_noob.cli import main

    f = tmp_path / "np.yaml"
    f.write_text(NETPOL % written, encoding="utf-8")
    rc = main(["policy", "reach", "--from", "shop/web", "--to", "shop/orders", "--port", "8080", "-f", str(f)])
    out = capsys.readouterr().out
    # `shop/<deny...>`, not `shop/deny...`: a name this hostile is not a name the API server would accept, and
    # since G373 one that is not well formed is wrapped in angle brackets -- which no valid name contains -- so
    # it cannot be read as a name, or as a line of kube-noob's own output. It is still NAMED, which is what this
    # assertion is for: the policy that decided has to be identifiable whatever its name carries.
    assert rc == 1 and "shop/<deny" in out and _clean(out), out
    assert not any(0xD800 <= ord(ch) <= 0xDFFF for ch in out)


def test_policy_explain_denials() -> None:
    from kube_noob.debug.policy import explain

    text = (
        'Error from server: admission webhook "validate.kyverno.svc-fail" denied the request:\n\n'
        f"resource Deployment/shop/web was blocked due to the following policies\n\ndisallow-latest-tag:\n"
        f"  validate-image-tag: 'validation error: Using a mutable image tag e.g. latest {HOSTILE} is not allowed.'"
    )
    out = explain(text)
    assert out["denials"], out
    assert _clean(json.dumps(out, ensure_ascii=False))


def test_kyverno_migrate_header_lines() -> None:
    from kube_noob.kyverno_migrate import _header

    out = _header([f"from policy {HOSTILE}", "line\u2028two"])
    assert _clean(out) and out.count("\n") == 2 and all(ln.startswith("# ") for ln in out.splitlines())


def _sarif(message: str, uri: str) -> str:
    return json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {"name": "semgrep", "rules": [{"id": "r1", "properties": {"tags": ["security"]}}]}
                    },
                    "results": [
                        {
                            "ruleId": "r1",
                            "level": "error",
                            "message": {"text": message},
                            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                        }
                    ],
                }
            ],
        }
    )


def test_code_sarif_messages_and_paths() -> None:
    from kube_noob.code import sarif

    rep = sarif.parse(_sarif(f"bad {HOSTILE} thing", f"src/a{HOSTILE}.py"), "t", roots=[])
    (finding,) = rep.findings
    assert _clean(finding.message) and "bad" in finding.message
    assert _clean(finding.location.path) and finding.location.resolved is False


def test_ticket_remarks() -> None:
    from kube_noob.tickets import _clip

    out = _clip(f"Fixed by {HOSTILE} upgrading")
    assert _clean(out) and out.startswith("Fixed by")


def test_alertmanager_labels_and_annotations() -> None:
    from kube_noob.signals.alertmanager import _clean as clean_value

    assert _clean(clean_value(f"KubePodCrashLooping {HOSTILE}"))


def test_gate_markdown_cells() -> None:
    from kube_noob.gate import _cell

    out = _cell(f"image {HOSTILE}\nrow")
    assert _clean(out) and "\n" not in out


def test_mustgather_names_with_invisible_characters_are_not_read_and_not_echoed(tmp_path: Path) -> None:
    from kube_noob.mustgather import ingest

    root = tmp_path / "mg" / "must-gather.local.1" / "quay-io-x"
    pods = root / "namespaces" / "shop" / "core"
    pods.mkdir(parents=True)
    (root / "version").write_text(f"oc 4.16\x1b[2J{HOSTILE}\n")
    (pods / "pods.yaml").write_text("kind: PodList\nitems: []\n")
    (pods / f"pods{HOSTILE.replace(chr(0x1B), '')}.yaml").write_text("kind: PodList\nitems: []\n")
    bundle = ingest.open_bundle(tmp_path / "mg")
    assert any("control characters in the name" in r for r in bundle.skipped)
    text = ingest.render_text(bundle)
    assert _clean(text), text
    assert _clean(json.dumps(bundle.as_dict(), ensure_ascii=False))


def test_vuln_report_strings() -> None:
    from kube_noob.vuln.reports import _s

    out = _s(f"openssl {HOSTILE}\r\n1.1")
    assert _clean(out) and "\n" not in out and out.startswith("openssl")


def test_a_remembered_command_with_invisible_characters_is_refused() -> None:
    from pydantic import ValidationError

    from kube_noob.memory.model import Command

    with pytest.raises(ValidationError, match="control characters"):
        Command(command="oc get pods\u202e -n shop", label="read-only")
    with pytest.raises(ValidationError, match="control characters"):
        Command(command="oc get pods\u00ad -n shop", label="read-only")
    assert Command(command="oc get pods\t-n shop", label="read-only").command == "oc get pods\t-n shop"


# ------------------------------------------------------------------- the HTML report and the Markdown writers


def _poison(node: Any, keys: frozenset[str]) -> Any:
    """Every string under one of ``keys`` (names, messages, paths: what came from the input) gets HOSTILE."""
    if isinstance(node, dict):
        return {k: (v + HOSTILE if isinstance(v, str) and k in keys else _poison(v, keys)) for k, v in node.items()}
    if isinstance(node, list):
        return [_poison(v, keys) for v in node]
    return node


UNTRUSTED_KEYS = frozenset(
    {"name", "message", "title", "path", "file", "object", "resource", "detail", "summary", "image", "ref", "target"}
)


def _gate_report(tmp_path: Path) -> dict[str, Any]:
    from kube_noob import gate

    manifest = (
        "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: shop}\nspec:\n  template:\n"
        "    spec:\n      containers: [{name: c, image: 'nginx:latest', securityContext: {privileged: true}}]\n"
    )
    path = tmp_path / "deploy.yaml"
    path.write_text(manifest)
    sources = gate.collect([str(path)], lambda p: Path(p).read_text())
    return gate.run(sources, platform="kubernetes", version="1.33")


def test_gate_markdown_job_summary(tmp_path: Path) -> None:
    from kube_noob import gate

    md = gate.markdown(_poison(_gate_report(tmp_path), UNTRUSTED_KEYS))
    assert "kube-noob gate" in md and _clean(md)


def test_the_html_report(tmp_path: Path) -> None:
    from kube_noob import report_html

    page = report_html.render(_poison(_gate_report(tmp_path), UNTRUSTED_KEYS))
    assert "<html" in page and _clean(page)


def test_the_diagnostic_bundle_markdown() -> None:
    from kube_noob.debug.diagnose import bundle_markdown

    md = bundle_markdown(
        {"target": f"deployment/shop/web{HOSTILE}", "backend": "oc", "evidence": [f"event {HOSTILE}"], "logs": {}}
    )
    assert _clean(md)


def test_the_drift_markdown() -> None:
    from kube_noob import drift

    obj = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cm" + HOSTILE, "namespace": "shop"}}
    snap = drift.snapshot([obj], source="test")
    md = drift.markdown(drift.first_report(snap))
    assert _clean(md)


def test_the_threat_model_markdown() -> None:
    from kube_noob.vuln import threat

    text = (Path(__file__).parent / "fixtures" / "vuln" / "shop.yaml").read_text()
    text = re.sub(r"(?m)^(  name: )(\S+)$", lambda m: m.group(1) + json.dumps(m.group(2) + HOSTILE), text, count=1)
    md = threat.render_markdown(threat.model(text, platform="kubernetes"))
    assert _clean(md)


def test_the_mustgather_report_markdown(tmp_path: Path) -> None:
    from kube_noob.mustgather import analyse, ingest, report, sample

    b = ingest.open_bundle(sample.write(tmp_path))
    md = report.markdown(_poison(report.build(b, analyse.analyse(b)), UNTRUSTED_KEYS))
    assert _clean(md)


# ------------------------------------------------------------------------------------- the twelfth module

#: (file, the exact source of the expression) -> why it may stay outside sanitize.py. One entry per pattern, not
#: per file, so a second list added to an allowed file is still caught.
ALLOWED_PRIVATE: dict[tuple[str, str], str] = {
    (
        "src/kube_noob/build/lang.py",
        'rb"(?:[\\xf0\\xf1]\\xff\\xff\\xff|\\xff\\xff\\xff[\\xf0\\xf1])\\x00\\x00[\\x01\\x02\\x04][\\x04\\x08]"',
    ): "the first bytes of the table of functions in a Go program, which is found by them; it shows nothing (G697)",
    ("src/kube_noob/cel.py", 'r"[\\x00-\\x20\\x7f\\"#%/<>?@\\\\^`{|}]"'): (
        "the bytes Go's url.ParseRequestURI refuses in a host, so that isURL() answers as the API server does; it "
        "decides and shows nothing (G648)"
    ),
    ("src/kube_noob/cel.py", 'r"[\\x00-\\x1f\\x7f]"'): (
        "Go refuses a URL with a control character, and so does url() here; it decides and shows nothing (G648)"
    ),
    ("src/kube_noob/kyverno_compile.py", "ord(ch) < 0x20"): (
        "writes a control character of a policy's text as a CEL escape inside a string literal; the output is YAML "
        "for the API server, not a line for a terminal (G649)"
    ),
    ("src/kube_noob/kyverno_compile.py", "ord(ch) == 0x7F"): "the same CEL escape, for DEL (G649)",
    ("src/kube_noob/containment/sensors.py", 'line.strip().removeprefix("\\ufeff")'): (
        "drops a byte-order mark at the start of a sensor line before it is parsed as JSON; an input normaliser that "
        "shows nothing (rt8 F6)"
    ),
    ("src/kube_noob/containment/cloud.py", 'text.removeprefix("\\ufeff")'): (
        "drops a byte-order mark at the start of a CloudTrail file given as text (the MCP tool's input) before it is "
        "parsed as JSON; an input normaliser that shows nothing (G496)"
    ),
    ("src/kube_noob/hook.py", "path.isprintable"): (
        "refuses a kube-noob path with a non-printing character for the settings entry; it cleans and shows nothing"
    ),
    ("src/kube_noob/hook.py", "o.executable.isprintable"): (
        "refuses a settings entry whose executable path is not printable; it cleans and shows nothing"
    ),
    ("src/kube_noob/tiers.py", 'r"^[^\\x00-\\x1f\\x7f]+\\Z"'): (
        "validates a configured tier name and refuses it; it cleans nothing and shows nothing"
    ),
    ("src/kube_noob/build/logs.py", 'r"\\x1b\\[[0-9;?]{0,20}[A-Za-z]|\\x1b\\][^\\x07]{0,200}\\x07"'): (
        "strips colour codes from a build log BEFORE its patterns run; an input normaliser that must keep every "
        "other character so the patterns still match"
    ),
    ("src/kube_noob/insight.py", 'r"\\x1b\\[[0-9;?]*[A-Za-z]"'): (
        "strips colour codes from pasted text before its patterns run, as above"
    ),
    ("src/kube_noob/audit/rules.py", '" \\t\\n\\r\\f\\v"'): (
        "the characters str.strip() and the generated admission policy's RE2 class treat as blank (G245); a "
        "definition of blank, not an output filter"
    ),
    ("src/kube_noob/toolkit.py", 'r"^[^\\x00]+$"'): "a tool argument's path pattern: refuses a NUL, shows nothing",
    (
        "src/kube_noob/toolkit.py",
        'r"^/[^\\x00]{0,499}$"',
    ): "a tool argument's path pattern: refuses a NUL, shows nothing",
    ("src/kube_noob/build/github_history.py", "c.isprintable"): (
        "refuses a token from the environment that holds whitespace or control characters; never shown"
    ),
    ("src/kube_noob/rhacs_central.py", "c.isprintable"): (
        "refuses a token from the environment that holds whitespace or control characters; never shown"
    ),
    ("src/kube_noob/build/containerfile.py", 'text.removeprefix("\\ufeff")'): (
        "drops a byte-order mark at the start of a Containerfile before it is parsed; one character, not a list"
    ),
    ("src/kube_noob/kyverno_jmespath.py", "'[\"\\\\x00-\\\\x1f]'"): (
        "what a JSON text cannot hold as it is, written into the policy's own expression: such a name is an error to "
        "Kyverno and is refused, never shown"
    ),
    ("src/kube_noob/cli.py", '_read(f).removeprefix("\\ufeff")'): (
        "drops a byte-order mark at the start of each manifest before the files are joined; one character, not a list"
    ),
}


def _private_lists(rel: str, src: str) -> list[tuple[int, str]]:
    from tests.private_lists import private_lists

    return [(line, seg) for line, seg in private_lists(src) if (rel, seg) not in ALLOWED_PRIVATE]


def test_no_module_outside_sanitize_keeps_its_own_control_character_list() -> None:
    """A private copy of what `sanitize.visible` does is how eleven modules came to miss U+061C, the soft hyphen
    and the tag block. `tests/private_lists.py` reads every module's syntax tree and says what it catches and what
    it cannot; anything it finds outside sanitize.py must be in ALLOWED_PRIVATE, per (file, expression), with why.
    """
    src = Path(__file__).resolve().parents[1] / "src" / "kube_noob"
    found = {}
    for path in sorted(src.rglob("*.py")):
        rel = path.relative_to(src.parents[1]).as_posix()
        if rel == "src/kube_noob/sanitize.py" or "/data/" in rel:
            continue
        hits = _private_lists(rel, path.read_text(encoding="utf-8"))
        if hits:
            found[rel] = hits
    assert found == {}, (
        "a private control-character list; use sanitize.visible / visible_lines / visible_squeezed / has_invisible "
        f"(or add (file, expression) to ALLOWED_PRIVATE with the reason): {found}"
    )
    for rel, seg in ALLOWED_PRIVATE:  # the allowlist cannot outlive the patterns it names
        assert seg in (src.parents[1] / rel).read_text(encoding="utf-8"), (rel, seg)


EVASIONS = {
    "bytes regex": 'BAD = re.compile(rb"[\\x00-\\x1f\\x7f]")',
    "range C1 ints": "BAD = {chr(c) for c in range(0x80, 0xa0)}",
    "getattr isprintable": 'ok = "".join(c for c in s if getattr(c, "isprintable")())',
    "filter(str.isprintable)": 'ok = "".join(filter(str.isprintable, s))',
    "aliased category": 'from unicodedata import category as cat\nok = [c for c in s if cat(c)[0] != "C"]',
    "join-built class": 'BAD = re.compile("[" + "".join(map(chr, range(32))) + "]")',
    "N{} bidi class": 'BAD = re.compile("[\\N{RIGHT-TO-LEFT OVERRIDE}\\N{LEFT-TO-RIGHT OVERRIDE}]")',
    "raw N{} class": 'BAD = re.compile(r"[\\N{ESCAPE}\\N{BELL}]")',
    "raw u0000-u001f": 'BAD = re.compile(r"[\\u0000-\\u001f]")',
    "raw u0080-u009f": 'BAD = re.compile(r"[\\u0080-\\u009f]")',
    "raw octal": 'BAD = re.compile(r"[\\0-\\37\\177]")',
    "f-string class": 'ESC = "\\x1b"\nBAD = re.compile(f"[{ESC}\\x07]")',
    "f-string raw": 'LO = 0\nBAD = re.compile(rf"[\\x{LO}0-\\x1f]")',
    "single raw ESC literal": 'BAD = s.replace("\\x1b", "")',
    "ord compare": 'ok = "".join(c for c in s if 32 <= ord(c) < 127)',
    "codec errors": 'ok = s.encode("ascii", "ignore").decode()',
    "isascii and isprintable": 'ok = "".join(c for c in s if c.isascii() and c.isprintable)',
    "hex escape upper U": 'BAD = re.compile("[\\U0000202E\\U0000202D]")',
    "regex unicode property": 'BAD = regex.compile(r"\\p{Cc}|\\p{Cf}")',
    "re.sub C0": 're.sub(r"[\\x00-\\x1F]", " ", s)',
    "constant pattern": 'X = r"[\\x7F-\\x9F]"',
    "octal ESC class": 'BAD = "[\\033]"',
    "category call": 'ok = [c for c in s if unicodedata.category(c) in ("Cc", "Cf")]',
    "chr ESC": "x = chr(0x1b)",
    "bidi class": 'BAD = "[\\u202a-\\u202e]"',
}
NOT_A_LIST = {
    "markdown pipe escape via translate": 'T = str.maketrans({"|": "\\\\|"})\nout = s.translate(T)',
    "path separator translate": 'name = s.translate(str.maketrans("/", "_"))',
    "accent folding via category": (
        'folded = "".join(c for c in unicodedata.normalize("NFD", s) if unicodedata.category(c) != "Mn")'
    ),
    "non-ASCII detection": 'NON_ASCII = re.compile("[^\\x20-\\x7e]")',
    "a help text naming an escape": 'HELP = "use \\\\x1b[31m for red"',
    "a whitespace class": 'WS = re.compile(r"[ \\t\\r\\n]+")',
    "an ASCII check": "ok = ord(c) < 128",
    "a loop over a range": "total = sum(i for i in range(32))",
}


@pytest.mark.parametrize("name", sorted(EVASIONS))
def test_the_structural_check_sees_the_usual_ways_to_write_a_list(name: str) -> None:
    assert _private_lists("src/kube_noob/x.py", f"import re, regex, unicodedata\n{EVASIONS[name]}\n"), name


@pytest.mark.parametrize("name", sorted(NOT_A_LIST))
def test_the_structural_check_does_not_fail_on_code_that_keeps_no_list(name: str) -> None:
    assert not _private_lists("src/kube_noob/x.py", f"import re, unicodedata\n{NOT_A_LIST[name]}\n"), name


# ------------------------------------------------------------------- the rule `visible` follows (review, G279)

#: Real text whose format characters are part of the word: each must come out exactly as it went in.
LEGITIMATE = {
    "hindi conjunct with ZWJ": "\u0915\u094d\u200d\u0937",
    "hindi word": "\u0928\u092e\u0938\u094d\u0924\u0947",
    "sinhala yansaya with ZWJ": "\u0dc1\u0dca\u200d\u0dbb\u0dd3",
    "kannada": "\u0c95\u0ca8\u0ccd\u0ca8\u0ca1",
    "malayalam chillu with ZWJ": "\u0d28\u0d4d\u200d",
    "persian with ZWNJ": "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",
    "arabic": "\u0645\u0631\u062d\u0628\u0627",
    "hebrew": "\u05e9\u05dc\u05d5\u05dd",
    "japanese": "\u65e5\u672c\u8a9e\u306e\u30c6\u30ad\u30b9\u30c8",
    "emoji ZWJ family": "\U0001f468\u200d\U0001f469\u200d\U0001f467",
    "emoji with variation selector and ZWJ": "\u2764\ufe0f\u200d\U0001f525",
    # assigned after Python 3.11's Unicode 14 table: kept the same on every interpreter
    "unicode 15 emoji": "\U0001fae8\U0001f6dc",
    "unicode 16 legacy computing": "\U0001cc00\U0001cc01",
    "unassigned today": "\U0002fa1f\U000300ff",
}


@pytest.mark.parametrize("name", sorted(LEGITIMATE))
def test_text_in_scripts_that_need_joiners_survives_unchanged(name: str) -> None:
    text = LEGITIMATE[name]
    for fn in (sanitize.visible, sanitize.visible_lines, sanitize.visible_squeezed):
        assert fn(text) == text, (fn.__name__, name)
    assert not sanitize.has_invisible(text)
    cleaned, _ = sanitize.clean(text)
    assert cleaned == text, name  # `clean` keeps the joiners in the same places


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # Inside a name a removed character leaves a marker, never nothing: `paypal` is another name (fourth review)
        ("a\u202eb", "a<U+202E>b"),
        ("pay\u200bpal", "pay<U+200B>pal"),
        ("x\u200dy", "x<U+200D>y"),  # a joiner between ASCII letters only splits a word
        ("x\u200cy", "x<U+200C>y"),
        ("a \u202eb", "a b"),  # in prose: removed without a space
        ("\u05e9\u200f\u05dc", "\u05e9\u05dc"),  # RLM: invisible, removed without a space
        ("\ufeffkind", "kind"),
        ("a\U000e0041b", "a<U+E0041>b"),
        ("soft\u00adhyphen", "soft<U+00AD>hyphen"),
        ("a\ufff9b\ufffbc", "a<U+FFF9>b<U+FFFB>c"),
        ("a\x1b[31mred\x1b[0m", "a<ESC>red"),  # inside a word: marked; at its end, removed
        ("a \x1b[31mred\x1b[0m done", "a red done"),
        ("a\x1b]8;;http://evil.example\x1b\\link\x1b]8;;\x1b\\b", "a<ESC>link<ESC>b"),
        ("a\x1b]52;c;ZWNobyBwd25k\x07b", "a<ESC>b"),
        ("a\x9bb\x85c\x07d", "a b c d"),
        ("a\u2028b\u2029c", "a b c"),
        ("a\ud800b", "a b"),
        ("a\ue000b", "a b"),  # private use: what it shows depends on the reader's font
    ],
)
def test_hostile_characters_do_not_survive(text: str, expected: str) -> None:
    assert sanitize.visible(text) == expected


def test_crlf_is_a_line_break() -> None:
    assert sanitize.visible_lines("one\r\ntwo\rthree\n") == "one\ntwo three\n"
    assert sanitize.visible("one\r\ntwo") == "one two"


def test_the_format_list_covers_every_format_character_this_interpreter_knows() -> None:
    """The list is fixed so output does not depend on the Python version; this fails on an interpreter whose
    Unicode table has a format character the list lacks, so the list is updated rather than silently short."""
    import unicodedata

    from kube_noob.sanitize import _FORMAT

    missing = [hex(c) for c in range(0x110000) if unicodedata.category(chr(c)) == "Cf" and c not in _FORMAT]
    assert missing == []


# ------------------------------------------------------------------------- every CLI command, one boundary


def _leaves() -> list[tuple[str, ...]]:
    import argparse

    from kube_noob.cli import build_parser

    def walk(p: argparse.ArgumentParser, path: tuple[str, ...]) -> list[tuple[str, ...]]:
        subs = [a for a in p._actions if isinstance(a, argparse._SubParsersAction)]
        if not subs:
            return [path]
        return [leaf for a in subs for name, sp in a.choices.items() for leaf in walk(sp, (*path, name))]

    return sorted(set(walk(build_parser(), ())))


def _hostile_inputs(tmp_path: Path) -> dict[str, str]:
    def yaml_escaped(s: str) -> str:
        return "".join(
            f"\\U{ord(c):08x}" if ord(c) > 0xFFFF else (f"\\u{ord(c):04x}" if ord(c) > 0x7E or ord(c) < 0x20 else c)
            for c in s
        )

    poison = yaml_escaped(HOSTILE + "\x1b]52;c;ZWNobyBwd25k\x07" + "\ud800")
    manifest = tmp_path / "m.yaml"
    manifest.write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n"
        f'  name: "web{poison}"\n  namespace: shop\n'
        "spec:\n  selector: {matchLabels: {app: web}}\n  template:\n    metadata: {labels: {app: web}}\n"
        "    spec:\n      containers:\n"
        f'      - name: "c{poison}"\n        image: "nginx:latest{poison}"\n'
        "        securityContext: {privileged: true}\n---\n"
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n"
        f'  name: "deny{poison}"\n  namespace: shop\nspec: {{podSelector: {{}}, policyTypes: [Ingress]}}\n',
        encoding="utf-8",
    )
    # The same workload under a name a command line can carry: `posture reach` is anchored on it by name, so the
    # poison sits in the container, the image, the labels and the ServiceAccount it would reach (G273 on G279).
    anchored = tmp_path / "anchored.yaml"
    anchored.write_text(
        "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n  namespace: shop\n"
        f'  labels: {{team: "t{poison}"}}\n'
        "spec:\n  selector: {matchLabels: {app: web}}\n  template:\n    metadata: {labels: {app: web}}\n"
        f'    spec:\n      serviceAccountName: "sa{poison}"\n      containers:\n'
        f'      - name: "c{poison}"\n        image: "nginx:latest{poison}"\n'
        "        securityContext: {privileged: true}\n---\n"
        f'apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: "sa{poison}"\n  namespace: shop\n---\n'
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n"
        f'  name: "rb{poison}"\n  namespace: shop\n'
        f'subjects: [{{kind: ServiceAccount, name: "sa{poison}", namespace: shop}}]\n'
        f'roleRef: {{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: "admin{poison}"}}\n',
        encoding="utf-8",
    )
    compliance = tmp_path / "co.yaml"
    compliance.write_text(
        "apiVersion: compliance.openshift.io/v1alpha1\nkind: Profile\nmetadata:\n"
        f'  name: "p{poison}"\n  namespace: openshift-compliance\n'
        f'rules: ["r{poison}", "gone{poison}", "ok"]\n---\n'
        "apiVersion: compliance.openshift.io/v1alpha1\nkind: TailoredProfile\nmetadata:\n"
        f'  name: "tp{poison}"\n  namespace: openshift-compliance\n'
        f'spec:\n  title: "t{poison}"\n  description: "d{poison}"\n  extends: "p{poison}"\n'
        f'  disableRules: [{{name: "r{poison}", rationale: "why{poison}"}}]\n---\n'
        "apiVersion: compliance.openshift.io/v1alpha1\nkind: ComplianceScan\nmetadata:\n"
        "  name: s1\n  namespace: openshift-compliance\n"
        f'status:\n  phase: RUNNING\n  result: ERROR\n  errormsg: "boom{poison}"\n---\n'
        "apiVersion: compliance.openshift.io/v1alpha1\nkind: ComplianceSuite\nmetadata:\n"
        "  name: su1\n  namespace: openshift-compliance\n"
        f'status:\n  phase: DONE\n  result: COMPLIANT\n  errorMessage: "sb{poison}"\n'
        "  scanStatuses: [{name: s1, phase: RUNNING}]\n---\n"
        "apiVersion: compliance.openshift.io/v1alpha1\nkind: ComplianceCheckResult\nmetadata:\n"
        f'  name: "c{poison}"\n  namespace: openshift-compliance\n'
        f'  annotations: {{"compliance.openshift.io/rule": "ok", "compliance.openshift.io/error-msg": "e{poison}"}}\n'
        '  labels: {"compliance.openshift.io/scan-name": s1}\n'
        f'status: ERROR\nseverity: high\ndescription: "desc{poison}"\nwarnings: ["w{poison}"]\n---\n'
        "apiVersion: compliance.openshift.io/v1alpha1\nkind: Rule\nmetadata:\n"
        f"  name: ok\n  namespace: openshift-compliance\n"
        f'  annotations: {{"control.compliance.openshift.io/NIST-800-53": "CM-6;bad{poison}"}}\n'
        f'id: x\ntitle: "ti{poison}"\nseverity: high\ncheckType: Platform\n',
        encoding="utf-8",
    )
    plain = HOSTILE + "\x1b]52;c;ZWNobyBwd25k\x07"
    events = tmp_path / "ev.txt"
    events.write_text(
        f"Back-off restarting failed container web{plain} in pod web-1\nError: ImagePullBackOff {plain}\n",
        encoding="utf-8",
    )
    denial = tmp_path / "den.txt"
    denial.write_text(
        'Error from server: admission webhook "validate.kyverno.svc-fail" denied the request:\n\n'
        "resource Deployment/shop/web was blocked due to the following policies\n\ndisallow-latest-tag:\n"
        f"  validate-image-tag: 'validation error: Using a mutable image tag e.g. latest {plain} is not allowed.'\n",
        encoding="utf-8",
    )
    # `posture netpol` (G529) on a window its flows witness, so the run exits 0: the poison is in what a flow file
    # names and the report repeats -- a pod the input does not hold, and a drop reason.
    import yaml

    from tests import test_containment_observed_netpol as fx

    reviewed = tmp_path / "netpol.yaml"
    reviewed.write_text(yaml.safe_dump_all(fx.cluster(fx.WIDE, fx.EXACT[1])), encoding="utf-8")
    stranger = {"namespace": "shop", "pod_name": f"ghost{plain}\ud800", "labels": [f"k8s:app=x{plain}"]}
    flows = tmp_path / "flows.json"
    flows.write_text(
        "".join(
            line + "\n"
            for line in (
                *fx.WIDE_TRAFFIC,
                fx.flow(fx.WEB, stranger, 9, "egress", verdict="DROPPED", drop_reason_desc="POLICY_DENIED"),
                fx.flow(fx.WEB, fx.API, 8080, "egress", verdict="DROPPED", drop_reason_desc=f"full{plain}"),
            )
        ),
        encoding="utf-8",
    )
    assert json.loads(flows.read_text(encoding="utf-8").splitlines()[-1])["flow"]["drop_reason_desc"].startswith("full")
    nodes = tmp_path / "nodes.json"
    info = {"kubeletVersion": "v1.30.0", "containerRuntimeVersion": "containerd://2.1.4", "osImage": HOSTILE}
    node = {"apiVersion": "v1", "kind": "Node", "metadata": {"name": HOSTILE}, "status": {"nodeInfo": info}}
    # The same name on a node that failed, on a pool two of its nodes wait in, and on a pod that can be reached (G640).
    mco = "machineconfiguration.openshift.io/"
    failed = {mco + "state": "Degraded", mco + "reason": HOSTILE, mco + "desiredConfig": HOSTILE}
    waits = {mco + "currentConfig": HOSTILE, mco + "desiredConfig": HOSTILE, mco + "state": "Done"}
    pool_spec = {"configuration": {"name": "new"}, "paused": True, "nodeSelector": {"matchLabels": {"a": "b"}}}
    pool = {"apiVersion": mco + "v1", "kind": "MachineConfigPool", "metadata": {"name": HOSTILE}, "spec": pool_spec}
    pod_meta: dict[str, Any] = {"name": HOSTILE, "namespace": "a"}
    port = {"containerPort": 80, "hostPort": 80}
    pod_spec: dict[str, Any] = {"nodeName": HOSTILE, "containers": [{"name": "c", "image": "x", "ports": [port]}]}
    pod_spec["volumes"] = [{"name": "v", "gitRepo": {"repository": f"/{HOSTILE}"}}]
    pod_meta["annotations"] = {f"org.systemd.property.{HOSTILE}": "x"}
    export = [
        node,
        {**node, "metadata": {"name": HOSTILE + "2", "annotations": failed}},
        {**node, "metadata": {"name": HOSTILE + "3", "annotations": waits, "labels": {"a": "b"}}},
        pool,
        {"apiVersion": "v1", "kind": "Pod", "metadata": pod_meta, "spec": pod_spec},
    ]
    nodes.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": export}))
    kubelet = tmp_path / "kubelet.json"
    asked = {"apiVersion": "kubelet.config.k8s.io/v1beta1", "kind": "KubeletConfiguration", HOSTILE: 1}
    kubelet.write_text(json.dumps({**asked, "clusterDomain": HOSTILE, "readOnlyPort": 1}))
    machine = tmp_path / "machine.json"
    pool = {
        "apiVersion": "machineconfiguration.openshift.io/v1",
        "kind": "MachineConfig",
        "metadata": {"name": HOSTILE},
    }
    machine.write_text(json.dumps({**pool, "spec": {"kernelArguments": [f'lsm="{HOSTILE}"']}}))
    boms = [tmp_path / "old.json", tmp_path / "new.json"]
    for path, names in zip(boms, (["x"], ["x", HOSTILE]), strict=True):
        held = [{"type": "library", "name": n, "version": "1.0.0", "purl": "pkg:npm/x"} for n in names]
        made = {"component": {"name": HOSTILE}, "tools": [{"name": HOSTILE}]}
        path.write_text(json.dumps({"bomFormat": "CycloneDX", "metadata": made, "components": held}))
    signatures = tmp_path / "policy.json"
    accepts = [{"type": "insecureAcceptAnything"}]
    asks = {"default": [{"type": "reject"}], "transports": {"docker": {HOSTILE: accepts}}}
    signatures.write_text(json.dumps(asks))
    placed = tmp_path / "placed.json"
    masters = {"name": f"{HOSTILE}1", "labels": {"node-role.kubernetes.io/master": ""}}
    keeps = {"taints": [{"key": HOSTILE, "effect": "NoSchedule"}]}
    beside = {"containers": [{"name": HOSTILE, "image": HOSTILE}], "tolerations": [{"operator": "Exists"}]}
    placed.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": [
        {"apiVersion": "v1", "kind": "Node", "metadata": masters, "spec": keeps}, node,
        {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": HOSTILE, "namespace": HOSTILE},
         "spec": {"template": {"spec": {**beside, "runtimeClassName": HOSTILE}}}},
    ]}))  # fmt: skip
    pods = tmp_path / "pods.json"
    ran = [{"name": HOSTILE, "imageID": "sha256:" + "a" * 64, "containerID": "containerd://1"}]
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": HOSTILE}, "status": {"containerStatuses": ran}}
    pod["spec"] = {"nodeName": "n", "containers": [{"name": HOSTILE, "image": HOSTILE}]}
    held = {**node, "metadata": {"name": "n"}, "status": {"images": [{"names": [f"{HOSTILE}:latest"]}]}}
    pods.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": [held, pod]}))
    guarded = tmp_path / "guards.json"
    policy = {"apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": HOSTILE}}
    guarded.write_text(json.dumps({**policy, "spec": {"rules": [{"name": HOSTILE, "validate": {}}]}}))
    waits_for = tmp_path / "accounts.json"
    default = {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": "default", "namespace": HOSTILE}}
    bound = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": HOSTILE, "namespace": HOSTILE},
        "roleRef": {"kind": "Role", "name": HOSTILE},
        "subjects": [{"kind": "ServiceAccount", "name": HOSTILE}],
    }
    waits_for.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": [default, bound]}))
    calls = tmp_path / "seccomp.json"
    rules = [{"names": [HOSTILE, "mount"], "action": "SCMP_ACT_ALLOW"}]
    calls.write_text(json.dumps({"defaultAction": "SCMP_ACT_ERRNO", "syscalls": rules}))
    lone = tmp_path / "one-node.json"
    spec = {"serviceAccountName": HOSTILE, "containers": [{"name": "c", "image": "x"}]}
    group = "rbac.authorization.k8s.io"
    subject = {"kind": "ServiceAccount", "name": HOSTILE, "namespace": "a"}
    items = [
        {
            "apiVersion": "apps/v1",
            "kind": "DaemonSet",
            "metadata": {"name": HOSTILE, "namespace": "a"},
            "spec": {"template": {"spec": spec}},
        },
        {
            "apiVersion": f"{group}/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": HOSTILE},
            "roleRef": {"apiGroup": group, "kind": "ClusterRole", "name": "cluster-admin"},
            "subjects": [subject],
        },
    ]
    label = {"pod-security.kubernetes.io/enforce": "restricted"}
    items.append({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": HOSTILE, "labels": label}})
    lone.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
    boxed, around = tmp_path / "agent.yaml", tmp_path / "around.json"
    boxed.write_text("name: fixer\nnamespace: agents\nmay:\n- {in: a, change: [deployments.apps]}\nimages: [r.io/a/]\n")
    mine_too = [{**i, "kind": "Deployment"} if i["kind"] == "DaemonSet" else i for i in items]
    sign = {"kubernetes.io/service-account.name": "fixer"}
    old = {"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/service-account-token",
           "metadata": {"name": HOSTILE, "namespace": "agents", "annotations": sign}}  # fmt: skip
    around.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": [*mine_too, old]}))
    pool = tmp_path / "pool.json"
    mine = {"name": HOSTILE, "namespace": "a", "labels": {"app": HOSTILE}}
    held = {"nodeName": HOSTILE, "containers": [{"name": "c", "image": "x"}]}
    budget = {"selector": {"matchLabels": {"app": HOSTILE}}, "minAvailable": 1}
    counts = {"disruptionsAllowed": 0, "expectedPods": 1, "currentHealthy": 1, "desiredHealthy": 1}
    ready = {"phase": "Running", "conditions": [{"type": "Ready", "status": "True"}]}
    things = [
        {"apiVersion": "v1", "kind": "Node", "metadata": {"name": HOSTILE}, "spec": {}, "status": {}},
        {"apiVersion": "v1", "kind": "Pod", "metadata": mine, "spec": held, "status": ready},
        {"apiVersion": "policy/v1", "kind": "PodDisruptionBudget", "metadata": mine, "spec": budget, "status": counts},
    ]
    pool.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": things}))
    evidence, asked = tmp_path / "node.txt", tmp_path / "asked.json"
    ident = "ab" * 32
    rows = [
        "kube-noob-node-evidence\t1", f"node\tkernel/hostname\t{plain}", "node\tkernel/cap_last_cap\t40",
        "node\tnamespaces\t1 2 3 4 5 6", f"process\t9\t/kubepods/{ident}", f"status\tName:\t{plain}",
        "status\tUid:\t0\t0\t0\t0", "status\tGid:\t0\t0\t0\t0", "status\tCapPrm:\t0", "status\tCapEff:\t0",
        "status\tCapBnd:\t0", "status\tNoNewPrivs:\t0", "status\tSeccomp:\t0", f"label\t{plain}",
        "namespaces\t7 8 9 10 11 6", "end\t9", "done\t1",
    ]  # fmt: skip
    evidence.write_text("\n".join(rows) + "\n", encoding="utf-8")
    wants = {"runAsNonRoot": True, "allowPrivilegeEscalation": False}
    runs = {"name": HOSTILE, "containerID": f"containerd://{ident}", "state": {"running": {}}}
    pod_spec: dict[str, Any] = {
        "nodeName": HOSTILE,
        "containers": [{"name": HOSTILE, "image": "x", "securityContext": wants}],
    }
    one = {"apiVersion": "v1", "kind": "Pod", "metadata": mine, "spec": pod_spec}
    asked.write_text(json.dumps({**one, "status": {"containerStatuses": [runs]}}))
    touched = tmp_path / "audit.log"
    by = {"kind": "Event", "auditID": "1", "stage": "ResponseComplete", "verb": "get", "sourceIPs": ["10.0.0.9"],
          "user": {"username": HOSTILE}, "requestURI": f"/x?{HOSTILE}", "responseStatus": {"code": 200},
          "objectRef": {"resource": "secrets", "namespace": "shop", "name": "deployer-token"},
          "stageTimestamp": "2026-12-24T10:00:00Z", "requestReceivedTimestamp": "2026-12-24T10:00:00Z"}  # fmt: skip
    touched.write_text(json.dumps(by) + "\n", encoding="utf-8")
    down = tmp_path / "down.log"
    what = {"resource": "clusterpolicies", "apiGroup": "kyverno.io", "name": HOSTILE}
    down.write_text(json.dumps({**by, "verb": "delete", "objectRef": what}) + "\n", encoding="utf-8")
    # A legacy Kyverno policy whose every name is hostile, and the test of it that Kyverno's own tool would run.
    wanted = {"spec": {"template": {"spec": {"containers": [{"image": HOSTILE}]}}}}
    held_to = {"name": HOSTILE, "match": {"any": [{"resources": {"kinds": ["Deployment"]}}]},
               "validate": {"message": HOSTILE, "pattern": wanted}}  # fmt: skip
    legacy = {**policy, "spec": {"validationFailureAction": "Enforce", "rules": [held_to]}}
    compiled_from = tmp_path / "legacy.json"
    compiled_from.write_text(json.dumps(legacy))
    # And one whose mutate rule writes a hostile text into the object, which `policy mutate` then prints.
    changes = {"name": HOSTILE, "match": {"any": [{"resources": {"kinds": ["Deployment"]}}]},
               "mutate": {"patchStrategicMerge": {"metadata": {"annotations": {"note": HOSTILE}}}}}  # fmt: skip
    mutating_from = tmp_path / "legacy-mutate.json"
    mutating_from.write_text(json.dumps({**policy, "spec": {"rules": [changes]}}))
    signer = {"keys": {"publicKeys": f"-----BEGIN PUBLIC KEY-----\n{HOSTILE}\n-----END PUBLIC KEY-----"}}
    images_rule = {"name": HOSTILE, "match": held_to["match"],
                   "verifyImages": [{"imageReferences": ["*"], "mutateDigest": False,
                                     "attestors": [{"entries": [signer]}]}]}  # fmt: skip
    verified_from = tmp_path / "verify-images.json"
    verified_from.write_text(
        json.dumps({**policy, "spec": {"validationFailureAction": "Enforce", "rules": [images_rule]}})
    )
    tested = tmp_path / "kyverno-tests"
    tested.mkdir()
    (tested / "policy.yaml").write_text(json.dumps(legacy))
    plain_meta = {"name": "web", "namespace": "shop"}
    (tested / "resources.yaml").write_text(json.dumps({**json.loads(json.dumps(items[0])), "metadata": plain_meta}))
    expects = {"policy": HOSTILE, "rule": HOSTILE, "kind": "DaemonSet", "resources": ["web"], "result": "fail"}
    (tested / "kyverno-test.yaml").write_text(
        json.dumps({"policies": ["policy.yaml"], "resources": ["resources.yaml"], "results": [expects]})
    )
    # A generate rule and a cleanup policy whose names, and what they make, are hostile (G658).
    made = {"apiVersion": "v1", "kind": "ConfigMap", "name": "{{request.object.metadata.name}}", "namespace": "a",
            "synchronize": True, "data": {"data": {HOSTILE: HOSTILE}, "metadata": {"labels": {"k": "v"}}}}  # fmt: skip
    makes = {"name": HOSTILE, "match": {"any": [{"resources": {"kinds": ["Namespace"]}}]}, "generate": made}
    generating = tmp_path / "generate.json"
    generating.write_text(json.dumps({**policy, "spec": {"rules": [makes]}}))
    sweeps = {"apiVersion": "kyverno.io/v2", "kind": "ClusterCleanupPolicy", "metadata": {"name": HOSTILE},
              "spec": {"match": {"any": [{"resources": {"kinds": ["Namespace", "DaemonSet"]}}]},
                       "schedule": "* * * * *"}}  # fmt: skip
    sweeping = tmp_path / "cleanup.json"
    sweeping.write_text(json.dumps(sweeps))
    told = tmp_path / "told.sarif"
    result = {"ruleId": HOSTILE, "message": {"text": HOSTILE}}
    place = {"logicalLocations": [{"fullyQualifiedName": HOSTILE}]}
    run = {
        "tool": {"driver": {"name": HOSTILE, "rules": [{"id": HOSTILE, "shortDescription": {"text": HOSTILE}}]}},
        "automationDetails": {"id": HOSTILE},
        "results": [{**result, "locations": [place]}],
    }
    told.write_text(json.dumps({"version": "2.1.0", "runs": [run]}))
    # A report of Trivy and a ConfigMap, each with a credential in a place that has a hostile name (G740).
    leaks = tmp_path / "trivy.json"
    leak = {"RuleID": HOSTILE, "Category": HOSTILE, "Severity": "CRITICAL", "Title": HOSTILE, "StartLine": 1,
            "EndLine": 1, "Match": HOSTILE, "Layer": {"DiffID": "sha256:" + "a" * 64}}  # fmt: skip
    leaks.write_text(json.dumps({
        "SchemaVersion": 2, "ArtifactName": HOSTILE, "ArtifactType": "container_image",
        "Metadata": {"ImageConfig": {"rootfs": {"type": "layers", "diff_ids": ["sha256:" + "a" * 64]}}},
        "Results": [{"Target": HOSTILE, "Class": "secret", "Secrets": [leak]}]}))  # fmt: skip
    lying = tmp_path / "open.json"
    lying.write_text(json.dumps({"apiVersion": "v1", "kind": "ConfigMap",
                                 "metadata": {"name": HOSTILE, "namespace": HOSTILE},
                                 "data": {f"{HOSTILE}password": "Zk8#pQ2!vLx9mN4w"}}))  # fmt: skip
    return {
        "TR": str(leaks),
        "LY": str(lying),
        "SF": str(told),
        "KG": str(generating),
        "KC": str(sweeping),
        "OUTD": str(tmp_path / "generated"),
        "KP": str(compiled_from),
        "KM": str(mutating_from),
        "KV": str(verified_from),
        "KT": str(tested),
        "AW": str(down),
        "AL": str(touched),
        "NE": str(evidence),
        "AP": str(asked),
        "RN": str(pool),
        "ON": str(lone),
        "AB": str(boxed),
        "AX": str(around),
        "M": str(manifest),
        "A": str(anchored),
        "NP": str(reviewed),
        "NF": str(flows),
        "CO": str(compliance),
        "GD": str(guarded),
        "ND": str(nodes),
        "KU": str(kubelet),
        "BO": str(boms[0]),
        "BN": str(boms[1]),
        "MK": str(machine),
        "SG": str(signatures),
        "PL": str(placed),
        "PD": str(pods),
        "AC": str(waits_for),
        "SP": str(calls),
        "EV": str(events),
        "DEN": str(denial),
        "OUT": str(tmp_path / "out.json"),
        "OUTY": str(tmp_path / "out.yaml"),
        "T": plain,
    }


#: Commands driven with hostile input. Every value is an argv tail; M, EV, DEN, OUT and T are filled in.
DRIVEN: dict[str, list[list[str]]] = {
    "policy compile": [
        ["-f", "KP"],
        ["--format", "json", "-f", "KP"],
        ["-f", "KP", "-o", "OUTY"],
        ["-f", "KM", "--mutating-api", "v1beta1"],
        ["--format", "json", "-f", "KM"],
    ],
    # A box whose namespace exists in the files, with a policy and a workload of a hostile name beside it.
    "agent-box": [["AB"], ["AB", "--check", "-f", "AX"], ["AB", "--check", "-f", "AX", "--format", "json"]],
    "policy admit": [["-p", "KP", "-f", "M"], ["--format", "json", "-p", "KP", "-f", "M"]],
    "policy mutate": [
        ["-p", "KM", "-f", "M"],
        ["--format", "json", "-p", "KM", "-f", "M"],
        ["-p", "KM", "-f", "M", "--diff"],
        ["-p", "KM", "-f", "M", "-o", "OUTY"],
    ],
    "policy verify-images": [
        ["-p", "KV", "-f", "M"],
        ["--format", "json", "-p", "KV", "-f", "M"],
        ["-p", "KV", "-f", "M", "-o", "OUTY"],
    ],
    "policy test": [["-f", "KT"], ["--format", "json", "-f", "KT"]],
    "policy scan": [
        ["-p", "KP", "-f", "M"],
        ["--format", "json", "-p", "KP", "-f", "M", "--complete"],
        ["-p", "KP", "-f", "M", "--report", "OUTY"],
    ],
    "credentials list": [["-f", "M"], ["--format", "json", "-f", "M"], ["-f", "LY", "-r", "TR"]],
    "credentials rotate": [
        ["web", "-f", "M", "--before"],
        ["--format", "json", "web", "-f", "M", "--changed", "2026-01-01T00:00:00Z"],
    ],
    "findings": [
        ["-s", "OUT", "-r", "SF", "--html", "OUTY"],
        ["--format", "json", "-s", "OUT", "-r", "SF", "--csv", "OUTY"],
    ],
    "rhacs check": [["-f", "M"], ["--format", "json", "-f", "M", "--complete"]],
    "rhacs runtime": [["--audit-log", "AL", "-f", "M"], ["--format", "json", "--audit-log", "AL"]],
    "rhacs break-glass": [["--ticket", "^x$", "--group", "T"], ["--format", "json", "--ticket", "^x$", "--group", "T"]],
    "rhacs bypasses": [["-f", "M", "--audit-log", "AL"], ["--format", "json", "-f", "M"]],
    "rhacs report": [["-f", "M", "--audit-log", "AL", "-o", "OUTY"], ["--format", "json", "-f", "M"]],
    "rhacs enforce": [["--policy", "Kube*"], ["--format", "json"], ["--policy", "Priv*", "-o", "OUTY"]],
    "rhacs risk": [["-f", "M"], ["--format", "json", "-f", "M"]],
    "rhacs coverage": [["--policy", "Kube*"], ["--format", "json"]],
    "policy materialize": [
        ["-p", "KG", "-f", "ON"],
        ["--format", "json", "-p", "KG", "-f", "ON"],
        ["-p", "KG", "-f", "ON", "-o", "OUTD"],
        ["-p", "KG", "-f", "ON", "--check"],
    ],
    "policy cleanup": [
        ["-p", "KC", "-f", "ON", "--at", "2026-01-01T00:00:00Z"],
        ["--format", "json", "-p", "KC", "-f", "ON", "--at", "2026-01-01T00:00:00Z"],
        ["-p", "KC", "-f", "ON", "--at", "2026-01-01T00:00:00Z", "--no-ttl", "-n", "team-a"],
    ],
    "posture lowered": [["--audit-log", "AW"], ["--format", "json", "--audit-log", "AW"]],
    "decoy check": [["shop/deployer", "--audit-log", "AL"], ["--format", "json", "shop/deployer", "--audit-log", "AL"]],
    "audit": [["-f", "M"], ["-f", "M", "--compact"], ["--format", "yaml", "-f", "M"], ["--format", "sarif", "-f", "M"]],
    "validate": [["-f", "M"]],
    "redteam": [["-f", "M"]],
    # `fix -o` with --format json puts the change log on stdout as JSON (G276): both streams are driven.
    "fix": [["-f", "M"], ["--format", "json", "-f", "M", "-o", "OUTY"]],
    "gate": [["-f", "M"], ["-f", "M", "--github-annotations"], ["--format", "yaml", "-f", "M"]],
    "policy reach": [["--from", "shop:app=web", "--to", "shop:app=web", "--port", "8080", "-f", "M"]],
    "policy explain": [["-f", "DEN"], ["--format", "yaml", "-f", "DEN"]],
    "diagnose": [["-f", "EV"], ["--format", "yaml", "-f", "EV"]],
    "signals": [["-f", "EV"], ["--format", "yaml", "-f", "EV"]],
    "insight": [["-f", "EV"], ["--format", "yaml", "-f", "EV"]],
    "known-issues": [["T"]],
    "vuln threat": [["-f", "M"], ["--format", "yaml", "-f", "M"]],
    # The gate (G276): --fail-above with and without --require-complete, and the JSON that carries `refused`.
    "posture scan": [
        ["-f", "M"],
        ["-f", "M", "--fail-above", "30", "--require-complete"],
        ["--format", "json", "-f", "M", "--fail-above", "30"],
    ],
    "posture contain": [
        ["-f", "M"],
        ["--format", "yaml", "-f", "M"],
        ["--format", "json", "-f", "M"],
        # The two documents that replace the report (G518): a workload's name is in every result and title.
        ["--format", "sarif", "-f", "M"],
        ["--oscal", "-f", "M"],
        ["--oscal", "--format", "yaml", "-f", "M"],
    ],
    "posture tripwires": [["-f", "M"], ["--format", "json", "-f", "M"]],
    "posture netpol": [
        [*fmt, "-f", "NP", "--flows", "NF", "-n", "shop", "--window-start", "2026-12-01T00:00:00Z"]
        + ["--window-end", "2026-12-08T00:00:00Z", "--flows-unfiltered"]
        for fmt in ([], ["--format", "json"], ["--format", "yaml"], ["--format", "sarif"])
    ],
    "posture controls": [[], ["--format", "json"], ["--format", "yaml"]],
    "posture snapshot": [["-f", "M", "-o", "OUT"]],
    "posture reach": [
        ["deployment/web", "-n", "shop", "-f", "A"],
        ["--format", "yaml", "deployment/web", "-n", "shop", "-f", "A"],
        ["--format", "mermaid", "deployment/web", "-n", "shop", "-f", "A"],
    ],
    "operators inventory": [["-f", "M"]],
    # Driven on compliance objects, not on M: every string this command shows -- a rule name, a tailoring
    # rationale, a scan's errormsg, a suite's errorMessage, a check's description and warnings, a control id --
    # comes from the input, and M holds none of them.
    "compliance results": [["-f", "CO"], ["--format", "yaml", "-f", "CO"], ["--format", "json", "-f", "CO"]],
    "operators issues": [["-f", "M"]],
    "ksi": [["-f", "M"]],
    "build diagnose": [["-f", "EV"]],
    "verify": [["-f", "M"], ["--format", "yaml", "-f", "M"]],
    # The shared manifests hold no webhook; hostile webhook names are in tests/test_webhook_outage.py.
    "policy outage": [["-f", "M", "--complete"]],
    # Hostile exemption names are in tests/test_exemptions.py; the shared manifests hold none.
    "policy exemptions": [["-f", "M"]],
    # M holds no security tool, so this one has its own: a policy with a hostile name that only reports.
    "posture guards": [["-f", "GD"], ["--format", "yaml", "-f", "GD"], ["--format", "json", "-f", "GD"]],
    # The same objects: an account with a hostile name can take the label off a Namespace with one.
    "posture off-switch": [["-f", "ON"], ["--format", "yaml", "-f", "ON"], ["--format", "json", "-f", "ON"]],
    # M holds no Pod, so this one has its own: one that runs an image with a hostile name, loaded by hand.
    # The hostile name is an account, a namespace, a binding and a role, and the account does not exist.
    "posture accounts": [["-f", "AC"], ["--format", "yaml", "-f", "AC"], ["--format", "json", "-f", "AC"]],
    # A profile whose call, action and file name are hostile.
    "posture seccomp": [["-f", "SP"], ["--format", "yaml", "-f", "SP"], ["--format", "json", "-f", "SP"]],
    "posture images": [["-f", "PD"], ["--format", "yaml", "-f", "PD"], ["--format", "json", "-f", "PD"]],
    # A DaemonSet, its account and its binding, all with the hostile name, so each is in the answer.
    "posture one-node": [["-f", "ON"], ["--format", "yaml", "-f", "ON"], ["--format", "json", "-f", "ON"]],
    # M holds no Node, so this one has its own: a hostile name on a version with a published hole.
    "posture nodes": [["-f", "ND"], ["--format", "yaml", "-f", "ND"], ["--format", "json", "-f", "ND"]],
    # A workload, its class, a node and its taint, all with the hostile name.
    "posture placement": [["-f", "PL"], ["--format", "yaml", "-f", "PL"], ["--format", "json", "-f", "PL"]],
    # A scope with the hostile name that accepts any image.
    "posture runtime": [
        ["--signature-policy", "SG"],
        ["--format", "yaml", "--signature-policy", "SG"],
        ["--format", "json", "--signature-policy", "SG"],
    ],
    # A MachineConfig with the hostile name, which asks for an argument with it.
    "posture host": [["-f", "MK"], ["--format", "yaml", "-f", "MK"], ["--format", "json", "-f", "MK"]],
    # A package with the hostile name that is only in the new list.
    "vuln sbom-diff": [["BO", "BN"], ["--format", "yaml", "BO", "BN"], ["--format", "json", "BO", "BN"]],
    # A setting with the hostile name, and one with it as its value.
    "posture kubelet": [
        ["--kubelet-config", "KU"],
        ["--format", "yaml", "--kubelet-config", "KU"],
        ["--format", "json", "--kubelet-config", "KU"],
    ],
    # A process, its container, pod and node with the hostile name.
    "posture applied": [
        ["NE", "-f", "AP"],
        ["--format", "yaml", "NE", "-f", "AP"],
        ["--format", "json", "NE", "-f", "AP"],
    ],
    # A node, a pod and a budget that lets it not go, all with the hostile name.
    "rehearse": [["-f", "RN", "--complete"], ["--format", "yaml", "-f", "RN"], ["--format", "json", "-f", "RN"]],
    # Deletes every Deployment of the namespace, so the hostile name is in the answer.
    "plan": [
        ["-f", "M", "--complete", "kubectl -n shop delete deploy --all"],
        ["--format", "yaml", "-f", "M", "--complete", "kubectl -n shop delete deploy --all"],
    ],
}
#: Commands not driven here, each with the reason. All of them still write through the same boundary, which
#: `test_every_command_writes_through_the_boundary` holds for every command the parser has.
NOT_DRIVEN: dict[str, str] = {
    **dict.fromkeys(
        ["admission serve", "serve", "mcp", "watch", "portal"],
        "a long-running server or loop; its output is the same streams",
    ),
    **dict.fromkeys(["debug", "bundle"], "needs a live cluster; the live text is covered in test_absent_vs_unread*"),
    "hook unseen": "needs the record of the hooks; hostile names in an audit log are driven in tests/test_unseen.py",
    "hook codex": "the same function as `hook claude-code`, driven in tests/test_verify_hook.py",
    "hook claude-code": (
        "answers in Claude Code's hook protocol from JSON on stdin, before the boundary is in place: an `ask` as JSON "
        "(ASCII-escaped) and a deny on stderr built by verify.show, which calls sanitize.visible; held in "
        "tests/test_verify_hook.py"
    ),
    "hook install": "prints or writes a settings JSON built from closed-set options; it echoes no manifest text",
    **dict.fromkeys(
        ["hook before", "hook after"],
        "answer in the agent's hook protocol, before the boundary is in place: nothing, or one JSON document whose "
        "text went through sanitize.one_line and which is ASCII; held in tests/test_hook_proof.py",
    ),
    "decoy make": "answers only of a whole export of roles and bindings; hostile names in one are driven in "
    "tests/test_decoy.py::test_the_command",
    "respond": "needs the name of one pod and what is around it; it writes through _tprint and _emit, and scripts "
    "whose hostile names are quoted for a shell, held in "
    "tests/test_respond.py::test_the_scripts_are_ones_a_shell_reads_whatever_the_names_hold",
    "undo": "reads a live cluster and a change kept from one; it writes through _tprint and _emit, and a script whose "
    "hostile names are quoted for a shell, held in "
    "tests/test_undo.py::test_the_script_is_one_a_shell_reads_whatever_the_names_hold",
    "lab": "reads only the outages that ship with it; held in tests/test_lab.py",
    "prove": "reads a live cluster and a promise made on one; hostile text in its record is driven in "
    "tests/test_prove.py::test_hostile_text_in_the_record_reaches_no_terminal",
    "drill": "exits 5 on the shared fixture, which holds no audit log or sensor events to stage a drill on; it "
    "prints posture contain's own workload references and reasons through _tprint and _emit, and is driven with "
    "evidence in tests/test_drill.py::test_the_command_prints_each_drill_and_exits_with_its_code",
    "blob key": "prints the pinned public fingerprint and reads no file the caller names; held in "
    "tests/test_blob_signature.py::test_doctor_names_the_pinned_release_key",
    "blob sign": "refuses a missing, packaged, or group-readable key and signs nothing; exit 2, not the 0/1/3 rule. "
    "Held in tests/test_blob_signature.py",
    "blob verify": "a missing signature is exit 5 and a mismatch is exit 1; held in "
    "tests/test_blob_signature.py::test_a_missing_signature_is_not_a_pass",
    "posture harden": "exits 5 on the shared fixture (it holds no witnessed recording), which this loop reads as a "
    "failure; driven with the same hostile manifests and a sensor file in "
    "tests/test_harden_profiles.py::test_hostile_names_reach_no_output_and_no_file",
    "collect": "reads no input: it prints a plan built from closed-set options, and every value it would carry into "
    "the script is refused with exit 2 unless it is plain, held in "
    "tests/test_collect.py::test_a_value_the_script_would_carry_is_refused_unless_plain",
    **dict.fromkeys(
        [
            "corpus advisories",
            "corpus build",
            "corpus history",
            "corpus jira",
            "corpus jira-projects",
            "corpus known-issues",
            "ask",
        ],
        "needs the network or a model",
    ),
    **dict.fromkeys(
        [
            "corpus add-docs",
            "corpus db-bundle",
            "corpus db-check",
            "corpus import",
            "corpus jira-audit",
            "corpus jira-changes",
            "corpus jira-snapshot",
            "corpus seal",
            "corpus stats",
            "corpus unseal",
            "corpus verify",
            "incidents confirm",
            "incidents list",
            "incidents show",
            "learning forget",
            "learning note",
            "learning profile",
            "learning show",
            "memory add",
            "memory import",
            "memory init",
            "memory match",
            "memory migrate-learning",
            "memory outcome",
            "memory replay",
            "memory stats",
            "memory validate",
            "alerts list",
            "alerts report",
            "alerts show",
            "train bench",
            "train export",
            "train grade",
            "train tasks",
            "ticket",
            "upgrade-risks",
        ],
        "reads or writes a local data directory or corpus this test does not build",
    ),
    **dict.fromkeys(
        [
            "completion",
            "config",
            "demo",
            "doctor",
            "examples list",
            "explain",
            "generate",
            "rules",
            "search",
            "selftest",
            "learn exercise",
            "learn lesson",
            "learn progress",
            "learn quiz",
            "learn submit",
            "learn tracks",
            "protocol",
            "policy generate",
        ],
        "prints kube-noob's own bundled text, not text from the input",
    ),
    "learn mechanism": (
        "names the object a hop could not be judged on, so it MUST be driven with a hostile name -- but the "
        "hostile manifest holds no Ingress, so the walk honestly stops at the first hop and the answer is exit 5, "
        "which the 0/1/3 rule above does not fit (the same reason as `receipt verify`). Driven with a hostile "
        "`metadata.name` on the refused object in "
        "tests/test_a_hop_nobody_read_is_not_a_hop_that_works.py::"
        "test_a_hostile_name_on_the_unread_object_reaches_the_reader_through_the_boundary"
    ),
    "receipt verify": "takes a receipt document this table has no hostile fixture for, and the answer it must be "
    "driven for is exit 5 (cannot be checked), which the 0/1/3 rule above does not fit: its text view is driven "
    "with a hostile input path in "
    "tests/test_receipts.py::test_a_hostile_input_path_in_a_receipt_reaches_the_reader_through_the_boundary",
    "examples copy": "takes a directory, not a file: driven with a hostile directory name in "
    "test_a_hostile_directory_name_is_refused_and_not_echoed (G277 refuses it with exit 2, so the table's 0/1/3 rule "
    "does not fit)",
    **dict.fromkeys(
        [
            "admission review",
            "build analytics",
            "build contents",
            "build audit",
            "build fits",
            "build diff",
            "build history",
            "code report",
            "exceptions check",
            "helm-audit",
            "helm-chart",
            "must-gather analyze",
            "policy default-deny",
            "policy migrate-check",
            "policy images",
            "policy ready",
            "posture tokens",
            "posture unguarded",
            "posture detections",
            "posture first-seen",
            "posture left-behind",
            "posture rights",
            "posture queries",
            "posture fixes",
            "posture incidents",
            "posture investigate",
            "posture lookout",
            "posture packets",
            "posture sensor",
            "posture threads",
            "withdrawn",
            "posture diff",
            "posture report",
            "rhacs compare",
            "rhacs image",
            "vuln act",
            "vuln affected",
            "vuln compare",
            "vuln coverage",
            "vuln db",
            "vuln early",
            "vuln rebuild",
            "vuln report",
            "vuln rollback",
            "vuln scan",
            "vuln layers",
            "vuln patch",
            "vuln verdict",
        ],
        "takes an input shape (a chart, a must-gather, SARIF, a scanner report, a snapshot, a policy export, an "
        "AdmissionReview) this table has no hostile fixture for; its writers are covered by the module tests above",
    ),
}


@pytest.mark.parametrize(
    "argv",
    [
        ["examples", "copy", "D"],
        ["demo", "diagnose", "--keep", "D"],
        ["known-issues", "etcd leader changed", "--version", "T"],
        ["operators", "issues", "-f", "M", "--openshift-version", "T"],
    ],
    ids=str,
)
def test_a_hostile_directory_name_is_refused_and_not_echoed(
    argv: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The first-run commands that take a value on the command line (G277): a directory name or a version holding
    hidden characters, a clipboard-writing OSC 52 or a lone surrogate is refused with exit 2 and one line, and what
    that line echoes has passed the output boundary -- marked inside a name, never spliced into a name it is not."""
    from kube_noob.cli import main

    inputs = _hostile_inputs(tmp_path)
    inputs["D"] = str(tmp_path / f"ex{inputs['T']}\ud800")
    rc = main([inputs.get(x, x) for x in argv])
    out = capsys.readouterr()
    text = out.out + out.err
    assert rc == 2, (rc, text[-500:])
    assert text.strip() and text.strip().count("\n") == 0, ascii(text)[:400]
    assert _clean(text) and "\ud800" not in text and "\x07" not in text, ascii(text)[:400]
    assert "ZWNobyBwd25k" not in text  # the OSC 52 payload is gone with its sequence
    assert "xxx" not in text, "the hostile name spliced into a plain one"
    assert not (tmp_path / "ex").exists() and not any(tmp_path.glob("ex*")), "nothing was written under a refused name"


def test_every_command_is_driven_or_named_with_a_reason() -> None:
    names = {" ".join(leaf) for leaf in _leaves()}
    assert set(DRIVEN) | set(NOT_DRIVEN) == names, {
        "new, add it to DRIVEN or NOT_DRIVEN": sorted(names - set(DRIVEN) - set(NOT_DRIVEN)),
        "gone": sorted((set(DRIVEN) | set(NOT_DRIVEN)) - names),
    }
    assert not set(DRIVEN) & set(NOT_DRIVEN)


@pytest.mark.parametrize(("command", "tail"), [(c, t) for c, tails in sorted(DRIVEN.items()) for t in tails], ids=str)
def test_a_command_driven_with_hostile_input_prints_none_of_it(
    command: str, tail: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from kube_noob.cli import main

    inputs = _hostile_inputs(tmp_path)
    fmt = [tail[0], tail[1]] if tail[:1] == ["--format"] else []
    rest = tail[2:] if fmt else tail
    argv = [*fmt, *command.split(), *(inputs.get(x, x) for x in rest)]
    rc = main(argv)
    out = capsys.readouterr()
    text = out.out + out.err
    assert rc in (0, 1, 3, 5), (rc, text[-500:])  # never 4: one hostile name must not fail the run
    assert text.strip(), argv
    assert _clean(text) and "\ud800" not in text and "\x07" not in text, ascii(text)[:400]


@pytest.mark.parametrize("leaf", _leaves(), ids=" ".join)
def test_every_command_writes_through_the_boundary(
    leaf: tuple[str, ...], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Whatever a command writes, to stdout or stderr, reaches the reader through `sanitize.visible_lines` --
    except the four servers in `cli._UNWRAPPED` (serve, mcp, admission serve, portal), which are not wrapped at all
    (review D6): their stdout is a protocol stream (MCP JSON-RPC) or a server log, each message already made safe
    where it is built, and a line filter in front of a protocol stream could only corrupt it. `watch` prints text
    views and is wrapped (third review)."""
    import argparse

    from kube_noob import cli

    def dispatch(a: argparse.Namespace, s: Any) -> int:
        print(f"{' '.join(leaf)} {HOSTILE}")
        print(f"{' '.join(leaf)} {HOSTILE}", file=__import__("sys").stderr)
        return 0

    sub = {"admission_cmd": leaf[1]} if leaf[0] == "admission" and len(leaf) > 1 else {}
    monkeypatch.setattr(cli, "_dispatch", dispatch)
    monkeypatch.setattr(cli, "_settings", lambda a: None)
    monkeypatch.setattr(
        argparse.ArgumentParser,
        "parse_args",
        lambda self, argv=None: argparse.Namespace(cmd=leaf[0], format="text", **sub),
    )
    assert cli.main(list(leaf)) == 0
    out = capsys.readouterr()
    if tuple(leaf) in cli._UNWRAPPED:
        assert out.out == f"{' '.join(leaf)} {HOSTILE}\n" == out.err  # untouched, byte for byte
        return
    assert _clean(out.out + out.err) and " ".join(leaf) in out.out


@pytest.mark.parametrize(
    "argv",
    [["posture", "scan", "-f", "M", "--fail-above", "30"], ["audit", "-f", "M"], ["vuln", "threat", "-f", "M"]],
    ids=" ".join,
)
def test_the_model_mode_prints_none_of_it_either(
    argv: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """KUBE_NOOB_FOR_MODEL=1 (G276) rewrites the JSON document for a model reader: sanitised, flagged, the
    not-read keys first. It is still a document written through the boundary, and hostile input stays out of it."""
    from kube_noob.cli import main

    monkeypatch.setenv("KUBE_NOOB_FOR_MODEL", "1")
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    inputs = _hostile_inputs(tmp_path)
    rc = main(["--format", "json", *(inputs.get(x, x) for x in argv)])
    out = capsys.readouterr()
    assert rc in (0, 1), (rc, out.err[-300:])
    doc = json.loads(out.out)
    assert doc["forModel"] is True and next(iter(doc)) == "forModel"
    assert _clean(out.out + out.err) and "\ud800" not in out.out and "\x07" not in out.out, ascii(out.out)[:400]


def test_only_the_three_servers_are_left_unwrapped() -> None:
    from kube_noob import cli

    assert {("serve",), ("mcp",), ("admission", "serve"), ("portal",)} == cli._UNWRAPPED


def test_the_yaml_view_carries_no_format_characters_and_json_escapes_them(capsys: pytest.CaptureFixture[str]) -> None:
    from kube_noob.cli import _emit, main

    main(["--format", "yaml", "known-issues", HOSTILE])
    assert _clean(capsys.readouterr().out)
    _emit({"name": HOSTILE}, "json")
    printed = capsys.readouterr().out
    assert _clean(printed) and json.loads(printed)["name"] == HOSTILE  # ensure_ascii: escaped, not dropped


def test_one_name_holding_a_lone_surrogate_does_not_fail_the_audit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from kube_noob.cli import main

    m = tmp_path / "m.yaml"
    m.write_text(
        'apiVersion: v1\nkind: Pod\nmetadata: {name: "web\\ud800", namespace: shop}\n'
        "spec: {containers: [{name: c, image: 'nginx:latest'}]}\n",
        encoding="utf-8",
    )
    for argv in (["audit", "-f", str(m)], ["validate", "-f", str(m)], ["--format", "sarif", "audit", "-f", str(m)]):
        assert main(argv) in (0, 1), argv
        out = capsys.readouterr().out
        assert "\ud800" not in out and "surrogates" not in out
