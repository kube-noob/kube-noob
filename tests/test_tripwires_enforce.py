"""Runtime enforcement policy generation: `posture tripwires --enforce` (G525).

Opt-in policy generation only. Without `--enforce` the command writes the monitor-only Falco rules it always wrote,
byte for byte. With it, kube-noob writes Tetragon TracingPolicyNamespaced files for a small reviewed set of
templates, scoped to each reviewed workload's own pods, and applies nothing. Generation is refused (exit 2, with the
reason) when a workload's scope cannot be established, when a template may not be enforced (reverse-shell is
monitor only), when an Override would not be honoured by Tetragon, and when nothing would be generated.
"""

from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob.cli import build_parser, main
from kube_noob.containment import profile, tripwires
from kube_noob.errors import ConfigError, KubeNoobError
from tests.test_containment_canary import DOCS as CANARY_DOCS
from tests.test_containment_sideways import ALL, BASE, NS, _dep, _np, _sa

Doc = dict[str, Any]
ROOT = Path(__file__).resolve().parent.parent


def _plan(docs: list[Doc] | None = None, templates: tuple[str, ...] = tripwires.DEFAULT_TEMPLATES, **kw: Any) -> Doc:
    given = copy.deepcopy(docs if docs is not None else [_dep(), _dep("api"), *BASE])
    return tripwires.compile_enforcement(given, profile.Profile(ALL), templates, **kw)


def _files(tmp_path: Path, docs: list[Doc] | None = None) -> tuple[Path, Path]:
    m, p = tmp_path / "m.yaml", tmp_path / "p.yaml"
    m.write_text(yaml.safe_dump_all(docs if docs is not None else [_dep(), _dep("api"), *BASE]))
    p.write_text(
        yaml.safe_dump(
            {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"acceptedAssumptions": sorted(ALL)}}
        )
    )
    return m, p


def _run(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    code = main(argv)
    got = capsys.readouterr()
    return code, got.out, got.err


def _policy(plan: Doc, template: str, workload: str = "Deployment/shop/web") -> Doc:
    (found,) = [p["policy"] for p in plan["policies"] if p["template"] == template and p["workload"] == workload]
    return dict(found)


# -- the negative control ----------------------------------------------------------------------------------------------

#: What `posture tripwires` printed at e08f40a, before --enforce existed, for these inputs: sha256 and length of stdout.
#: A deliberate change to the Falco rules updates these; --enforce must never be the reason they change. Updated by
#: G540, which adds the no-node-persistence rule to every workload the verdict did not find open.
BEFORE = {
    "sideways-text": ("e9e503223fc7ba98bc9a592c933e59f996a2c453de1a7d1b051d830532767618", 12705),
    "sideways-json": ("c42b2d67f83aff448ef6dcbc1bc9fa646f4f7cfc9fd798a5ec433513c611e4fc", 11851),
    "sideways-canary": ("efe220fe5997aa5d41636eb9c47381e86de7e2f21b0c500f8ac750664bd1d6fb", 14320),
    "insecure-text": ("bc24068358bf8f7b846cf74e42ed243176cbc02f8ed48572e6836aa404d32fcf", 628),
    "netpol-shop-text": ("a9cae9ceae650a7c9f3bb7ba7b9dc367ec2d1ea9cd1268bab832d86cb54ac107", 11541),
}


@pytest.mark.parametrize("case", sorted(BEFORE))
def test_the_negative_control_without_enforce_the_output_is_the_bytes_it_was(
    case: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m, p = _files(tmp_path)
    examples = ROOT / "examples"
    argv = {
        "sideways-text": ["posture", "tripwires", "-f", str(m), "--profile", str(p)],
        "sideways-json": ["--format", "json", "posture", "tripwires", "-f", str(m), "--profile", str(p)],
        "sideways-canary": ["posture", "tripwires", "-f", str(m), "--profile", str(p), "--canary", "auto"],
        "insecure-text": ["posture", "tripwires", "-f", str(examples / "insecure-deployment.yaml")],
        "netpol-shop-text": ["posture", "tripwires", "-f", str(examples / "netpol-shop.yaml"), "--profile", str(p)],
    }[case]
    code, out, _ = _run(argv, capsys)
    assert code == 0
    assert (hashlib.sha256(out.encode()).hexdigest(), len(out)) == BEFORE[case]
    assert "TracingPolicy" not in out and "Sigkill" not in out and "Override" not in out


# -- what each template writes -----------------------------------------------------------------------------------------


def test_the_module_load_policy_overrides_and_kills_an_explicit_load() -> None:
    pol = _policy(_plan(mode="enforce"), "module-load")
    assert (pol["apiVersion"], pol["kind"]) == ("cilium.io/v1alpha1", "TracingPolicyNamespaced")
    assert pol["metadata"]["namespace"] == NS
    assert pol["spec"]["podSelector"] == {"matchLabels": {"app": "web"}}
    assert "hostSelector" not in pol["spec"] and "nodeSelector" not in pol["spec"]
    probes = {k["call"]: k for k in pol["spec"]["kprobes"]}
    assert set(probes) == {"security_kernel_read_file", "security_kernel_load_data"}
    assert all(k["syscall"] is False for k in probes.values())

    def actions(call: str) -> list[Doc]:
        return [a for s in probes[call]["selectors"] for a in s["matchActions"]]

    for call in ("security_kernel_read_file", "security_kernel_load_data"):
        assert actions(call) == [{"action": "Override", "argError": -1}, {"action": "Sigkill"}]
        (sel,) = probes[call]["selectors"]
        assert sel["matchArgs"][0]["operator"] == "Equal" and sel["matchArgs"][0]["values"] == ["2"]


def test_the_escape_writes_policy_overrides_and_kills_a_write_to_an_escape_hatch() -> None:
    pol = _policy(_plan(mode="enforce"), "escape-writes")
    (probe,) = pol["spec"]["kprobes"]
    assert probe["call"] == "security_file_permission" and probe["syscall"] is False
    (sel,) = probe["selectors"]
    path, mask = sel["matchArgs"]
    assert path["operator"] == "Postfix" and mask == {"index": 1, "operator": "Mask", "values": ["2"]}
    assert {"/sys/kernel/core_pattern", "/release_agent", "/sysrq-trigger"} <= set(path["values"])
    assert sel["matchActions"] == [{"action": "Override", "argError": -1}, {"action": "Sigkill"}]


@pytest.mark.parametrize("template", tripwires.ELIGIBLE)
def test_every_policy_says_what_it_does_where_and_from_what(template: str) -> None:
    from kube_noob import __version__

    plan = _plan([_dep(), _dep("api"), _namespace(), *BASE], templates=(template,), mode="enforce")
    pol = _policy(plan, template)
    notes = {k.removeprefix("kube-noob.io/"): v for k, v in pol["metadata"]["annotations"].items()}
    assert set(tripwires._REQUIRED_ANNOTATIONS) <= set(notes)
    assert notes["generated-by"].startswith(f"kube-noob {__version__} ")
    assert notes["input-digest"] == f"sha256:{plan['inputDigest']}"
    assert notes["kills-process"] == tripwires.TEMPLATES[template].kills
    assert notes["prevents-operation"] == tripwires.TEMPLATES[template].prevents
    assert (notes["verdict"], notes["mode"]) == ("contained", "enforce")
    assert "Override" in notes["action"]
    assert "namespace shop" in notes["scope"] and "app=web" in notes["scope"]
    assert "(from spec.selector.matchLabels of Deployment/shop/web)" in notes["scope"]
    assert notes["validate-scope"] == "kubectl get pods -n shop -l app=web"
    assert notes["rollback"] == f"kubectl delete tracingpoliciesnamespaced.cilium.io {pol['metadata']['name']} -n shop"
    assert "5.7" in notes["prerequisites"] and "OCI runtime hooks" in notes["prerequisites"]
    assert "arm64" in notes["prerequisites"] and "6.0" in notes["prerequisites"]
    assert notes["false-positive-risks"]
    text = tripwires.render_enforcement(plan)
    block = text.split(f"# Policy {pol['metadata']['name']} ")[1].split("apiVersion:")[0]
    for said in ("trigger:", "scope:", "action:", "kills the process:", "prevents the operation:", "prerequisites:"):
        assert said in block
    assert "false-positive risks:" in block and plan["inputDigest"] in block and __version__ in block


def test_every_generated_policy_holds_to_the_vendored_crd_schema_and_parses_back() -> None:
    plan = _plan()
    assert plan["policies"] and all(tripwires.validate_policy(p["policy"]) == [] for p in plan["policies"])
    loaded = list(yaml.safe_load_all(tripwires.render_enforcement(plan)))
    assert loaded == [p["policy"] for p in plan["policies"]]
    assert plan["applied"] is False and plan["engine"] == "tetragon"


@pytest.mark.parametrize(
    ("break_it", "said"),
    [
        (lambda p: p["spec"]["kprobes"][0]["selectors"][0].update(matchAction=[]), "Additional properties"),
        (lambda p: p["spec"].update(hostSelector={}), "Additional properties"),
        (lambda p: p.update(kind="TracingPolicy"), "node-wide"),
        (lambda p: p["spec"].update(podSelector={"matchLabels": {}}), "every pod in the namespace"),
        (lambda p: p["spec"]["kprobes"][0].pop("syscall"), "defaults it to true"),
        (lambda p: p["spec"].update(options=[{"name": "policy-mode", "value": "enforce"}]), "disable-kprobe-multi"),
        (lambda p: p["spec"]["kprobes"][0]["selectors"][0]["matchActions"][0].update(action="Kill"), "is not one of"),
        (lambda p: p["metadata"]["annotations"].pop("kube-noob.io/rollback"), "lacks kube-noob.io/rollback"),
        (lambda p: p["spec"].update(options=[{"name": "disable-kprobe-multi", "value": "1"}]), "policy-mode once"),
        (lambda p: p["spec"]["options"][1].update(value="kill"), "policy-mode once"),
        (lambda p: p["metadata"]["annotations"].update({"kube-noob.io/mode": "monitor"}), "disagree"),
        (lambda p: p["metadata"]["annotations"].update({"kube-noob.io/verdict": "undetermined"}), "contained"),
    ],
)
def test_the_validator_refuses_what_tetragon_or_the_api_server_would_not_take_as_written(
    break_it: Any, said: str
) -> None:
    pol = copy.deepcopy(_policy(_plan(mode="enforce"), "module-load"))
    break_it(pol)
    assert any(said in why for why in tripwires.validate_policy(pol))


def test_the_same_input_gives_the_same_bytes() -> None:
    assert tripwires.render_enforcement(_plan()) == tripwires.render_enforcement(_plan())
    assert json.dumps(_plan(), sort_keys=True) == json.dumps(_plan(), sort_keys=True)


def test_the_command_writes_the_policies_and_the_plan(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    m, p = _files(tmp_path)
    code, out, _ = _run(["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce"], capsys)
    assert code == 0 and out.startswith(tripwires._comment(tripwires.ENFORCE_HEADER))
    assert [d["kind"] for d in yaml.safe_load_all(out)] == ["TracingPolicyNamespaced"] * 4
    argv = ["--format", "json", "posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce"]
    code, out, _ = _run([*argv, "--enforce-template", "escape-writes"], capsys)
    plan = json.loads(out)
    assert code == 0 and plan["schema"] == tripwires.ENFORCE_SCHEMA and plan["templates"] == ["escape-writes"]
    assert {q["template"] for q in plan["policies"]} == {"escape-writes"}


# -- refusals ----------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("names", ["reverse-shell", "module-load,reverse-shell"])
def test_enforce_refuses_to_kill_on_a_reverse_shell_and_says_why(
    names: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m, p = _files(tmp_path)
    code, out, err = _run(
        ["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce", "--enforce-template", names], capsys
    )
    assert code == 2 and out == ""
    assert "reverse-shell" in err and "monitor only" in err and "false positive" in err
    assert "reverse-shell" not in tripwires.ELIGIBLE and "reverse-shell" not in tripwires.DEFAULT_TEMPLATES


@pytest.mark.parametrize(
    ("argv", "said"),
    [
        (["--enforce-template", "module-load"], "needs --enforce"),
        (["--enforce", "--enforce-template", "kill-everything"], "not a reviewed template"),
        (["--enforce", "--enforce-template", "module-load,"], "separated by commas"),
    ],
)
def test_conflicting_or_unknown_flags_are_refused(
    argv: list[str], said: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m, p = _files(tmp_path)
    code, out, err = _run(["posture", "tripwires", "-f", str(m), "--profile", str(p), *argv], capsys)
    assert code == 2 and out == "" and said in err


def _unlabelled_pod() -> Doc:
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "lone", "namespace": NS}}
    pod["spec"] = copy.deepcopy(_dep()["spec"]["template"]["spec"])
    return pod


def _twin() -> Doc:
    twin = _dep("web2")
    twin["spec"]["template"]["metadata"]["labels"] = {"app": "web"}
    twin["spec"]["selector"] = {"matchLabels": {"app": "web"}}
    return twin


def _expressions() -> Doc:
    dep = _dep()
    dep["spec"]["selector"]["matchExpressions"] = [{"key": "tier", "operator": "NotIn", "values": ["db"]}]
    return dep


@pytest.mark.parametrize(
    ("docs", "said"),
    [
        ([_unlabelled_pod(), *BASE], "no labels to select its pods by"),
        ([_dep(), _twin(), *BASE], "also selects the pods of Deployment/shop/web2"),
        ([_expressions(), *BASE], "matchExpressions"),
    ],
)
def test_a_workload_whose_scope_cannot_be_established_refuses_the_whole_run(
    docs: list[Doc], said: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m, p = _files(tmp_path, docs)
    code, out, err = _run(["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce"], capsys)
    assert code == 2 and out == "" and "nothing was written" in err and said in err
    assert _plan(docs)["refused"]


def test_nothing_to_generate_is_refused_not_an_empty_file(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = _run(
        ["posture", "tripwires", "-f", str(ROOT / "examples" / "insecure-deployment.yaml"), "--enforce"], capsys
    )
    assert code == 2 and out == ""
    assert "no reviewed workload got a policy" in err and "already not contained" in err


def test_a_workload_already_open_is_named_and_gets_no_policy(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    open_one = _dep("root", container={"securityContext": {"privileged": True}})
    docs = [_dep(), open_one, *BASE]
    plan = _plan(docs)
    assert {p["workload"] for p in plan["policies"]} == {"Deployment/shop/web"}
    assert [n["workload"] for n in plan["notGenerated"]] == ["Deployment/shop/root"]
    m, p = _files(tmp_path, docs)
    code, out, err = _run(["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce"], capsys)
    assert code == 0 and "# Not generated: Deployment/shop/root: already not contained" in out
    assert "1 workload(s) got no enforcement policy: Deployment/shop/root: already not contained" in err


def _with_template(monkeypatch: pytest.MonkeyPatch, probes: tuple[Doc, ...]) -> None:
    bad = tripwires.Template("module-load", "t", "a", "yes", "yes", ("f",), "s", probes=probes)
    monkeypatch.setitem(tripwires.TEMPLATES, "module-load", bad)


def _probe(call: str, actions: list[Doc], syscall: bool = False) -> Doc:
    return {"call": call, "syscall": syscall, "selectors": [{"matchActions": actions}]}


@pytest.mark.parametrize(
    ("probe", "said"),
    [
        (_probe("do_init_module", [{"action": "Override", "argError": -1}]), "neither a syscall nor a security_ hook"),
        (_probe("security_kernel_read_file", [{"action": "Override", "argError": 0}]), "argError 0"),
        (_probe("security_kernel_read_file", [{"action": "Sigkill"}]), "enforces without Override"),
    ],
)
def test_a_template_whose_override_would_not_hold_is_refused_never_downgraded(
    probe: Doc, said: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _with_template(monkeypatch, (probe,))
    with pytest.raises(ConfigError, match=said):
        tripwires.choose_templates("module-load")
    with pytest.raises(ConfigError, match=said):
        _plan(templates=("module-load",))
    m, p = _files(tmp_path)
    code, out, err = _run(["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce"], capsys)
    assert code == 2 and out == "" and said in err


def test_override_on_a_syscall_is_one_tetragon_takes() -> None:
    assert (
        tripwires.override_problem(_probe("sys_finit_module", [{"action": "Override", "argError": -1}], True)) is None
    )


# -- the canary, and nothing applied -----------------------------------------------------------------------------------


def _selects(policy: Doc, call: str, args: dict[int, Any]) -> bool:
    """Whether an event on ``call`` with these arguments meets a selector of this policy, by Tetragon's operators
    (selectors.md): every matchArgs entry of one selector must hold; Equal, Postfix, and Mask as `arg & value`."""
    for probe in policy["spec"]["kprobes"]:
        if probe["call"] != call:
            continue
        for sel in probe["selectors"]:
            ok = True
            for m in sel.get("matchArgs", []):
                arg = args.get(m["index"])
                if m["operator"] == "Equal":
                    ok = ok and str(arg) in m["values"]
                elif m["operator"] == "Postfix":
                    ok = ok and any(str(arg).endswith(v) for v in m["values"])
                elif m["operator"] == "Mask":
                    ok = ok and any(int(arg) & int(v) for v in m["values"])
                else:
                    raise AssertionError(f"operator {m['operator']} not modelled")
            if ok:
                return True
    return False


#: What the canary's `sh -c ': kube-noob-canary-NONCE'` does at the hooks these policies use: it opens its shell and
#: its libraries for reading (MAY_READ is 4), and the `:` builtin does nothing. It loads no module and writes no file.
CANARY_EVENTS = [
    ("security_file_permission", {0: path, 1: 4})
    for path in ("/bin/sh", "/etc/ld.so.cache", "/lib/x86_64-linux-gnu/libc.so.6", "/proc/sys/kernel/core_pattern")
]


def test_the_canary_keeps_working_with_enforce_and_no_policy_can_match_it(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plan = _plan(CANARY_DOCS, canary="auto")
    nonce = plan["canary"]["nonce"]
    assert {f["node"] for f in plan["canary"]["fire"]} == {"n1", "n2"}
    for fire in plan["canary"]["fire"]:
        assert fire["command"].endswith(f"-- sh -c ': kube-noob-canary-{nonce}'")
    policies = [p["policy"] for p in plan["policies"]]
    assert policies and not any(_selects(pol, call, args) for pol in policies for call, args in CANARY_EVENTS)
    # The positive control through the same evaluator: what the policies are for does match.
    escape, module = _policy(plan, "escape-writes"), _policy(plan, "module-load")
    assert _selects(escape, "security_file_permission", {0: "/proc/sys/kernel/core_pattern", 1: 2})
    assert _selects(escape, "security_file_permission", {0: "/sys/fs/cgroup/x/release_agent", 1: 2 | 8})
    assert _selects(module, "security_kernel_read_file", {0: "/tmp/rootkit.ko", 1: 2})
    assert not _selects(module, "security_kernel_read_file", {0: "/lib/firmware/x.bin", 1: 1})
    # Excluded by construction, not exempted: no selector names a binary, a command line or a PID a payload could copy.
    for pol in policies:
        for probe in pol["spec"]["kprobes"]:
            for sel in probe["selectors"]:
                assert set(sel) <= {"matchArgs", "matchActions"}
    m, p = _files(tmp_path, CANARY_DOCS)
    argv = ["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce", "--canary", "auto"]
    code, out, _ = _run(argv, capsys)
    assert code == 0 and f"Canary {nonce}" in out and f"kube-noob-canary-{nonce}'" in out


def test_a_pod_of_a_reviewed_controller_is_the_controllers_not_a_second_scope() -> None:
    plan = _plan(CANARY_DOCS)
    assert plan["refused"] == []
    assert {p["workload"] for p in plan["policies"]} == {"Deployment/shop/web", "Deployment/shop/db"}


def test_generation_opens_no_connection_and_runs_no_process(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(*_: Any, **__: Any) -> None:
        raise AssertionError("runtime enforcement policy generation tried to reach outside the process")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(subprocess, "run", refuse)
    m, p = _files(tmp_path, CANARY_DOCS)
    code, out, _ = _run(
        ["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce", "--canary", "auto"], capsys
    )
    assert code == 0 and '"kind": "TracingPolicyNamespaced"' in out


def test_there_is_no_apply_path() -> None:
    def sub(parser: argparse.ArgumentParser, name: str) -> argparse.ArgumentParser:
        (found,) = [
            a.choices[name] for a in parser._actions if isinstance(a, argparse._SubParsersAction) and name in a.choices
        ]
        return found

    posture = sub(build_parser(), "posture")
    common = {o for a in sub(posture, "controls")._actions for o in a.option_strings}  # flags every command has
    flags = {o for a in sub(posture, "tripwires")._actions for o in a.option_strings} - common
    assert {"--enforce", "--enforce-template"} <= flags
    assert not [f for f in flags if any(w in f for w in ("apply", "live", "context", "kubeconfig", "cluster"))]
    tree = ast.parse((ROOT / "src" / "kube_noob" / "containment" / "tripwires.py").read_text(encoding="utf-8"))
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | {
        n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)
    }
    reaching = ("subprocess", "socket", "httpx", "urllib", "http", "kube_noob.debug", "kube_noob.live")
    assert not [m for m in imported if m.split(".")[0] in reaching or m.startswith(reaching[-2:])]


# -- red team rt31 -----------------------------------------------------------------------------------------------------

#: Strings that would end a YAML comment or a scalar and start a document of their own.
HOSTILE = (
    "x\napiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: pwn}\n#",
    "x\rkind: TracingPolicy",
    "x kind: TracingPolicy",
    "x\x85kind: TracingPolicy",
    "x # kind: TracingPolicy",
    "x\n---\nkind: TracingPolicy",
)


def _hostile_in(where: str, text: str) -> list[Doc]:
    """A privileged (not contained) workload and a contained one, with ``text`` in one place that reaches output."""
    victim = _dep("x", container={"securityContext": {"privileged": True}})
    if where == "name":
        victim["metadata"]["name"] = text
    elif where == "namespace":
        victim["metadata"]["namespace"] = text
    elif where == "label-value":
        victim = _dep("x")
        victim["spec"]["selector"]["matchLabels"]["app"] = text
        victim["spec"]["template"]["metadata"]["labels"]["app"] = text
    elif where == "label-key":
        victim = _dep("x")
        victim["spec"]["selector"]["matchLabels"] = {text: "x"}
        victim["spec"]["template"]["metadata"]["labels"] = {text: "x"}
    elif where == "node":
        pod = copy.deepcopy(CANARY_DOCS[2])
        pod["spec"]["nodeName"] = text
        return [_dep(), _dep("db"), pod, *BASE]
    elif where == "container":
        pod = copy.deepcopy(CANARY_DOCS[2])
        pod["spec"]["containers"][0]["name"] = text
        return [_dep(), _dep("db"), pod, *BASE]
    return [_dep(), victim, *BASE]


@pytest.mark.parametrize("where", ["name", "namespace", "label-value", "label-key", "node", "container"])
@pytest.mark.parametrize("text", HOSTILE)
def test_no_string_in_the_input_puts_a_document_of_its_own_in_the_file(
    where: str, text: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m, p = _files(tmp_path, _hostile_in(where, text))
    code, out, _ = _run(
        ["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce", "--canary", "auto"], capsys
    )
    assert code in (0, 2)
    docs = [d for d in yaml.safe_load_all(out) if d is not None]
    assert all(d["kind"] == "TracingPolicyNamespaced" for d in docs)
    lines = [line.strip() for line in out.splitlines() if not line.startswith("#")]
    assert "kind: TracingPolicy" not in lines and "metadata: {name: pwn}" not in lines
    if code == 0:
        assert "pwn" not in out and all(tripwires.validate_policy(d) == [] for d in docs)


def test_a_workload_whose_name_is_not_plain_is_refused_before_its_verdict_is_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The rt31 H1 repro: a privileged workload, so not contained, whose name carries a TracingPolicy. It used to be
    written raw into the header's "Not generated" line and parse as a node-wide Sigkill on every exec."""
    m, p = _files(tmp_path, _hostile_in("name", HOSTILE[0]))
    code, out, err = _run(["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce"], capsys)
    assert code == 2 and out == ""
    assert "not a plain Kubernetes name" in err and "\nkind: TracingPolicy" not in err


def test_the_file_is_refused_unless_it_parses_to_exactly_the_generated_policies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plan = _plan()
    plan["notGenerated"] = [{"workload": "Deployment/shop/x", "reason": "x\nkind: TracingPolicy\nmetadata: {name: a}"}]
    assert "TracingPolicy" in tripwires.render_enforcement(plan)  # quoted as comment lines, and the guard holds
    monkeypatch.setattr(tripwires, "_comment", lambda text: f"# {text}\n")  # a future text path that forgets
    with pytest.raises(KubeNoobError, match="the enforcement file does not"):
        tripwires.render_enforcement(plan)


def test_module_load_states_its_kernel_and_claims_nothing_before_5_10() -> None:
    notes = _policy(_plan(mode="enforce"), "module-load")["metadata"]["annotations"]
    assert "Linux 5.10 or later" in notes["kube-noob.io/prerequisites"]
    assert (
        "RHEL 8" in notes["kube-noob.io/prerequisites"]
        and "FIRMWARE_PREALLOC_BUFFER" in notes["kube-noob.io/prerequisites"]
    )
    assert notes["kube-noob.io/prevents-operation"].endswith("on Linux 5.10 or later only")
    escape = _policy(_plan(mode="enforce"), "escape-writes")["metadata"]["annotations"]
    assert "5.10" not in escape["kube-noob.io/prerequisites"]


def test_a_module_the_kernel_requests_is_its_own_template_generated_only_when_named() -> None:
    assert "module-autoload" in tripwires.ELIGIBLE and "module-autoload" not in tripwires.DEFAULT_TEMPLATES
    assert {p["template"] for p in _plan()["policies"]} == {"module-load", "escape-writes"}
    pol = _policy(
        _plan([_dep(), _namespace(), *BASE], templates=("module-autoload",), mode="enforce"), "module-autoload"
    )
    (probe,) = pol["spec"]["kprobes"]
    assert probe["call"] == "security_kernel_module_request"
    assert [a for s in probe["selectors"] for a in s["matchActions"]] == [{"action": "Override", "argError": -1}]
    risks = pol["metadata"]["annotations"]["kube-noob.io/false-positive-risks"]
    assert risks.startswith("LOUD") and "EAFNOSUPPORT" in risks and "not as EPERM" in risks


def _namespace(labels: Doc | None = None, annotations: Doc | None = None) -> Doc:
    meta: Doc = {"name": NS, "labels": labels or {}, "annotations": annotations or {}}
    return {"apiVersion": "v1", "kind": "Namespace", "metadata": meta}


def _annotated(annotations: Doc | None = None, labels: Doc | None = None, **spec: Any) -> Doc:
    dep = _dep(spec=spec or None)
    dep["spec"]["template"]["metadata"].setdefault("annotations", {}).update(annotations or {})
    dep["spec"]["template"]["metadata"]["labels"].update(labels or {})
    return dep


@pytest.mark.parametrize(
    ("docs", "said"),
    [
        ([_dep("api"), _annotated({"linkerd.io/inject": "enabled"})], "linkerd.io/inject"),
        ([_dep("api"), _annotated(labels={"sidecar.istio.io/inject": "true"})], "sidecar.istio.io/inject"),
        ([_dep("api"), _annotated(labels={"istio.io/rev": "canary"})], "istio.io/rev"),
        ([_dep("api"), _annotated({"consul.hashicorp.com/connect-inject": "true"})], "consul.hashicorp.com"),
        ([_dep("api"), _annotated(hostUsers=False)], "hostUsers: false"),
        ([_dep("api"), _annotated(initContainers=[{"name": "istio-init", "image": "x"}])], "istio-init"),
    ],
)
def test_a_pod_that_gets_containers_nobody_reviewed_gets_no_policy_and_is_listed(
    docs: list[Doc], said: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plan = _plan([*docs, *BASE])
    assert {p["workload"] for p in plan["policies"]} == {"Deployment/shop/api"}
    (skipped,) = plan["notGenerated"]
    assert skipped["workload"] == "Deployment/shop/web" and said in skipped["reason"]
    m, p = _files(tmp_path, [*docs, *BASE])
    code, out, err = _run(["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce"], capsys)
    assert code == 0 and said in err and "# Not generated: Deployment/shop/web: " in out


@pytest.mark.parametrize(
    ("ns", "said"),
    [
        (_namespace({"istio-injection": "enabled"}), "istio-injection"),
        (_namespace({"istio.io/rev": "canary"}), "istio.io/rev"),
        (_namespace({"kuma.io/sidecar-injection": "enabled"}), "kuma.io/sidecar-injection"),
        (_namespace(annotations={"linkerd.io/inject": "enabled"}), "linkerd.io/inject"),
    ],
)
def test_a_namespace_a_mesh_injects_into_gets_no_policy_and_nothing_left_is_refused(
    ns: Doc, said: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plan = _plan([_dep(), _dep("api"), ns, *BASE])
    assert plan["policies"] == [] and len(plan["notGenerated"]) == 2
    assert all(said in n["reason"] for n in plan["notGenerated"])
    m, p = _files(tmp_path, [_dep(), _dep("api"), ns, *BASE])
    code, out, err = _run(["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce"], capsys)
    assert code == 2 and out == "" and "no reviewed workload got a policy" in err and said in err


def test_a_mesh_turned_off_by_its_own_marker_is_no_mesh() -> None:
    plan = _plan([_annotated({"linkerd.io/inject": "disabled", "sidecar.istio.io/inject": "false"}), *BASE])
    assert plan["notGenerated"] == [] and plan["policies"]


def test_an_undetermined_workload_gets_no_policy_and_says_why(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    m, _ = _files(tmp_path)
    code, out, err = _run(["posture", "tripwires", "-f", str(m), "--enforce"], capsys)  # no profile: undetermined
    assert code == 2 and out == "" and "its verdict is undetermined, not contained" in err
    real = tripwires.assess.assess_documents

    def one_undetermined(*a: Any, **kw: Any) -> Doc:
        report = real(*a, **kw)
        for w in report["workloads"]:
            if w["workload"] == "Deployment/shop/api":
                w["verdict"] = "undetermined"
        return dict(report)

    monkeypatch.setattr(tripwires.assess, "assess_documents", one_undetermined)
    plan = _plan()
    assert {p["workload"] for p in plan["policies"]} == {"Deployment/shop/web"}
    assert plan["notGenerated"][0]["workload"] == "Deployment/shop/api" and plan["refused"] == []
    assert all(p["policy"]["metadata"]["annotations"]["kube-noob.io/verdict"] == "contained" for p in plan["policies"])


def test_monitor_is_the_default_mode_and_enforce_must_be_asked_for(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m, p = _files(tmp_path)
    base = ["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce"]
    code, out, err = _run(base, capsys)
    modes = {o["value"] for d in yaml.safe_load_all(out) for o in d["spec"]["options"] if o["name"] == "policy-mode"}
    assert code == 0 and modes == {"monitor"} and "# Mode: policy-mode monitor" in out
    assert "re-run with --enforce-mode enforce" in out and "policy-mode monitor" in err
    code, out, _ = _run([*base, "--enforce-mode", "enforce"], capsys)
    modes = {o["value"] for d in yaml.safe_load_all(out) for o in d["spec"]["options"] if o["name"] == "policy-mode"}
    assert code == 0 and modes == {"enforce"} and "# Mode: policy-mode enforce" in out
    code, out, err = _run(["posture", "tripwires", "-f", str(m), "--enforce-mode", "enforce"], capsys)
    assert code == 2 and out == "" and "--enforce-mode needs --enforce" in err


def _no_namespace() -> Doc:
    dep = _dep()
    del dep["metadata"]["namespace"]
    return dep


def _bool_label() -> Doc:
    dep = _dep()
    dep["spec"]["selector"]["matchLabels"]["canary"] = True
    dep["spec"]["template"]["metadata"]["labels"]["canary"] = True
    return dep


def _selector(value: Any) -> Doc:
    dep = _dep()
    if value is None:
        del dep["spec"]["selector"]
    else:
        dep["spec"]["selector"] = value
    return dep


@pytest.mark.parametrize(
    ("docs", "said"),
    [
        ([_no_namespace()], "namespace is not stated"),
        ([_bool_label()], "value that is not a string"),
        ([_selector({})], "scoped only by its own selector"),
        ([_selector(None)], "scoped only by its own selector"),
        ([_dep("job", kind="Job")], "scoped only by its own selector"),
        ([_dep("cron", kind="CronJob")], "scoped only by its own selector"),
    ],
)
def test_a_scope_kube_noob_would_have_to_guess_is_refused(
    docs: list[Doc], said: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    m, p = _files(tmp_path, [*docs, *BASE])
    code, out, err = _run(["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce"], capsys)
    assert code == 2 and out == "" and said in err


def test_more_policies_on_one_kernel_function_than_the_limit_are_refused() -> None:
    many = [_dep(f"w{i}") for i in range(tripwires.MAX_PER_HOOK + 1)]
    with pytest.raises(ConfigError, match=f"{tripwires.MAX_PER_HOOK + 1} policies on security_file_permission"):
        _plan([*many, *BASE], templates=("escape-writes",))
    plan = _plan([*many[: tripwires.MAX_PER_HOOK], *BASE], templates=("escape-writes",))
    assert plan["policiesPerHook"] == {"security_file_permission": tripwires.MAX_PER_HOOK}


def test_the_order_of_the_input_documents_does_not_change_the_bytes() -> None:
    docs = [_dep(), _dep("api"), *BASE]
    assert tripwires.render_enforcement(_plan(docs)) == tripwires.render_enforcement(_plan(list(reversed(docs))))


# -- red team rt33 -----------------------------------------------------------------------------------------------------

#: rt33's scalars: each is a string in the input, and a bool, a number or null to a YAML 1.1 loader when unquoted.
YAML11_SCALARS = {
    "y": "bool",
    "n": "bool",
    "N": "bool",
    "yes": "bool",
    "no": "bool",
    "on": "bool",
    "off": "bool",
    "true": "bool",
    "0o17": "int",
    "0x1F": "int",
    "0B1": "int",
    "1e3": "float",
    "1E3": "float",
    "1e-3": "float",
    "~": "null",
    "null": "null",
}


@pytest.mark.parametrize(("scalar", "kind"), sorted(YAML11_SCALARS.items()))
def test_the_yaml_1_1_resolver_types_what_go_yaml_would(scalar: str, kind: str) -> None:
    assert tripwires.yaml11_type(scalar) == kind
    assert tripwires.yaml11_type("web") == tripwires.yaml11_type("v1") == "str"
    assert tripwires.yaml11_type("-1") == "int" and tripwires.yaml11_type("false") == "bool"


def _with(where: str, scalar: str) -> list[Doc]:
    dep = _dep()
    if where == "namespace":
        dep["metadata"]["namespace"] = scalar
        return [dep, _np(ns=scalar), _sa(ns=scalar), *BASE[2:]]
    labels = {"app": "web", scalar: "x"} if where == "label-key" else {"app": "web", "k": scalar}
    dep["spec"]["selector"]["matchLabels"] = dict(labels)
    dep["spec"]["template"]["metadata"]["labels"] = dict(labels)
    return [dep, *BASE]


@pytest.mark.parametrize("where", ["label-key", "label-value", "namespace"])
@pytest.mark.parametrize("scalar", sorted(YAML11_SCALARS))
def test_every_string_in_a_policy_is_quoted_and_loads_as_the_string_it_was(where: str, scalar: str) -> None:
    plan = _plan(_with(where, scalar), mode="enforce")
    if plan["refused"]:
        assert not plan["policies"]  # not a plain name or label: never written at all
        return
    assert plan["policies"] and plan["notGenerated"] == []
    text = tripwires.render_enforcement(plan)
    for pol in (p["policy"] for p in plan["policies"]):
        if where == "namespace":
            assert pol["metadata"]["namespace"] == scalar
        elif where == "label-key":
            assert pol["spec"]["podSelector"]["matchLabels"][scalar] == "x"
        else:
            assert pol["spec"]["podSelector"]["matchLabels"]["k"] == scalar
    assert f'"{scalar}"' in text
    body = [line for line in text.splitlines() if line and not line.startswith(("#", "---"))]
    for line in body:
        key = line.strip().removeprefix("- ").split(": ", 1)[0]
        assert key.startswith('"') or key.lstrip("-").isdigit() or key in ("true", "false"), line
    for node in yaml.compose_all(text):
        if node is not None:
            _assert_no_plain_string(node)


def _assert_no_plain_string(node: Any) -> None:
    if isinstance(node, yaml.MappingNode):
        for k, v in node.value:
            assert k.style == '"', k.value
            _assert_no_plain_string(v)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            _assert_no_plain_string(item)
    elif node.style is None:
        assert tripwires.yaml11_type(node.value) in ("int", "bool"), node.value


def test_a_plain_scalar_a_yaml_1_1_loader_would_retype_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    from kube_noob.yamlio import TerminalSafeDumper

    plan = _plan(_with("label-value", "y"), mode="enforce")
    assert plan["policies"]
    monkeypatch.setattr(tripwires, "_PolicyDumper", TerminalSafeDumper)  # PyYAML writes `y` plain: a 1.2 string
    with pytest.raises(KubeNoobError, match=r"would not load as written under YAML 1\.1"):
        tripwires.render_enforcement(plan)


def _actions(plan: Doc) -> set[str]:
    return {
        a["action"]
        for p in plan["policies"]
        for probe in p["policy"]["spec"]["kprobes"]
        for sel in probe.get("selectors", [])
        for a in sel.get("matchActions", [])
    }


def test_a_monitor_file_carries_no_enforcement_action_so_no_tetragon_version_can_run_one() -> None:
    every = ("module-load", "escape-writes", "module-autoload")
    docs = [_dep(), _dep("api"), _namespace(), *BASE]
    monitor, enforce = _plan(docs, templates=every), _plan(docs, templates=every, mode="enforce")
    assert _actions(monitor) == set() and _actions(enforce) == {"Override", "Sigkill"}
    for p in monitor["policies"]:
        spec = json.dumps(p["policy"]["spec"])
        assert "Sigkill" not in spec and "Override" not in spec and "matchActions" not in spec
        assert {"name": "policy-mode", "value": "monitor"} in p["policy"]["spec"]["options"]
        assert tripwires.validate_policy(p["policy"]) == []
    autoload = _policy(monitor, "module-autoload")
    assert "selectors" not in autoload["spec"]["kprobes"][0]  # every call of the hook is posted
    escape = _policy(monitor, "escape-writes")["spec"]["kprobes"][0]["selectors"][0]
    assert escape["matchArgs"][1]["values"] == ["2"]  # still only the writes it would act on
    bad = copy.deepcopy(_policy(monitor, "module-load"))
    bad["spec"]["kprobes"][0]["selectors"][0]["matchActions"] = [{"action": "Sigkill"}]
    assert any("a monitor policy carries Sigkill" in why for why in tripwires.validate_policy(bad))
    text = tripwires.render_enforcement(monitor)
    assert "tetra tracingpolicy list" in text and "tetra tp set-mode" in text


def test_module_autoload_needs_the_namespace_object_to_rule_out_a_mesh(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    every = ("module-load", "module-autoload")
    plan = _plan([_dep(), *BASE], templates=every)
    assert {p["template"] for p in plan["policies"]} == {"module-load"}
    assert plan["notGenerated"] == [
        {
            "workload": "Deployment/shop/web",
            "template": "module-autoload",
            "reason": "its Namespace object is not in the input, so mesh injection cannot be ruled out",
        }
    ]
    assert {p["template"] for p in _plan([_dep(), _namespace(), *BASE], templates=every)["policies"]} == set(every)
    m, p = _files(tmp_path, [_dep(), *BASE])
    argv = [
        "posture",
        "tripwires",
        "-f",
        str(m),
        "--profile",
        str(p),
        "--enforce",
        "--enforce-template",
        ",".join(every),
    ]
    code, out, err = _run(argv, capsys)
    assert code == 0 and "# Not generated: Deployment/shop/web (module-autoload): its Namespace object" in out
    assert "mesh injection cannot be ruled out" in err


def test_the_file_says_its_scope_was_checked_against_the_input_only_and_what_a_hook_costs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    plan = _plan(mode="enforce")
    for p in plan["policies"]:
        assert "checked against the objects given only" in p["policy"]["metadata"]["annotations"]["kube-noob.io/scope"]
    escape = _policy(plan, "escape-writes")["metadata"]["annotations"]
    assert "every read and write by every process on the node" in escape["kube-noob.io/node-cost"]
    assert "kube-noob.io/node-cost" not in _policy(plan, "module-load")["metadata"]["annotations"]
    text = tripwires.render_enforcement(plan)
    assert "Scope was checked against the objects given only" in text and "every read and write" in text
    m, p = _files(tmp_path)
    code, _, err = _run(
        ["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce", "--enforce-mode", "enforce"], capsys
    )
    assert code == 0 and "checked against the objects given only" in err and "tetra tracingpolicy list" in err
