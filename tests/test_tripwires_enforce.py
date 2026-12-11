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
from kube_noob.errors import ConfigError
from tests.test_containment_canary import DOCS as CANARY_DOCS
from tests.test_containment_sideways import ALL, BASE, NS, _dep

Doc = dict[str, Any]
ROOT = Path(__file__).resolve().parent.parent


def _plan(docs: list[Doc] | None = None, templates: tuple[str, ...] = tripwires.ELIGIBLE, **kw: Any) -> Doc:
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
#: A deliberate change to the Falco rules updates these; --enforce must never be the reason they change.
BEFORE = {
    "sideways-text": ("d7e0218c389d3342cc742e3ac2b5ae6ac3f40b9fad79aa23a256d86586a5632f", 8819),
    "sideways-json": ("6fe8a93a51ed83e0fcf8f34b1da5aac47367f0b41a0d451bdc098264228c0d0c", 8595),
    "sideways-canary": ("c97b5dc3ae6d16d9cc8805ee410781177012a9ba116c48e28b4fe76ad0d2aa02", 10434),
    "insecure-text": ("bc24068358bf8f7b846cf74e42ed243176cbc02f8ed48572e6836aa404d32fcf", 628),
    "netpol-shop-text": ("5eedd9a588303dba987bda7535a5e62a7dbe525daf622dacce7f0e2c5dcc1e67", 7607),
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


def test_the_module_load_policy_overrides_and_kills_an_explicit_load_and_only_fails_a_requested_one() -> None:
    pol = _policy(_plan(), "module-load")
    assert (pol["apiVersion"], pol["kind"]) == ("cilium.io/v1alpha1", "TracingPolicyNamespaced")
    assert pol["metadata"]["namespace"] == NS
    assert pol["spec"]["podSelector"] == {"matchLabels": {"app": "web"}}
    assert "hostSelector" not in pol["spec"] and "nodeSelector" not in pol["spec"]
    probes = {k["call"]: k for k in pol["spec"]["kprobes"]}
    assert set(probes) == {"security_kernel_read_file", "security_kernel_load_data", "security_kernel_module_request"}
    assert all(k["syscall"] is False for k in probes.values())

    def actions(call: str) -> list[Doc]:
        return [a for s in probes[call]["selectors"] for a in s["matchActions"]]

    for call in ("security_kernel_read_file", "security_kernel_load_data"):
        assert actions(call) == [{"action": "Override", "argError": -1}, {"action": "Sigkill"}]
        (sel,) = probes[call]["selectors"]
        assert sel["matchArgs"][0]["operator"] == "Equal" and sel["matchArgs"][0]["values"] == ["2"]
    assert actions("security_kernel_module_request") == [{"action": "Override", "argError": -1}]


def test_the_escape_writes_policy_overrides_and_kills_a_write_to_an_escape_hatch() -> None:
    pol = _policy(_plan(), "escape-writes")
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

    plan = _plan()
    pol = _policy(plan, template)
    notes = {k.removeprefix("kube-noob.io/"): v for k, v in pol["metadata"]["annotations"].items()}
    assert set(tripwires._REQUIRED_ANNOTATIONS) <= set(notes)
    assert notes["generated-by"].startswith(f"kube-noob {__version__} ")
    assert notes["input-digest"] == f"sha256:{plan['inputDigest']}"
    assert notes["kills-process"].startswith("yes") and notes["prevents-operation"].startswith("yes")
    assert "Sigkill" in notes["action"] and "Override" in notes["action"]
    assert "namespace shop" in notes["scope"] and "app=web" in notes["scope"]
    assert notes["validate-scope"] == "kubectl get pods -n shop -l app=web"
    assert notes["rollback"] == f"kubectl delete tracingpoliciesnamespaced.cilium.io {pol['metadata']['name']} -n shop"
    assert "5.7" in notes["prerequisites"] and "OCI runtime hooks" in notes["prerequisites"]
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
    ],
)
def test_the_validator_refuses_what_tetragon_or_the_api_server_would_not_take_as_written(
    break_it: Any, said: str
) -> None:
    pol = copy.deepcopy(_policy(_plan(), "module-load"))
    break_it(pol)
    assert any(said in why for why in tripwires.validate_policy(pol))


def test_the_same_input_gives_the_same_bytes() -> None:
    assert tripwires.render_enforcement(_plan()) == tripwires.render_enforcement(_plan())
    assert json.dumps(_plan(), sort_keys=True) == json.dumps(_plan(), sort_keys=True)


def test_the_command_writes_the_policies_and_the_plan(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    m, p = _files(tmp_path)
    code, out, _ = _run(["posture", "tripwires", "-f", str(m), "--profile", str(p), "--enforce"], capsys)
    assert code == 0 and out.startswith(tripwires.ENFORCE_HEADER)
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
    assert "reverse-shell" not in tripwires.ELIGIBLE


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
    assert "1 workload(s) got no enforcement policy" in err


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
    assert code == 0 and "kind: TracingPolicyNamespaced" in out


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
