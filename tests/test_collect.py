"""`kube-noob collect` (G514): the read-only commands that write what `posture contain` reads.

The script is printed, never run by kube-noob, so what holds it up is checked here: every command in it only reads
(a verb allowlist, checked on the text and again on what stub tools were actually asked to do), every kind the
containment readers consume has a step or a reason, the contain command it prints parses with the real parser and
reads what the script wrote, and the text view and the JSON are one plan.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest

from kube_noob import collect
from kube_noob.cli import build_parser, main

ROOT = Path(__file__).resolve().parent.parent
SH = shutil.which("sh") or "/bin/sh"

#: Every value each platform needs, so each platform's plan can be built.
ARGS: dict[str, dict[str, str]] = {
    "kubernetes": {},
    "openshift": {},
    "eks": {"cluster": "prod"},
    "aks": {"cluster": "prod", "workspace": "0b5a5d3e-1234-4cde-8f00-aabbccddeeff"},
    "gke": {"cluster": "prod", "project": "my-proj-1"},
}
CLI_FLAGS = {"cluster": "--cluster-name", "workspace": "--workspace", "project": "--project"}
#: The tools that reach a cluster or a cloud. Anything else the script runs is a local tool in LOCAL.
REMOTE = {"kubectl", "oc", "aws", "az", "gcloud", "hubble"}
LOCAL = {"set", "mkdir", "date", "grep", "mv", "echo", "jq", "[", "keep", "true", "return"}
#: Each remote tool's verb: how many words after the tool name the verb takes.
VERB_WORDS = {"kubectl": 1, "oc": 1, "hubble": 1, "aws": 2, "az": 3, "gcloud": 2}
READ_ONLY = {
    "kubectl get",
    "kubectl logs",
    "kubectl api-resources",
    "oc get",
    "oc logs",
    "oc api-resources",
    "oc adm node-logs",
    "hubble observe",
    "aws logs filter-log-events",
    "aws cloudtrail lookup-events",
    "aws eks describe-cluster",
    "az monitor log-analytics query",
    "gcloud logging read",
}
_STARTS = {";", "&&", "||", "|", "(", "{", "then", "do", "else", "if", "!"}
_KEYWORDS = {"if", "then", "fi", "do", "done", "else", "{", "}"}


def _plans() -> list[dict[str, Any]]:
    out = []
    for platform, extra in ARGS.items():
        out.append(collect.plan(platform, **extra))  # type: ignore[arg-type]
        out.append(collect.plan(platform, namespaces=["shop", "ops"], since="7d", out="/tmp/x", **extra))  # type: ignore[arg-type]
    return out


def commands_of(line: str) -> list[list[str]]:
    """Each simple command a line of the script runs, as its words: after a `;`, a pipe, `&&`, `||`, `$(`, `if`,
    `then`, `do` or `{`. A `for` header's words are not commands; its `$(...)` is."""
    lex = shlex.shlex(line, posix=True, punctuation_chars=";&|(){}")
    lex.whitespace_split = True
    tokens = list(lex)
    out: list[list[str]] = []
    cur: list[str] | None = []
    skip_redirect = False
    in_for = False
    for t in tokens:
        if skip_redirect:
            skip_redirect = False
            continue
        if t in {">", ">>", "<", ">&", "2>"}:
            skip_redirect = True
            continue
        word = t[:-1] if t.endswith("$") and len(t) > 1 else t  # `NOW=$` before `(`: the assignment's word
        t = word  # noqa: PLW2901
        if t in _STARTS or t in {")", "}", "fi", "done"}:
            if cur:
                out.append(cur)
            cur = []
            if t == "do":
                in_for = False
            continue
        if t == "for":
            in_for = True
            cur = None
            continue
        if in_for and cur is None:
            continue
        if cur is None:
            cur = []
        if not cur and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            continue  # an assignment before the command
        if t in {"$", "2"} and not cur:
            continue
        cur.append(t)
    if cur:
        out.append(cur)
    return [c for c in out if c and c[0] not in _KEYWORDS and not c[0].startswith("$")]


def _verb(words: list[str]) -> str:
    tool = words[0]
    plain = [w for w in words[1:] if not w.startswith("-")]
    return " ".join([tool, *plain[: VERB_WORDS[tool] + (plain[:1] == ["adm"])]])


def verbs_of(script: list[str]) -> tuple[set[str], set[str]]:
    """(the remote `tool verb`s, the local programs) the script runs."""
    remote: set[str] = set()
    local: set[str] = set()
    for line in script:
        text = line.split("{", 1)[1].rsplit("}", 1)[0] if line.startswith("keep() {") else line
        for words in commands_of(text):
            tool = words[0]
            if tool in REMOTE:
                remote.add(_verb(words))
            else:
                local.add(tool)
    return remote, local


# ------------------------------------------------------------------------------------------------ read-only guard


def test_the_verb_check_sees_a_write_hidden_in_any_position() -> None:
    """The negative control for the guard below: a write anywhere on a line is seen, so a pass is a real one."""
    for line in [
        "kubectl delete pod x",
        'kubectl get pods -o yaml > "$OUT/x.yaml" && kubectl apply -f y',
        "if true; then oc adm drain node-1; fi",
        "aws logs delete-log-group --log-group-name x | jq -c .",
        'for r in $(kubectl patch x); do kubectl get "$r"; done',
        "X=$(az monitor log-analytics workspace delete -n x)",
    ]:
        remote, _ = verbs_of([line])
        assert remote - READ_ONLY, line


@pytest.mark.parametrize("pl", _plans(), ids=lambda p: f"{p['platform']}-{len(p['namespaces'])}")
def test_every_command_the_script_runs_only_reads(pl: dict[str, Any]) -> None:
    remote, local = verbs_of(pl["script"])
    assert remote <= READ_ONLY, sorted(remote - READ_ONLY)
    assert local <= LOCAL, sorted(local - LOCAL)
    assert remote, "the parse found no remote command at all"
    # A step's own command and verb: what the JSON says a step does is what it does.
    for s in pl["steps"]:
        if s["command"]:
            r, _ = verbs_of([s["command"]])
            assert r <= READ_ONLY and r == {s["verb"]}, (s["command"], r)
    assert set(collect.VERBS) == READ_ONLY


def test_every_printed_step_command_is_in_the_script_or_named_as_not_in_it() -> None:
    for pl in _plans():
        text = "\n".join(pl["script"])
        for s in pl["steps"]:
            if s["inScript"]:
                assert s["command"] in text, s
            else:
                assert s["required"] is False and s["note"], s


# ------------------------------------------------------------------------------------------------ coverage


def _reader_kinds() -> set[str]:
    """Every kind a containment reader names: the inventory's, and each literal a containment module compares a
    kind with."""
    from kube_noob import attack_paths as ap
    from kube_noob.containment import admission, network

    kinds = set(ap.KINDS) | set(ap.WORKLOAD_KINDS) | set(network._ADMIN_KINDS) | set(admission._MUTATING_KINDS)
    literal = re.compile(r'"([A-Z][A-Za-z]+)"')
    for f in sorted((ROOT / "src" / "kube_noob" / "containment").glob("*.py")):
        for line in f.read_text(encoding="utf-8").splitlines():
            if "kind" in line and re.search(r"==|!=|\bin\b", line):
                kinds |= set(literal.findall(line))
    # Not kinds: seccomp profile types and a substring the admission reader looks for in a kind's name.
    return kinds - {"Localhost", "RuntimeDefault", "Unconfined", "Validating"}


def test_every_kind_a_containment_reader_names_is_collected_or_has_a_reason() -> None:
    kinds = _reader_kinds()
    assert {"Pod", "Node", "NetworkPolicy", "MutatingWebhookConfiguration", "PersistentVolume"} <= kinds
    collected = {m.kind for m in collect.MANIFESTS}
    missing = kinds - collected - set(collect.NOT_COLLECTED_KINDS)
    assert not missing, f"collect these in collect.MANIFESTS or say why in NOT_COLLECTED_KINDS: {sorted(missing)}"


@pytest.mark.parametrize("platform", collect.PLATFORMS)
def test_every_evidence_kind_has_a_step_or_a_stated_reason_on_every_platform(platform: str) -> None:
    from kube_noob.containment.evidence import KINDS

    pl = collect.plan(platform, **ARGS[platform])  # type: ignore[arg-type]
    for kind in KINDS:
        steps = [s for s in pl["steps"] if s["kind"] == kind]
        reasons = [g for g in pl["notCollected"] if g["kind"] == kind]
        assert steps or reasons, (platform, kind)
        assert all(g["reason"] for g in reasons)
    # Pods are exported with their status on every platform: kubectl get -o yaml carries it, and nothing strips it.
    pods = [s for s in pl["steps"] if s.get("holds") == "Pod"]
    assert pods and all(s["required"] and "-o yaml" in s["command"] for s in pods)


def test_an_audit_log_that_is_not_read_yet_is_never_put_in_evidence() -> None:
    """GKE's Cloud Audit Logs have no reader: written into evidence/ they would be a file no reader reads, and every
    report undetermined. The step is shown, not run, and the contain command does not count on a log."""
    pl = collect.plan("gke", **ARGS["gke"])  # type: ignore[arg-type]
    (gke,) = [s for s in pl["steps"] if s["kind"] == "audit-log"]
    assert gke["inScript"] is False and "not read yet" in gke["note"]
    assert "cloudaudit" not in "\n".join(pl["script"])
    assert "--collected-at" not in pl["contain"]


def test_the_secrets_step_writes_no_secret_data() -> None:
    pl = collect.plan("kubernetes")
    (s,) = [s for s in pl["steps"] if s.get("holds") == "Secret"]
    assert (
        "go-template=" in s["command"] and "--field-selector type=kubernetes.io/service-account-token" in s["command"]
    )
    assert ".data" not in s["command"] and "-o yaml" not in s["command"] and "-o json" not in s["command"]


# ------------------------------------------------------------------------------------------------ shape


@pytest.mark.parametrize("pl", _plans(), ids=lambda p: f"{p['platform']}-{len(p['namespaces'])}")
def test_the_script_is_posix_sh_with_no_comment_line(pl: dict[str, Any], tmp_path: Path) -> None:
    for line in pl["script"]:
        assert not line.lstrip().startswith("#"), line
        assert " #" not in line and "\t#" not in line, line
    shell = shutil.which("dash") or shutil.which("sh")
    assert shell
    f = tmp_path / "collect.sh"
    f.write_text("\n".join(pl["script"]) + "\n", encoding="utf-8")
    done = subprocess.run([shell, "-n", str(f)], capture_output=True, text=True, check=False)
    assert done.returncode == 0, done.stderr
    assert pl["script"][0] == "set -eu"


def _expanded(command: str, cwd: Path) -> list[str]:
    """The contain command's words after the shell has expanded them, as the operator's shell would."""
    done = subprocess.run(
        [SH, "-c", "printf '%s\\0' " + command.removeprefix("kube-noob ")],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return done.stdout.split("\0")[:-1]


@pytest.mark.parametrize("pl", _plans(), ids=lambda p: f"{p['platform']}-{len(p['namespaces'])}")
def test_the_printed_contain_command_parses_with_the_real_parser(pl: dict[str, Any], tmp_path: Path) -> None:
    out = Path(pl["out"]) if pl["out"].startswith("/") else tmp_path / pl["out"]
    if not pl["out"].startswith("/"):
        out.mkdir(parents=True)
        (out / "collected-at").write_text("2026-12-11T10:00:00Z\n", encoding="utf-8")
        (out / "oidc-issuer").write_text("https://oidc.eks.us-east-1.amazonaws.com/id/ABCDEF0123456789\n")
    words = shlex.split(pl["contain"])
    assert words[:3] == ["kube-noob", "posture", "contain"]
    a = build_parser().parse_args(words[1:])
    assert a.cmd == "posture" and a.posture_cmd == "contain"
    assert a.evidence and a.file
    if pl["out"].startswith("/"):
        return
    a = build_parser().parse_args(_expanded(pl["contain"], tmp_path))
    if a.collected_at is not None:
        assert a.collected_at == "2026-12-11T10:00:00Z"
    if pl["platform"] == "eks":
        assert a.cloud_cluster == ["prod", "https://oidc.eks.us-east-1.amazonaws.com/id/ABCDEF0123456789"]


def test_the_json_is_the_text_plan_and_both_are_deterministic(capsys: pytest.CaptureFixture[str]) -> None:
    for platform, extra in ARGS.items():
        argv = ["collect", "--platform", platform, *[x for k, v in extra.items() for x in (CLI_FLAGS[k], v)]]
        assert main(["--format", "json", *argv]) == 0
        first = capsys.readouterr().out
        assert main(["--format", "json", *argv]) == 0
        assert capsys.readouterr().out == first
        data = json.loads(first)
        assert data == json.loads(json.dumps(collect.plan(platform, **extra)))  # type: ignore[arg-type]
        assert main(argv) == 0
        text = capsys.readouterr().out
        assert text == collect.render_text(data)
        between = text.split(collect.RULER + "\n")[1]
        assert between.rstrip("\n").split("\n") == data["script"]
        assert data["contain"] in text and data["run"] in text
        for g in data["notCollected"]:
            assert g["reason"] in text
        for s in data["steps"]:
            if s["kind"] not in {"manifests", "context"}:
                assert s["note"] in text


@pytest.mark.parametrize(
    "argv",
    [
        ["--platform", "kubernetes", "--namespace", "shop;rm -rf /"],
        ["--platform", "kubernetes", "--namespace", "Shop"],
        ["--platform", "kubernetes", "--out", "x'y"],
        ["--platform", "kubernetes", "--out", "$(id)"],
        ["--platform", "kubernetes", "--out", "../up"],
        ["--platform", "kubernetes", "--since", "1y"],
        ["--platform", "kubernetes", "--since", "91d"],
        ["--platform", "eks"],
        ["--platform", "eks", "--cluster-name", "prod'; aws iam delete-user x"],
        ["--platform", "aks", "--cluster-name", "prod", "--workspace", "not-a-guid"],
        ["--platform", "gke", "--cluster-name", "prod"],
        ["--platform", "kubernetes", "--cluster-name", "prod"],
    ],
    ids=str,
)
def test_a_value_the_script_would_carry_is_refused_unless_plain(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["collect", *argv]) == 2
    out = capsys.readouterr()
    assert out.out == "" and out.err.startswith("error: ")


# ------------------------------------------------------------------------------------------------ the script, run


_POD = """apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Pod
  metadata: {name: web-1, namespace: shop, uid: u1}
  spec:
    serviceAccountName: web
    automountServiceAccountToken: false
    containers:
    - name: c
      image: nginx@sha256:0000000000000000000000000000000000000000000000000000000000000000
  status: {podIP: 10.0.0.5, hostIP: 10.0.1.1, phase: Running}
"""
_EMPTY = "apiVersion: v1\nkind: List\nitems: []\n"
_FALCO = json.dumps(
    {
        "time": "2026-12-11T09:00:00Z",
        "rule": "Terminal shell in container",
        "priority": "Notice",
        "output": "x",
        "output_fields": {"k8s.ns.name": "shop", "k8s.pod.name": "web-1"},
    }
)
_AUDIT = {
    "kind": "Event",
    "apiVersion": "audit.k8s.io/v1",
    "level": "Metadata",
    "auditID": "a1",
    "stage": "ResponseComplete",
    "requestURI": "/api/v1/namespaces/shop/pods",
    "verb": "list",
    "user": {"username": "admin"},
    "objectRef": {"resource": "pods", "namespace": "shop", "apiVersion": "v1"},
    "responseStatus": {"code": 200},
    "requestReceivedTimestamp": "2026-12-11T08:00:00.000000Z",
    "stageTimestamp": "2026-12-11T08:00:00.000000Z",
}
_TRAIL = {
    "eventVersion": "1.08",
    "eventSource": "sts.amazonaws.com",
    "eventName": "AssumeRoleWithWebIdentity",
    "eventTime": "2026-12-11T08:00:00Z",
    "userIdentity": {
        "type": "WebIdentityUser",
        "userName": "system:serviceaccount:shop:web",
        "identityProvider": "arn:aws:iam::111122223333:oidc-provider/"
        "oidc.eks.us-east-1.amazonaws.com/id/ABCDEF0123456789",
    },
    "requestParameters": {"roleArn": "arn:aws:iam::111122223333:role/web"},
}


def _stubs(bin_dir: Path, calls: Path, *, audit_events: bool = True) -> None:
    """Stand-ins for kubectl, aws, hubble: each records how it was called and prints what the real one would."""
    bin_dir.mkdir()
    (bin_dir / "pods.yaml").write_text(_POD, encoding="utf-8")
    (bin_dir / "empty.yaml").write_text(_EMPTY, encoding="utf-8")
    (bin_dir / "falco.log").write_text(f"Thu Dec 11 09:00:00 2026: Falco version 0.40\n{_FALCO}\n", encoding="utf-8")
    events = {"events": [{"logStreamName": "kube-apiserver-audit-1", "message": json.dumps(_AUDIT)}]}
    (bin_dir / "logs.json").write_text(json.dumps(events if audit_events else {"events": []}, indent=2))
    (bin_dir / "trail.json").write_text(
        json.dumps({"Events": [{"EventId": "e1", "CloudTrailEvent": json.dumps(_TRAIL)}]}, indent=2)
    )
    scripts = {
        "kubectl": f"""#!/bin/sh
printf "kubectl %s\\n" "$*" >> '{calls}'
case "$1" in
  api-resources) printf '%s\\n' pods mutatingpolicies.policies.kyverno.io \\
    adminnetworkpolicies.policy.networking.k8s.io ;;
  get) if [ "$2" = pods ]; then cat '{bin_dir}/pods.yaml'; elif [ "$2" = secrets ]; then :;
       else cat '{bin_dir}/empty.yaml'; fi ;;
  logs) case "$*" in *falco*) cat '{bin_dir}/falco.log' ;; *) echo 'error: no pods found' >&2; exit 1 ;; esac ;;
  *) exit 9 ;;
esac
""",
        "hubble": f"""#!/bin/sh
printf "hubble %s\\n" "$*" >> '{calls}'
echo 'failed to connect to localhost:4245' >&2
exit 1
""",
        "aws": f"""#!/bin/sh
printf "aws %s\\n" "$*" >> '{calls}'
case "$1 $2" in
  "logs filter-log-events") cat '{bin_dir}/logs.json' ;;
  "eks describe-cluster") echo 'https://oidc.eks.us-east-1.amazonaws.com/id/ABCDEF0123456789' ;;
  "cloudtrail lookup-events") cat '{bin_dir}/trail.json' ;;
  *) exit 9 ;;
esac
""",
    }
    for name, body in scripts.items():
        f = bin_dir / name
        f.write_text(body, encoding="utf-8")
        f.chmod(f.stat().st_mode | stat.S_IEXEC)


def _run_script(pl: dict[str, Any], tmp_path: Path, **kw: bool) -> tuple[subprocess.CompletedProcess[str], Path]:
    calls = tmp_path / "calls.log"
    _stubs(tmp_path / "bin", calls, **kw)
    script = tmp_path / "collect.sh"
    script.write_text("\n".join(pl["script"]) + "\n", encoding="utf-8")
    env = {**os.environ, "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    done = subprocess.run([SH, str(script)], cwd=tmp_path, env=env, capture_output=True, text=True, check=False)
    return done, calls


@pytest.mark.skipif(shutil.which("jq") is None, reason="the EKS steps pipe into jq")
def test_the_script_run_against_stub_tools_writes_what_posture_contain_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pl = collect.plan("eks", cluster="prod", namespaces=["shop"])
    done, calls = _run_script(pl, tmp_path)
    assert done.returncode == 0, done.stderr
    # What the stub tools were actually asked to do: read, and nothing else.
    # Each line is how a stub was called, its arguments joined by spaces: the words, not shell text.
    asked = {_verb(line.split()) for line in calls.read_text(encoding="utf-8").splitlines()}
    assert asked <= READ_ONLY and {"kubectl get", "aws cloudtrail lookup-events"} <= asked, asked
    out = tmp_path / "kube-noob-evidence"
    evidence = sorted(p.name for p in (out / "evidence").iterdir())
    # Falco's JSON line went in, its own banner stayed in raw/; Tetragon and Hubble wrote nothing and left nothing.
    assert evidence == ["cloudtrail-sts.jsonl", "eks-audit.jsonl", "falco.jsonl"], evidence
    assert (
        "Falco version" in (out / "raw" / "falco.log").read_text()
        and "Falco version" not in (out / "evidence" / "falco.jsonl").read_text()
    )
    assert "tetragon" in done.stderr and "hubble" in done.stderr
    assert (out / "manifests" / "mutatingpolicies.policies.kyverno.io.yaml").is_file()
    assert (out / "manifests" / "adminnetworkpolicies.policy.networking.k8s.io.yaml").is_file()
    assert not (out / "manifests" / "ciliumnetworkpolicies.cilium.io.shop.yaml").exists()
    monkeypatch.chdir(tmp_path)
    rc = main(["--format", "json", *_expanded(pl["contain"], tmp_path)])
    report = json.loads(capsys.readouterr().out)
    assert rc in {0, 1, 5}, rc
    ev = report["evidence"]
    assert ev["unrecognised"] == [] and sorted(f["kind"] for f in ev["files"]) == [
        "audit-log",
        "cloud-events",
        "sensor-events",
    ]
    assert not any(x.startswith(("audit-log", "sensor-events", "cloud-events")) for x in ev["notSupplied"])


@pytest.mark.skipif(shutil.which("jq") is None, reason="the EKS steps pipe into jq")
def test_a_required_step_that_writes_nothing_stops_the_script_and_says_which(tmp_path: Path) -> None:
    pl = collect.plan("eks", cluster="prod", namespaces=["shop"])
    done, _ = _run_script(pl, tmp_path, audit_events=False)
    assert done.returncode != 0
    assert "eks-audit.jsonl holds nothing" in done.stderr and "audit logging" in done.stderr
    assert not (tmp_path / "kube-noob-evidence" / "evidence" / "eks-audit.jsonl").exists()


def test_the_kubernetes_script_run_against_stub_tools_reads_clean(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    pl = collect.plan("kubernetes")
    done, _ = _run_script(pl, tmp_path)
    assert done.returncode == 0, done.stderr
    monkeypatch.chdir(tmp_path)
    rc = main(["--format", "json", *_expanded(pl["contain"], tmp_path)])
    report = json.loads(capsys.readouterr().out)
    assert rc in {0, 1, 5}, rc
    assert report["evidence"]["unrecognised"] == []
    assert [f["kind"] for f in report["evidence"]["files"]] == ["sensor-events"]
