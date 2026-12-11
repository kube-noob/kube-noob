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
from kube_noob.containment.budget import DEFAULT_MAX_OBJECTS

ROOT = Path(__file__).resolve().parent.parent
SH = shutil.which("sh") or "/bin/sh"

#: Every value each platform needs, so each platform's plan can be built.
ARGS: dict[str, dict[str, str]] = {
    "kubernetes": {},
    "openshift": {},
    "eks": {"cluster": "prod"},
    "aks": {
        "cluster_id": "/subscriptions/0b5a5d3e-1234-4cde-8f00-aabbccddeeff/resourceGroups/rg/providers/"
        "Microsoft.ContainerService/managedClusters/prod",
        "workspace": "0b5a5d3e-1234-4cde-8f00-aabbccddeeff",
    },
    "gke": {"cluster": "prod", "project": "my-proj-1"},
}
CLI_FLAGS = {
    "cluster": "--cluster-name",
    "cluster_id": "--cluster-id",
    "workspace": "--workspace",
    "project": "--project",
}
#: The tools that reach a cluster or a cloud. Anything else the script runs is a local tool in LOCAL.
REMOTE = {"kubectl", "oc", "aws", "az", "gcloud", "hubble"}
LOCAL = {
    *("set", "umask", "mkdir", "date", "grep", "mv", "echo", "printf", "cat", "cut", "jq", "[", ":", "read", "exit"),
    *("keep", "failed", "whole", "true", "return"),
}
#: Each remote tool's verb: how many words after the tool name the verb takes.
VERB_WORDS = {"kubectl": 1, "oc": 1, "hubble": 1, "aws": 2, "az": 3, "gcloud": 2}
READ_ONLY = {
    "kubectl get",
    "kubectl logs",
    "kubectl api-resources",
    "kubectl config current-context",
    "oc get",
    "oc logs",
    "oc api-resources",
    "oc config current-context",
    "oc adm node-logs",
    "hubble observe",
    "aws logs filter-log-events",
    "aws cloudtrail lookup-events",
    "aws eks describe-cluster",
    "az monitor log-analytics query",
    "gcloud logging read",
}
_STARTS = {";", "&&", "||", "|", "(", "{", "then", "do", "else", "elif", "if", "while", "!"}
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
    tokens: list[str] = []
    for t in lex:
        # shlex groups adjacent punctuation (`);`, `)|`): split it, keeping `&&` and `||` whole.
        if t and set(t) <= set(";&|(){}") and t not in {"&&", "||"}:
            tokens += list(t)
        else:
            tokens.append(t)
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
    return " ".join([tool, *plain[: VERB_WORDS[tool] + (plain[:1] in (["adm"], ["config"]))]])


def verbs_of(script: list[str]) -> tuple[set[str], set[str]]:
    """(the remote `tool verb`s, the local programs) the script runs."""
    remote: set[str] = set()
    local: set[str] = set()
    for line in script:
        # A function's definition: its body is what runs.
        text = line.split("{", 1)[1].rsplit("}", 1)[0] if re.match(r"^[a-z]+\(\) \{", line) else line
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
        ["--platform", "aks", "--cluster-id", ARGS["aks"]["cluster_id"], "--workspace", "not-a-guid"],
        ["--platform", "aks", "--cluster-id", "prod", "--workspace", ARGS["aks"]["workspace"]],
        ["--platform", "aks", "--cluster-name", "prod", "--workspace", ARGS["aks"]["workspace"]],
        ["--platform", "kubernetes", "--out", "/"],
        ["--platform", "kubernetes", "--out", "."],
        ["--platform", "kubernetes", "--out", "a/../.."],
        ["--platform", "kubernetes", "--out", "x.part"],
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


def test_out_is_normalised_in_the_contain_command() -> None:
    pl = collect.plan("kubernetes", out="a//b/")
    assert pl["out"] == "a/b" and "'a/b/manifests'" in pl["contain"] and "FINAL='a/b'" in pl["script"]


# ------------------------------------------------------------------------------------------------ the script, run


def _pods(n: int) -> str:
    one = """- apiVersion: v1
  kind: Pod
  metadata: {{name: web-{i}, namespace: shop, uid: u{i}}}
  spec:
    serviceAccountName: web
    automountServiceAccountToken: false
    containers:
    - name: c
      image: nginx@sha256:0000000000000000000000000000000000000000000000000000000000000000
  status: {{podIP: 10.0.0.{j}, hostIP: 10.0.1.1, phase: Running}}
"""
    return "apiVersion: v1\nkind: List\nitems:\n" + "".join(one.format(i=i, j=i % 250 + 1) for i in range(1, n + 1))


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


def _audit(audit_id: str) -> dict[str, Any]:
    return {
        "kind": "Event",
        "apiVersion": "audit.k8s.io/v1",
        "level": "Metadata",
        "auditID": audit_id,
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
_ISSUER = "https://oidc.eks.us-east-1.amazonaws.com/id/ABCDEF0123456789"
_PROFILE = (
    "apiVersion: kube-noob.dev/v1alpha1\nkind: ContainmentProfile\nmetadata: {name: p}\n"
    "spec: {acceptedAssumptions: [rbac-input-complete]}\n"
)

#: The stand-in for kubectl and oc. Each stub records how it was called and prints what the real one would; the
#: STUB_* environment variables make one step fail the way a real cluster does.
_KUBE = r"""#!/bin/sh
printf '%s %s\n' "$(basename "$0")" "$*" >> "$STUB_CALLS"
case "$1" in
  config) echo "${STUB_CTX:-arn:aws:eks:us-west-2:111122223333:cluster/prod}" ;;
  api-resources) [ -n "${STUB_APIRES_EMPTY:-}" ] && exit 0
    printf '%s\n' pods mutatingpolicies.policies.kyverno.io adminnetworkpolicies.policy.networking.k8s.io ;;
  get) if [ "$2" = "${STUB_FAIL:-}" ]; then echo 'Error from server (Forbidden)' >&2; exit 1; fi
    if [ "$2" = pods ]; then cat "$STUB_DIR/pods.yaml"; elif [ "$2" = secrets ]; then :;
    else cat "$STUB_DIR/empty.yaml"; fi ;;
  logs) case "$*" in
      *previous*) echo 'previous terminated container not found' >&2; exit 1 ;;
      *falco*) cat "$STUB_DIR/falco.log"; [ -z "${STUB_FALCO_FAIL:-}" ] || exit 1 ;;
      *) echo 'error: no pods found' >&2; exit 1 ;;
    esac ;;
  adm) case "$*" in
      *"--path=kube-apiserver/ "*|*"--path=kube-apiserver/") printf '%s\n' 'm0 audit.log' \
        'm0 audit-2026-12-10T00-00-00.000.log' 'm0 termination.log' ;;
      *"--path=kube-apiserver/audit.log"*) cat "$STUB_DIR/audit1.jsonl" ;;
      *"--path=kube-apiserver/audit-"*) cat "$STUB_DIR/audit2.jsonl" ;;
      *) echo 'error: not found' >&2; exit 1 ;;
    esac ;;
  *) exit 9 ;;
esac
"""
_AWS = r"""#!/bin/sh
printf 'aws %s\n' "$*" >> "$STUB_CALLS"
case "$*" in
  *"eks describe-cluster"*) cat "$STUB_DIR/cluster.json" ;;
  *"logs filter-log-events"*) cat "$STUB_DIR/logs.json" ;;
  *"cloudtrail lookup-events"*) cat "$STUB_DIR/trail.json" ;;
  *) exit 9 ;;
esac
"""
_AZ = r"""#!/bin/sh
printf 'az %s\n' "$*" >> "$STUB_CALLS"
case "$*" in
  *"| count"*) printf '[{"Count": %s}]\n' "${STUB_AZ_ROWS:-1}" ;;
  *) if [ -n "${STUB_AZ_EMPTY:-}" ]; then echo '[]'; else cat "$STUB_DIR/az-rows.json"; fi ;;
esac
"""
_HUBBLE = r"""#!/bin/sh
printf 'hubble %s\n' "$*" >> "$STUB_CALLS"
echo 'failed to connect to localhost:4245' >&2
exit 1
"""


def _run(pl: dict[str, Any], tmp_path: Path, **env: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run the plan's script with the stub tools first on PATH, from ``tmp_path``; (the run, the calls made)."""
    stub = tmp_path / "stub"
    if not stub.exists():
        stub.mkdir()
        (stub / "pods.yaml").write_text(_pods(int(env.pop("STUB_PODS", "1"))), encoding="utf-8")
        (stub / "empty.yaml").write_text(_EMPTY, encoding="utf-8")
        (stub / "falco.log").write_text(f"Thu Dec 11 09:00:00 2026: Falco version 0.40\n{_FALCO}\n", encoding="utf-8")
        (stub / "audit1.jsonl").write_text(json.dumps(_audit("a1")) + "\n", encoding="utf-8")
        (stub / "audit2.jsonl").write_text(json.dumps(_audit("a2")) + "\n", encoding="utf-8")
        events: dict[str, Any] = {
            "events": [{"logStreamName": "kube-apiserver-audit-1", "message": json.dumps(_audit("a1"))}]
        }
        if env.pop("STUB_NEXT", ""):
            events["nextToken"] = "more"
        (stub / "logs.json").write_text(json.dumps(events, indent=2), encoding="utf-8")
        (stub / "trail.json").write_text(
            json.dumps({"Events": [{"EventId": "e1", "CloudTrailEvent": json.dumps(_TRAIL)}]}, indent=2)
        )
        cluster = {
            "cluster": {
                "arn": "arn:aws:eks:us-west-2:111122223333:cluster/prod",
                "identity": {"oidc": {"issuer": _ISSUER}},
            }
        }
        (stub / "cluster.json").write_text(json.dumps(cluster), encoding="utf-8")
        (stub / "az-rows.json").write_text(json.dumps([{"log_s": json.dumps(_audit("a1"))}]), encoding="utf-8")
        for name, body in {"kubectl": _KUBE, "oc": _KUBE, "aws": _AWS, "az": _AZ, "hubble": _HUBBLE}.items():
            f = stub / name
            f.write_text(body, encoding="utf-8")
            f.chmod(f.stat().st_mode | stat.S_IEXEC)
    else:
        env.pop("STUB_PODS", None)
        env.pop("STUB_NEXT", None)
    calls = tmp_path / "calls.log"
    script = tmp_path / "collect.sh"
    script.write_text("\n".join(pl["script"]) + "\n", encoding="utf-8")
    full = {
        **os.environ,
        "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}",
        "STUB_DIR": str(stub),
        "STUB_CALLS": str(calls),
        **env,
    }
    done = subprocess.run([SH, str(script)], cwd=tmp_path, env=full, capture_output=True, text=True, check=False)
    return done, calls.read_text(encoding="utf-8").splitlines() if calls.exists() else []


def _contain(pl: dict[str, Any], tmp_path: Path, *extra: str) -> tuple[int, dict[str, Any], str]:
    """Run the plan's contain command from ``tmp_path`` as the operator's shell would expand it."""
    old = Path.cwd()
    os.chdir(tmp_path)
    try:
        import contextlib
        import io

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--format", "json", *_expanded(pl["contain"], tmp_path), *extra])
    finally:
        os.chdir(old)
    text = out.getvalue()
    return rc, (json.loads(text) if text.strip() else {}), err.getvalue()


needs_jq = pytest.mark.skipif(shutil.which("jq") is None, reason="the script's steps read JSON with jq")


@needs_jq
def test_the_script_run_against_stub_tools_writes_what_posture_contain_reads(tmp_path: Path) -> None:
    pl = collect.plan("eks", cluster="prod", namespaces=["shop"])
    done, calls = _run(pl, tmp_path)
    assert done.returncode == 0, done.stderr
    # What the stub tools were actually asked to do: read, and nothing else.
    # Each line is how a stub was called, its arguments joined by spaces: the words, not shell text.
    asked = {_verb(line.split()) for line in calls}
    assert asked <= READ_ONLY and {"kubectl get", "aws cloudtrail lookup-events"} <= asked, asked
    out = tmp_path / "kube-noob-evidence"
    assert not (tmp_path / "kube-noob-evidence.part").exists()
    assert (out / collect.MARKER).is_file() and (out / collect.DONE).is_file()
    evidence = sorted(p.name for p in (out / "evidence").iterdir())
    # Falco's JSON line went in, its own banner stayed in raw/; Tetragon, Hubble and the restarted containers wrote
    # nothing and left nothing.
    assert evidence == ["cloudtrail-sts-us-east-1.jsonl", "cloudtrail-sts.jsonl", "eks-audit.jsonl", "falco.jsonl"]
    assert "Falco version" not in (out / "evidence" / "falco.jsonl").read_text()
    assert (out / "manifests" / "mutatingpolicies.policies.kyverno.io.yaml").is_file()
    assert not (out / "manifests" / "ciliumnetworkpolicies.cilium.io.shop.yaml").exists()
    # rt22 M4: every aws call after describe-cluster is pinned to the cluster's Region, and the global STS
    # endpoint's calls are read in us-east-1.
    trail = [c for c in calls if "lookup-events" in c or "filter-log-events" in c]
    assert sum("--region us-west-2" in c for c in trail) == 2 and sum("--region us-east-1" in c for c in trail) == 1
    # rt22 L3: nothing the script wrote is readable by anybody else.
    assert all(f.stat().st_mode & 0o077 == 0 for f in out.rglob("*") if f.is_file())
    rc, report, err = _contain(pl, tmp_path)
    assert rc in {0, 1, 5}, err
    ev = report["evidence"]
    assert ev["unrecognised"] == [] and sorted(f["kind"] for f in ev["files"]) == [
        "audit-log",
        "cloud-events",
        "cloud-events",
        "sensor-events",
    ]


@needs_jq
def test_a_script_stopped_half_way_is_refused_not_read_as_a_whole_export(tmp_path: Path) -> None:
    """rt22 H1: a 403 on one kind stopped the script with a file cut short and the rest missing, and posture contain
    read the directory as complete. The run now writes into DIR.part, and contain refuses any directory whose marker
    has no completion marker beside it -- under its own name or renamed by hand."""
    pl = collect.plan("kubernetes")
    done, _ = _run(pl, tmp_path, STUB_FAIL="rolebindings.rbac.authorization.k8s.io")
    assert done.returncode != 0
    part = tmp_path / "kube-noob-evidence.part"
    assert part.is_dir() and not (tmp_path / "kube-noob-evidence").exists()
    rc, _, err = _contain(
        {**pl, "contain": pl["contain"].replace("kube-noob-evidence/", "kube-noob-evidence.part/")}, tmp_path
    )
    assert rc == 2 and "did not finish" in err
    part.rename(tmp_path / "kube-noob-evidence")
    rc, _, err = _contain(pl, tmp_path)
    assert rc == 2 and "did not finish" in err


@needs_jq
def test_a_second_run_into_the_same_directory_is_refused(tmp_path: Path) -> None:
    """rt22 H2: a second run into a directory that holds the first mixed two collections into one input."""
    pl = collect.plan("kubernetes")
    assert _run(pl, tmp_path)[0].returncode == 0
    before = sorted(str(p) for p in (tmp_path / "kube-noob-evidence").rglob("*"))
    done, _ = _run(pl, tmp_path)
    assert done.returncode != 0 and "already exists" in done.stderr
    assert sorted(str(p) for p in (tmp_path / "kube-noob-evidence").rglob("*")) == before


@needs_jq
def test_a_namespace_scoped_collection_never_lets_rbac_input_complete_stand(tmp_path: Path) -> None:
    """rt22 H3: --namespace dropped RoleBindings elsewhere that grant the reviewed accounts. Roles and RoleBindings
    are now collected from every namespace, and a namespace-scoped run sets aside a profile's rbac-input-complete
    and says why; a cluster-wide run keeps it."""
    for m in ("roles", "rolebindings"):
        steps = [
            s
            for s in collect.plan("kubernetes", namespaces=["shop"])["steps"]
            if (s.get("writes") or "").startswith(f"manifests/{m}.")
        ]
        assert len(steps) == 1 and " -A " in steps[0]["command"]
    assert collect.RBAC_COMPLETE == __import__("kube_noob.containment.identity", fromlist=["x"]).RBAC_COMPLETE
    (tmp_path / "profile.yaml").write_text(_PROFILE, encoding="utf-8")
    scoped = tmp_path / "scoped"
    scoped.mkdir()
    pl = collect.plan("kubernetes", namespaces=["shop"])
    assert _run(pl, scoped)[0].returncode == 0
    rc, report, err = _contain(pl, scoped, "--profile", str(tmp_path / "profile.yaml"))
    assert rc in {0, 1, 5}, err
    assert report["profile"]["accepted"] == []
    (w,) = report["profile"]["withheld"]
    assert w["assumption"] == "rbac-input-complete" and "limited to namespaces shop" in w["reason"]
    whole = tmp_path / "whole"
    whole.mkdir()
    pl = collect.plan("kubernetes")
    assert _run(pl, whole)[0].returncode == 0
    rc, report, err = _contain(pl, whole, "--profile", str(tmp_path / "profile.yaml"))
    assert report["profile"]["accepted"] == ["rbac-input-complete"] and report["profile"]["withheld"] == []


def test_the_set_aside_assumption_is_in_every_renderer() -> None:
    from kube_noob.containment import assess, html, profile

    doc = _pods(1)
    prof = profile.load(_PROFILE)
    report = assess.assess_text(doc, prof, withhold={"rbac-input-complete": "because the test says so"})
    assert report["profile"]["withheld"] == [
        {"assumption": "rbac-input-complete", "reason": "because the test says so"}
    ]
    assert any("set aside: rbac-input-complete: because the test says so" in x for x in assess.render_text(report))
    assert "because the test says so" in html.render_html(report)


@needs_jq
def test_an_optional_step_that_fails_keeps_nothing_it_wrote(tmp_path: Path) -> None:
    """rt22 M1: a Falco read that failed half-way left its partial output as evidence."""
    pl = collect.plan("kubernetes")
    done, _ = _run(pl, tmp_path, STUB_FALCO_FAIL="1")
    assert done.returncode == 0, done.stderr
    out = tmp_path / "kube-noob-evidence"
    assert not (out / "evidence" / "falco.jsonl").exists()
    assert (out / "raw" / "falco.log.failed").is_file() and "was not kept" in done.stderr


@needs_jq
def test_openshift_reads_every_rotated_audit_file_and_restarted_containers(tmp_path: Path) -> None:
    """rt22 M2: only the current audit.log was read; the rotated files are listed by node-logs and read by name."""
    pl = collect.plan("openshift")
    assert any(s["command"] and s["command"].endswith("--previous") for s in pl["steps"])
    done, calls = _run(pl, tmp_path)
    assert done.returncode == 0, done.stderr
    log = (tmp_path / "kube-noob-evidence" / "evidence" / "kube-apiserver-audit.log").read_text()
    assert '"a1"' in log and '"a2"' in log and not any("termination.log" in c for c in calls)
    assert "openshift-apiserver-audit.log could not be read" in done.stderr
    assert any("rotated" in x or "less than --since" in x for x in pl["limits"])


@needs_jq
@pytest.mark.parametrize(
    ("platform", "env", "said"),
    [
        ("aks", {"STUB_AZ_ROWS": "600000"}, "more than the 500000"),
        ("kubernetes", {"STUB_APIRES_EMPTY": "1"}, "API discovery listed nothing"),
        (
            "kubernetes",
            {"STUB_PODS": str(DEFAULT_MAX_OBJECTS + 1)},
            f"posture contain reads at most {DEFAULT_MAX_OBJECTS} by default",
        ),
        ("eks", {"STUB_CTX": "arn:aws:eks:us-west-2:111122223333:cluster/staging"}, "does not name cluster prod"),
        ("eks", {"STUB_NEXT": "1"}, "one page of a longer answer"),
    ],
    ids=["M3-aks-row-cap", "M5-discovery", "M6-object-cap", "L4-context", "L5-page"],
)
def test_the_script_stops_and_says_why(platform: str, env: dict[str, str], said: str, tmp_path: Path) -> None:
    pl = collect.plan(platform, **ARGS[platform])  # type: ignore[arg-type]
    done, _ = _run(pl, tmp_path, **env)
    assert done.returncode != 0 and said in done.stderr, done.stderr[-600:]
    assert not (tmp_path / "kube-noob-evidence").exists()


@needs_jq
def test_a_required_step_that_writes_nothing_stops_the_script_and_says_which(tmp_path: Path) -> None:
    pl = collect.plan("aks", **ARGS["aks"])  # type: ignore[arg-type]
    done, _ = _run(pl, tmp_path, STUB_AZ_EMPTY="1")
    assert done.returncode != 0
    assert "aks-audit.jsonl holds nothing" in done.stderr and "Azure diagnostics mode" in done.stderr
    assert not (tmp_path / "kube-noob-evidence").exists()


@pytest.mark.skipif(shutil.which("go") is None and not Path("/usr/local/go/bin/go").exists(), reason="needs Go")
def test_the_token_secret_template_quotes_every_value(tmp_path: Path) -> None:
    """rt22 L1: an annotation holding a quote and a newline broke the YAML the template wrote, or forged a key."""
    import yaml

    go = shutil.which("go") or "/usr/local/go/bin/go"
    (tmp_path / "main.go").write_text(
        'package main\nimport ("encoding/json"; "os"; "text/template")\n'
        "func main() { var o interface{}; json.Unmarshal([]byte(os.Args[2]), &o); "
        'template.Must(template.New("x").Parse(os.Args[1])).Execute(os.Stdout, o) }\n',
        encoding="utf-8",
    )
    hostile = 'web"\nkind: ClusterRole\nx: "'
    items = {
        "items": [
            {
                "type": "kubernetes.io/service-account-token",
                "metadata": {
                    "name": "t1",
                    "namespace": "shop",
                    "annotations": {"kubernetes.io/service-account.name": hostile},
                },
                "data": {"token": "SECRET"},
            },
            {"type": "kubernetes.io/service-account-token", "metadata": {"name": "t2", "namespace": "shop"}},
        ]
    }
    done = subprocess.run(
        [go, "run", "main.go", collect._NAMES_ONLY_TEMPLATE, json.dumps(items)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
        env={**os.environ, "GOCACHE": str(tmp_path / "cache"), "GOPATH": str(tmp_path / "gopath")},
    )
    docs = [d for d in yaml.safe_load_all(done.stdout) if d]
    assert [d["kind"] for d in docs] == ["Secret", "Secret"] and "SECRET" not in done.stdout
    assert docs[0]["metadata"]["annotations"]["kubernetes.io/service-account.name"] == hostile
    assert docs[1]["metadata"]["annotations"]["kubernetes.io/service-account.name"] == ""
