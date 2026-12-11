"""The in-pod and RBAC readers read each path `--since` compares closed by its own name (G526, red team rt32).

`--since` (G523) reads a previously proven path closed only on an edge of this run that reads that same path absent.
The network reader writes one per destination; the in-pod reader wrote "node:no escape route" and the RBAC reader
"capability:any escalation right", which name no path a previous review proved, so a real fix -- `privileged`
removed, a Role deleted -- read `unknown`, and `checked: false`. In a `--since` run they now hand back each path class
they decided closed, named exactly as the edge that holds when it is open, and `assess._absences` writes the ones the
previous file names, after every reader and every piece of evidence.

The rules this file holds:

- **Nothing that was decided changes**: over every containment fixture, generated bundles and the cases below, with
  and without the profile's assumptions, every verdict, objective, reason, contradiction, ledger and exit code is the
  same with the absences written and without them; the only difference is absent edges, none of which names a path
  another reading has. Only `--since` writes them, only for the paths it compares (rt32 M3): SARIF, OSCAL and `--fix`
  carry none, and the report a `--since` run prints is the plain report with its `since` section.
- **Each absence is keyed as its open edge**: for every class, the edge a field writes when it opens the path and
  the absent edge it writes when it closes it have the same objective, from, relation and destination.
- **A fix closes the path**: `privileged` removed, `hostPID` removed, a Role deleted or narrowed, a token no longer
  mounted -- `closed`, `checked: true`, `regressed: false`.
- **Never an unknown turned absent**: a field of the wrong shape, runtime state the spec does not explain (rt32 M1), a
  HostProcess the pod still sets (M2), an unread binding, an unexplained rule, a right that grants every other (L1),
  an assumption the profile does not accept, an input nobody read, and a token evidence shows in use although the
  spec mounts none (H1) -- no absence, and the path stays `unknown`.
"""

from __future__ import annotations

import copy
import importlib.util
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import attack_paths as ap
from kube_noob import cli
from kube_noob.containment import assess, identity, profile, since
from tests.test_containment_sideways import ALL, BASE, NS, RESTRICTED, _dep, _grant

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "containment"
Doc = dict[str, Any]
WEB = f"Deployment/{NS}/web"
ME = f"workload:{WEB}"
TOKEN = {"automountServiceAccountToken": True}
VIA = f"via serviceaccount:{NS}/default"
SECRETS = _grant([{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}])
BASE_SPEC = "spec.template.spec."
C0 = f"{BASE_SPEC}containers[0]"


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("KUBE_NOOB_LEARNING_ENABLED", "false")
    monkeypatch.delenv("KUBE_NOOB_CONFIG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_DEBUG", raising=False)
    monkeypatch.delenv("KUBE_NOOB_FOR_MODEL", raising=False)


class _Every:
    """Every path key: the corpus asks for every absence a reader can hand back."""

    def __contains__(self, _key: object) -> bool:
        return True


EVERY = _Every()


def _prof(accepted: frozenset[str] = ALL) -> profile.Profile:
    return profile.Profile(accepted, None, "", ())


def _every(report: Doc) -> dict[str, Any]:
    return {w["workload"]: EVERY for w in report["workloads"]}


def _run(docs: list[Any], accepted: frozenset[str] = ALL, close: bool = True) -> Doc:
    """The report with its edges, and -- with ``close`` -- every absence the readers hand back written."""
    prof = _prof(accepted)
    plain = assess.assess_documents(copy.deepcopy(docs), prof, input_digest="d" * 64, keep_edges=True)
    if not close:
        return plain
    return assess.assess_documents(
        copy.deepcopy(docs), prof, input_digest="d" * 64, keep_edges=True, close=_every(plain)
    )


def _of(report: Doc, ref: str = WEB) -> Doc:
    (found,) = [w for w in report["workloads"] if w["workload"] == ref]
    return dict(found)


def _edges(report: Doc, state: str, ref: str = WEB) -> set[tuple[str, str, str, str]]:
    return {
        (e["objective"], e["from"], e["relation"], e["to"]) for e in _of(report, ref)["edges"] if e["state"] == state
    }


def _main(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def _bench() -> Any:
    spec = importlib.util.spec_from_file_location("bench_contain", ROOT / "scripts" / "bench_contain.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# -- the corpus: every fixture bundle, generated bundles and one case per class --------------------------------------

POD_SC = {"runAsNonRoot": True, "seccompProfile": {"type": "RuntimeDefault"}}
CASES: dict[str, list[Any]] = {
    "contained": [_dep(), *BASE],
    "privileged": [_dep(container={"securityContext": {**RESTRICTED, "privileged": True}}), *BASE],
    "host namespaces": [_dep(spec={"hostPID": True, "hostNetwork": True, "hostIPC": False}), *BASE],
    "hostPath": [_dep(spec={"volumes": [{"name": "h", "hostPath": {"path": "/etc"}}]}), *BASE],
    "unconfined": [
        _dep(container={"securityContext": {**RESTRICTED, "seccompProfile": {"type": "Unconfined"}}}),
        *BASE,
    ],
    "defaults left to admission": [_dep(container={"securityContext": {}}), *BASE],
    "pod-level context": [_dep(spec={"securityContext": POD_SC}, container={"securityContext": {}}), *BASE],
    "malformed": [_dep(container={"securityContext": {**RESTRICTED, "privileged": "yes"}}), *BASE],
    "windows": [_dep(spec={"os": {"name": "windows"}, "securityContext": {"windowsOptions": {"hostProcess": True}}})],
    "token, no role": [_dep(spec=TOKEN), *BASE],
    "token and secrets": [_dep(spec=TOKEN), *BASE, *SECRETS],
    "token and cluster-admin": [
        _dep(spec=TOKEN),
        *BASE,
        *_grant([{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], cluster=True),
    ],
    "unread binding": [
        _dep(spec=TOKEN),
        *BASE,
        _grant([{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}])[1],
    ],
    "unexplained rule": [
        _dep(spec=TOKEN),
        *BASE,
        *_grant([{"apiGroups": ["example.com"], "resources": ["widgets"], "verbs": ["create"]}]),
    ],
    "not an object": [_dep(), *BASE, "a line of text where a manifest should be"],
}


def _fixture_bundles() -> list[tuple[str, str, frozenset[str]]]:
    out = []
    for d in sorted(p for p in FIXTURES.iterdir() if p.is_dir()):
        accepted = profile.load((d / "profile.yaml").read_text("utf-8")).accepted
        out.append((d.name, (d / "manifests.yaml").read_text("utf-8"), accepted))
    bench = _bench()
    for shape, n in (("realistic", 400), ("fanout", 120), ("namespaces", 150)):
        out.append((f"{shape} {n}", bench.bundle(shape, n), ALL))
    return out


def _corpus() -> list[tuple[str, str, frozenset[str]]]:
    texts = [(name, yaml.safe_dump_all(docs), ALL) for name, docs in CASES.items()]
    return [*_fixture_bundles(), *texts]


def _without_edges(report: Doc) -> Doc:
    out = copy.deepcopy(report)
    for w in out["workloads"]:
        w.pop("edges", None)
        w.pop("everyReason", None)
    return out


@pytest.mark.parametrize("accepted", ["the bundle's own", "none"])
def test_no_verdict_objective_reason_or_exit_code_changes_over_the_corpus(accepted: str) -> None:
    absences_written = 0
    for name, text, own in _corpus():
        prof = _prof(own if accepted == "the bundle's own" else frozenset())
        before = assess.assess_text(text, prof, keep_edges=True)
        with_absences = assess.assess_text(text, prof, keep_edges=True, close=_every(before))
        plain = assess.assess_text(text, prof)
        # Everything but the edges is the same, field for field, and so is the report without its edges.
        assert _without_edges(with_absences) == _without_edges(before) == plain, name
        for now, was in zip(with_absences["workloads"], before["workloads"], strict=True):
            assert now["everyReason"] == was["everyReason"], (name, now["workload"])
            ids = {json.dumps(e, sort_keys=True) for e in now["edges"]}
            old = {json.dumps(e, sort_keys=True) for e in was["edges"]}
            added = [json.loads(e) for e in ids - old]
            assert old <= ids, (name, now["workload"])
            assert {e["state"] for e in added} <= {"absent"}, (name, now["workload"])
            # No absence names a path another reading of this workload has, in any state.
            others = {e["id"] for e in was["edges"]}
            assert not {e["id"] for e in added} & others, (name, now["workload"])
            # An absence rests on nothing the profile did not accept: it would be a reason of its own.
            assert not {a for e in added for a in e["assumptions"]} - prof.closes, (name, now["workload"])
            absences_written += len(added)
    # The negative control is not vacuous: the corpus has absences to write.
    assert absences_written > 1000


def _files(tmp_path: Path, docs: list[Any], name: str) -> list[str]:
    m = tmp_path / f"{name}.yaml"
    m.write_text(yaml.safe_dump_all(copy.deepcopy(docs)), encoding="utf-8")
    p = tmp_path / f"{name}.profile.yaml"
    body = {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"acceptedAssumptions": sorted(ALL)}}
    p.write_text(yaml.safe_dump(body), encoding="utf-8")
    return ["-f", str(m), "--profile", str(p)]


def test_only_since_writes_absences_and_only_for_the_paths_it_compares(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """rt32 M3: written in every run that kept its edges, absences made those runs 3-4 times larger. An export and a
    remediation have nothing to close; `--since` closes only what the previous file proved."""
    asked: list[Any] = []
    real = assess._absences

    def spy(merged: Any, ruled: Any, close: Any, closes: Any, digest: str) -> None:
        asked.append({ref: set(keys) for ref, keys in close.items()})
        real(merged, ruled, close, closes, digest)

    monkeypatch.setattr(assess, "_absences", spy)
    broken = [_dep(container=PRIVILEGED), _dep("other", TOKEN), *BASE, *SECRETS]
    fixed = [_dep(), _dep("other", TOKEN), *BASE]
    argv = _files(tmp_path, fixed, "fixed")
    for flags in (["--format", "sarif"], ["--oscal", "--format", "json"], ["--fix", str(tmp_path / "fix.yaml")]):
        _main(["posture", "contain", *argv, *flags])
    assert asked == []
    previous = tmp_path / "previous.json"
    _code, out, _ = _main(["posture", "contain", *_files(tmp_path, broken, "broken"), "--format", "json"])
    previous.write_text(out, encoding="utf-8")
    code, out, _ = _main(["posture", "contain", *argv, "--since", str(previous), "--format", "json"])
    (close,) = asked
    proven = {w["workload"]: w for w in json.loads(previous.read_text("utf-8"))["workloads"]}
    # The keys asked about are the previous file's proven paths, per workload, and nothing else.
    assert set(close) == {ref for ref, w in proven.items() if any(": path out: " in r for r in w["reasons"])}
    assert {k[0] for keys in close.values() for k in keys} == {"RC-1", "RC-7", "RC-2", "RC-3"}
    # The report it prints is the plain one with a `since` section: no edge of it is printed.
    plain_code, plain, _ = _main(["posture", "contain", *argv, "--format", "json"])
    printed = json.loads(out)
    assert printed.pop("since") and printed == json.loads(plain) and code == plain_code
    text = (tmp_path / "fixed.yaml").read_text("utf-8")
    without = assess.assess_text(text, _prof(), keep_edges=True)
    report = assess.assess_text(text, _prof(), keep_edges=True, close=close)
    added = 0
    for w, was in zip(report["workloads"], without["workloads"], strict=True):
        old = {e["id"] for e in was["edges"]}
        for e in w["edges"]:
            if e["id"] not in old:
                added += 1
                key = (e["objective"], since.path_key(f"{e['from']} {e['relation']} {e['to']}"))
                assert key in close.get(w["workload"], set()), key
    assert added == 4  # privileged on RC-1 and RC-7, read Secrets on RC-2 and RC-3


# -- each absence is keyed as its open edge ---------------------------------------------------------------------------


def _held(report: Doc) -> set[tuple[str, str, str, str]]:
    return _edges(report, "holds")


IN_POD: list[tuple[str, Doc, Doc, Doc, Doc]] = [
    # (class, pod spec open, container open, pod spec closed, container closed)
    ("privileged", {}, {"securityContext": {**RESTRICTED, "privileged": True}}, {}, {}),
    (
        "privileged false",
        {},
        {"securityContext": {**RESTRICTED, "privileged": True}},
        {},
        {"securityContext": {**RESTRICTED, "privileged": False}},
    ),
    ("procMount", {}, {"securityContext": {**RESTRICTED, "procMount": "Unmasked"}}, {}, {}),
    (
        "hostProcess container",
        {},
        {"securityContext": {**RESTRICTED, "windowsOptions": {"hostProcess": True}}},
        {},
        {},
    ),
    ("hostProcess pod", {"securityContext": {"windowsOptions": {"hostProcess": True}}}, {}, {}, {}),
    ("hostPID", {"hostPID": True}, {}, {}, {}),
    ("hostNetwork", {"hostNetwork": True}, {}, {"hostNetwork": False}, {}),
    ("hostIPC", {"hostIPC": True}, {}, {}, {}),
    ("escalation", {}, {"securityContext": {**RESTRICTED, "allowPrivilegeEscalation": True}}, {}, {}),
    (
        "root",
        {},
        {"securityContext": {**RESTRICTED, "runAsUser": 0}},
        {},
        {"securityContext": {**RESTRICTED, "runAsUser": 1000}},
    ),
    (
        "root, runAsNonRoot",
        {},
        {"securityContext": {**RESTRICTED, "runAsUser": 0}},
        {},
        {"securityContext": dict(RESTRICTED)},
    ),
    ("default capabilities", {}, {"securityContext": {**RESTRICTED, "capabilities": {"drop": ["NET_RAW"]}}}, {}, {}),
    (
        "seccomp",
        {},
        {"securityContext": {**RESTRICTED, "seccompProfile": {"type": "Unconfined"}}},
        {},
        {"securityContext": {**RESTRICTED, "seccompProfile": {"type": "Localhost", "localhostProfile": "p.json"}}},
    ),
    (
        "AppArmor",
        {},
        {"securityContext": {**RESTRICTED, "appArmorProfile": {"type": "Unconfined"}}},
        {},
        {"securityContext": {**RESTRICTED, "appArmorProfile": {"type": "RuntimeDefault"}}},
    ),
]


@pytest.mark.parametrize(("what", "spec_open", "c_open", "spec_shut", "c_shut"), IN_POD, ids=[c[0] for c in IN_POD])
def test_each_in_pod_class_is_read_absent_under_the_name_it_holds_by(
    what: str, spec_open: Doc, c_open: Doc, spec_shut: Doc, c_shut: Doc
) -> None:
    opened = _run([_dep(spec=spec_open, container=c_open), *BASE])
    shut = _run([_dep(spec=spec_shut, container=c_shut), *BASE])
    held = _held(opened)
    assert held, what
    # Every path the open spec proves, the closed one reads absent by the same objective, from, relation and name.
    assert held <= _edges(shut, "absent"), (what, held - _edges(shut, "absent"))
    assert _of(shut)["verdict"] == "contained", _of(shut)["reasons"]


def test_the_apparmor_annotation_is_read_absent_under_its_own_name() -> None:
    def annotated(note: str) -> Doc:
        d = _dep()
        d["spec"]["template"]["metadata"]["annotations"] = {"container.apparmor.security.beta.kubernetes.io/a": note}
        return d

    held = _held(_run([annotated("unconfined"), *BASE]))
    assert held and held <= _edges(_run([annotated("runtime/default"), *BASE]), "absent")


def _rbac(rules: list[Doc], *, cluster: bool = False) -> list[Any]:
    return [_dep(spec=TOKEN), *BASE, *_grant(rules, cluster=cluster)]


RIGHTS_RULES: list[tuple[str, list[Doc], bool]] = [
    ("full control", [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}], False),
    ("read Secrets", [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}], False),
    (
        "read named Secrets",
        [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"], "resourceNames": ["x"]}],
        True,
    ),
    ("escalate", [{"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"], "verbs": ["escalate"]}], False),
    ("exec", [{"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]}], True),
    ("ephemeral", [{"apiGroups": [""], "resources": ["pods/ephemeralcontainers"], "verbs": ["patch"]}], False),
    ("workloads", [{"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["create"]}], False),
    ("token", [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"]}], True),
    (
        "named token",
        [{"apiGroups": [""], "resources": ["serviceaccounts/token"], "verbs": ["create"], "resourceNames": ["other"]}],
        False,
    ),
    (
        "mint secret",
        [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["create", "get"]}],
        False,
    ),
    ("kubelet", [{"apiGroups": [""], "resources": ["nodes/proxy"], "verbs": ["get"]}], True),
    ("pv", [{"apiGroups": [""], "resources": ["persistentvolumes"], "verbs": ["create"]}], True),
    (
        "webhooks",
        [
            {
                "apiGroups": ["admissionregistration.k8s.io"],
                "resources": ["mutatingwebhookconfigurations"],
                "verbs": ["create"],
            }
        ],
        True,
    ),
    (
        "client certificates",
        [
            {"apiGroups": ["certificates.k8s.io"], "resources": ["certificatesigningrequests"], "verbs": ["create"]},
            {
                "apiGroups": ["certificates.k8s.io"],
                "resources": ["certificatesigningrequests/approval"],
                "verbs": ["update"],
            },
        ],
        True,
    ),
    (
        "privileged pods",
        [
            {"apiGroups": ["apps"], "resources": ["deployments"], "verbs": ["create"]},
            {
                "apiGroups": ["security.openshift.io"],
                "resources": ["securitycontextconstraints"],
                "verbs": ["use"],
                "resourceNames": ["privileged"],
            },
        ],
        False,
    ),
    ("service accounts", [{"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["create"]}], False),
    ("guardrail", [{"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"], "verbs": ["patch"]}], False),
    ("cluster guardrail", [{"apiGroups": ["kyverno.io"], "resources": ["clusterpolicies"], "verbs": ["delete"]}], True),
]


@pytest.mark.parametrize(("what", "rules", "cluster"), RIGHTS_RULES, ids=[r[0] for r in RIGHTS_RULES])
@pytest.mark.parametrize("fix", ["the Role deleted", "the token no longer mounted"])
def test_each_right_is_read_absent_under_the_name_it_holds_by(
    what: str, rules: list[Doc], cluster: bool, fix: str
) -> None:
    opened = _run(_rbac(rules, cluster=cluster))
    held = {e for e in _held(opened) if e[3].startswith("capability:") and e[3].endswith(VIA)}
    assert held, (what, _of(opened)["reasons"])
    shut = _run(
        [_dep(spec=TOKEN), *BASE] if fix == "the Role deleted" else [_dep(), *BASE, *_grant(rules, cluster=cluster)]
    )
    assert held <= _edges(shut, "absent"), (what, held - _edges(shut, "absent"))


def test_every_right_the_rbac_reading_can_name_is_one_the_absences_name() -> None:
    """The names are written twice, in `attack_paths` and in `identity.RIGHTS`: a right renamed in one would stop
    closing without a word. Every fixed name the reading gives for a battery of rules is in RIGHTS, and the reverse."""
    inv = ap.Inventory.from_documents([])
    seen: set[str] = set()
    for _what, rules, cluster in RIGHTS_RULES:
        grants = [
            ap.Grant(rule=r, cluster=cluster, namespace="" if cluster else NS, evidence="e", role_ref="Role/r")
            for r in rules
        ]
        for cap in ap._api_capabilities(inv, grants, [], account=(NS, "default")):
            seen.add(cap.name)
    fixed = {n for n in seen if not n.startswith("run privileged pods (SCC ")}
    named = {name for name, _scope in identity.RIGHTS}
    assert fixed - named == set()
    assert named - fixed == set()


# -- a fix closes the path ----------------------------------------------------------------------------------------


class Run:
    def __init__(self, tmp_path: Path) -> None:
        self.root = tmp_path
        self.n = 0

    def files(self, docs: list[Any], accepted: frozenset[str] = ALL) -> list[str]:
        self.n += 1
        m = self.root / f"m{self.n}.yaml"
        m.write_text(yaml.safe_dump_all(copy.deepcopy(docs)), encoding="utf-8")
        p = self.root / f"p{self.n}.yaml"
        body = {
            "apiVersion": profile.API_VERSION,
            "kind": profile.KIND,
            "spec": {"acceptedAssumptions": sorted(accepted)},
        }
        p.write_text(yaml.safe_dump(body), encoding="utf-8")
        return ["-f", str(m), "--profile", str(p)]

    def review(self, docs: list[Any], accepted: frozenset[str] = ALL, extra: tuple[str, ...] = ()) -> Path:
        _code, out, err = _main(["posture", "contain", *self.files(docs, accepted), "--format", "json", *extra])
        assert out, err
        path = self.root / f"previous{self.n}.json"
        path.write_text(out, encoding="utf-8")
        return path

    def since(
        self, previous: Path, docs: list[Any], accepted: frozenset[str] = ALL, extra: tuple[str, ...] = ()
    ) -> tuple[int, Doc]:
        code, out, err = _main(
            ["posture", "contain", *self.files(docs, accepted), "--since", str(previous), "--format", "json", *extra]
        )
        assert out, err
        return code, json.loads(out)


PRIVILEGED = {"securityContext": {**RESTRICTED, "privileged": True}}
FIXES: list[tuple[str, list[Any], list[Any], set[str]]] = [
    ("privileged removed", [_dep(container=PRIVILEGED), *BASE], [_dep(), *BASE], {"RC-1", "RC-7"}),
    (
        "privileged removed beside an escape still open",
        [_dep(spec={"hostPID": True}, container=PRIVILEGED), *BASE],
        [_dep(spec={"hostPID": True}), *BASE],
        {"RC-1", "RC-7"},
    ),
    ("hostPID removed", [_dep(spec={"hostPID": True}), *BASE], [_dep(), *BASE], {"RC-1", "RC-7"}),
    (
        "seccomp confined",
        [_dep(container={"securityContext": {**RESTRICTED, "seccompProfile": {"type": "Unconfined"}}}), *BASE],
        [_dep(), *BASE],
        {"RC-1"},
    ),
    ("a Role deleted", [_dep(spec=TOKEN), *BASE, *SECRETS], [_dep(spec=TOKEN), *BASE], {"RC-2", "RC-3"}),
    ("the token no longer mounted", [_dep(spec=TOKEN), *BASE, *SECRETS], [_dep(), *BASE, *SECRETS], {"RC-2", "RC-3"}),
]


@pytest.mark.parametrize(("what", "broken", "fixed", "objectives"), FIXES, ids=[f[0] for f in FIXES])
def test_a_fix_closes_the_path_it_fixed(
    tmp_path: Path, what: str, broken: list[Any], fixed: list[Any], objectives: set[str]
) -> None:
    run = Run(tmp_path)
    previous = run.review(broken)
    code, report = run.since(previous, fixed)
    s = report["since"]
    assert s["pathsClosed"] and {p["objective"] for p in s["pathsClosed"]} == objectives, what
    assert s["pathsUnknown"] == [], s["pathsUnknown"]
    assert (s["summary"]["checked"], s["summary"]["regressed"]) == (True, False), s["summary"]
    assert code == report["exitCode"]


# -- never an unknown turned absent -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("what", "fixed", "accepted", "why"),
    [
        (
            "an input nobody read",
            [_dep(spec=TOKEN), *BASE, "a line of text where a manifest should be"],
            ALL,
            "could not read everything it was given",
        ),
        ("rbac-input-complete not accepted", [_dep(spec=TOKEN), *BASE], ALL - {identity.RBAC_COMPLETE}, "objective"),
        (
            "a binding whose Role is not in the input",
            [_dep(spec=TOKEN), *BASE, SECRETS[1]],
            ALL,
            "could not read everything it was given",
        ),
        (
            "a rule nothing explains left beside it",
            CASES["unexplained rule"],
            ALL,
            "objective is undetermined",
        ),
    ],
)
def test_a_role_deleted_where_the_reading_is_not_complete_is_unknown(
    tmp_path: Path, what: str, fixed: list[Any], accepted: frozenset[str], why: str
) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep(spec=TOKEN), *BASE, *SECRETS], accepted)
    _code, report = run.since(previous, fixed, accepted)
    s = report["since"]
    assert s["pathsClosed"] == [] and {p["objective"] for p in s["pathsUnknown"]} == {"RC-2", "RC-3"}, what
    assert {why in p["why"] for p in s["pathsUnknown"]} == {True}, s["pathsUnknown"]
    assert s["summary"]["checked"] is False


def test_privileged_removed_beside_a_field_that_cannot_be_read_is_unknown(tmp_path: Path) -> None:
    run = Run(tmp_path)
    previous = run.review([_dep(container=PRIVILEGED), *BASE])
    malformed = {"securityContext": {**RESTRICTED, "procMount": 7}}
    _code, report = run.since(previous, [_dep(container=malformed), *BASE])
    s = report["since"]
    assert s["pathsClosed"] == [] and {p["objective"] for p in s["pathsUnknown"]} == {"RC-1", "RC-7"}
    assert s["summary"]["checked"] is False


@pytest.mark.parametrize(
    "case", ["malformed", "unread binding", "unexplained rule", "windows", "defaults left to admission"]
)
def test_no_absence_is_written_where_a_reading_is_undetermined_or_assumed(case: str) -> None:
    report = _run(CASES[case])
    w = _of(report)
    absent = [e for e in w["edges"] if e["state"] == "absent"]
    unsure = {e["objective"] for e in w["edges"] if e["state"] == "undetermined"}
    for e in absent:
        # The summary absences stay as they were; no per-class one stands in an objective a reading left open.
        per_class = e["to"].startswith(("node:", "in-pod:", "capability:")) and not e["to"].startswith(
            ("node:no escape route", "in-pod:no other step up", "capability:any ")
        )
        if per_class and e["objective"] in unsure and e["objective"] in {"RC-1", "RC-2", "RC-3", "RC-5", "RC-7"}:
            pytest.fail(f"{case}: {e['objective']} reads {e['to']} absent beside an undetermined reading")
    if case == "defaults left to admission":
        # A field left unset is decided by admission, an assumption: its step is not read absent by name.
        names = {e["to"] for e in absent}
        assert not {
            n for n in names if n.startswith(("in-pod:privilege escalation allowed", "in-pod:seccomp unconfined"))
        }


def test_a_right_held_through_an_account_leaves_none_of_its_objectives_read_absent_through_it() -> None:
    """Full control holds every right it subsumes, and `attack_paths` names only the one: reading the others absent
    by name would close a path that is open. So where any right of an objective holds through an account, nothing of
    that objective is read absent through it."""
    w = _of(_run(CASES["token and cluster-admin"]))
    assert {e["to"] for e in w["edges"] if e["state"] == "holds" and e["to"].startswith("capability:full control")}
    through = [e for e in w["edges"] if e["state"] == "absent" and e["to"].startswith("capability:") and VIA in e["to"]]
    assert through == []
    # The negative control: a token and no Role reads every right absent through it.
    w = _of(_run(CASES["token, no role"]))
    names = {e["to"] for e in w["edges"] if e["state"] == "absent" and e["to"].endswith(VIA)}
    assert f"capability:read Secrets (credentials, tokens of other ServiceAccounts) (cluster) {VIA}" in names
    assert len(names) > 50


# -- red team rt32 ----------------------------------------------------------------------------------------------------

SA_RIGHTS = _grant(
    [
        {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["create"]},
        {"apiGroups": ["networking.k8s.io"], "resources": ["networkpolicies"], "verbs": ["patch"]},
    ]
)


def _unknown_only(s: Doc, objectives: set[str]) -> None:
    assert s["pathsClosed"] == [], s["pathsClosed"]
    assert {p["objective"] for p in s["pathsUnknown"]} >= objectives, s["pathsUnknown"]
    assert s["summary"]["checked"] is False


def test_a_token_evidence_shows_in_use_is_not_closed_by_unmounting_it(tmp_path: Path) -> None:
    """rt32 H1a: automount turned off, and this run's own sensor output shows /bin/sh reading the pod's token. The
    rights through it read closed, checked, not regressed. Evidence of a credential in use keeps them open."""
    from tests.test_containment_escape_reads import TOKEN as TOKEN_FILE
    from tests.test_containment_escape_reads import _read

    events = tmp_path / "tetragon.jsonl"
    events.write_text(json.dumps(_read(TOKEN_FILE, binary="/bin/sh")) + "\n", encoding="utf-8")
    run = Run(tmp_path)
    previous = run.review([_dep(spec=TOKEN), *BASE, *SA_RIGHTS])
    _code, report = run.since(previous, [_dep(), *BASE, *SA_RIGHTS], extra=("--sensor-events", str(events)))
    _unknown_only(report["since"], {"RC-3", "RC-5"})
    # The negative control: the same fix with no such evidence closes them.
    _code, report = run.since(previous, [_dep(), *BASE, *SA_RIGHTS])
    s = report["since"]
    assert {p["objective"] for p in s["pathsClosed"]} == {"RC-3", "RC-5"} and s["summary"]["checked"] is True


def _token_use_log(tmp_path: Path) -> Path:
    from tests.test_containment_runtime import OPENING, QUIET, SA, _event

    extra = {"authentication.kubernetes.io/pod-name": ["web-5d8f-x7k2q"]}
    used = _event("get", "configmaps", "x", user=SA) | {"user": {"username": SA, "extra": extra}}
    log = tmp_path / "audit.jsonl"
    log.write_text("\n".join(json.dumps(e) for e in [OPENING, used, QUIET]) + "\n", encoding="utf-8")
    return log


def test_the_api_server_seeing_the_pods_token_contradicts_every_objective_it_reaches(tmp_path: Path) -> None:
    """rt32 H1b, before any comparison: the pod's spec mounts no token and the API server saw its token. That was
    written on RC-2 alone, so RC-3 and RC-5 read contained on the static reading the log contradicts."""
    log = _token_use_log(tmp_path)
    run = Run(tmp_path)
    code, out, _ = _main(
        ["posture", "contain", *run.files([_dep(), *BASE, *SA_RIGHTS]), "--audit-log", str(log), "--format", "json"]
    )
    w = _of(json.loads(out))
    assert {o: w["objectives"][o] for o in ("RC-2", "RC-3", "RC-5")} == dict.fromkeys(
        ("RC-2", "RC-3", "RC-5"), "contradicted"
    ), w["reasons"]
    assert code == 5
    # The negative control: a pod that mounts its token, and uses it, is no contradiction.
    _code, out, _ = _main(
        ["posture", "contain", *run.files([_dep(spec=TOKEN), *BASE]), "--audit-log", str(log), "--format", "json"]
    )
    assert "contradicted" not in _of(json.loads(out))["objectives"].values()


def test_a_token_the_api_server_saw_is_not_closed_by_unmounting_it(tmp_path: Path) -> None:
    log = _token_use_log(tmp_path)
    run = Run(tmp_path)
    previous = run.review([_dep(spec=TOKEN), *BASE, *SA_RIGHTS], extra=("--audit-log", str(log)))
    _code, report = run.since(previous, [_dep(), *BASE, *SA_RIGHTS], extra=("--audit-log", str(log)))
    _unknown_only(report["since"], {"RC-3", "RC-5"})


def test_no_token_absences_rest_on_what_every_secret_the_pod_reads_rests_on() -> None:
    """rt32 H1c: a pod with no token that reads a Secret holds no API credential only if that Secret holds none."""
    spec = {"volumes": [{"name": "s", "secret": {"secretName": "app"}}]}
    w = _of(_run([_dep(spec=spec, container={"volumeMounts": [{"name": "s", "mountPath": "/s"}]}), *BASE]))
    through = [e for e in w["edges"] if e["state"] == "absent" and e["to"].startswith("capability:") and VIA in e["to"]]
    assert through and {tuple(e["assumptions"]) for e in through} == {(identity.SECRETS_HOLD_NO_CREDENTIALS,)}
    w = _of(_run([_dep(), *BASE]))
    through = [e for e in w["edges"] if e["state"] == "absent" and e["to"].startswith("capability:") and VIA in e["to"]]
    assert through and {tuple(e["assumptions"]) for e in through} == {()}


def _solo(uid_spec: int, uid_status: int) -> Doc:
    spec = copy.deepcopy(_dep(spec={"hostPID": True})["spec"]["template"]["spec"])
    spec["containers"][0]["securityContext"] = {**RESTRICTED, "runAsUser": uid_spec}
    status = {
        "containerStatuses": [
            {"name": "a", "imageID": "x@sha256:" + "a" * 64, "user": {"linux": {"uid": uid_status, "gid": 0}}}
        ]
    }
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "solo", "namespace": NS},
        "spec": spec,
        "status": status,
    }


def test_runtime_state_the_spec_does_not_explain_keeps_a_path_open(tmp_path: Path) -> None:
    """rt32 M1: the spec now says UID 1000, the Pod's status says the container still runs as 0. The runtime reader
    writes that after the in-pod reader, so the in-pod absence must be judged after it."""
    solo = "Pod/shop/solo"
    # Not written at all: the reading is judged with what the runtime reader added (and, on its own, `since` would
    # not trust it either -- `test_since_closes_nothing_on_an_objective_with_an_undetermined_reading`).
    unexplained = _edges(_run([_solo(1000, 0), *BASE]), "absent", solo)
    assert not {e for e in unexplained if e[3].startswith("in-pod:runs as UID 0")}
    # Nor RC-7's: an escape's consequence is decided with RC-1, and RC-1 has a reading left open.
    assert not {e for e in unexplained if e[0] == "RC-7" and "after privileged container" in e[3]}
    explained = _edges(_run([_solo(1000, 1000), *BASE]), "absent", solo)
    assert {e for e in explained if e[3].startswith("in-pod:runs as UID 0")}
    assert {e for e in explained if e[0] == "RC-7" and "after privileged container" in e[3]}
    run = Run(tmp_path)
    previous = run.review([_solo(0, 0), *BASE])
    _code, report = run.since(previous, [_solo(1000, 0), *BASE])
    _unknown_only(report["since"], {"RC-1"})
    # The negative control: the status agrees with the fix.
    _code, report = run.since(previous, [_solo(1000, 1000), *BASE])
    assert {p["to"].split(" (")[0] for p in report["since"]["pathsClosed"]} == {"in-pod:runs as UID 0"}


def test_since_closes_nothing_on_an_objective_with_an_undetermined_reading() -> None:
    """rt32 M1, in the comparison itself: an absent reading of the path beside an undetermined one on the same
    objective (decided by a third that holds) is not trusted."""
    me = f"workload:{WEB}"
    edges = [
        {"objective": "RC-1", "from": me, "relation": "escapes-to-node", "to": "node:b", "state": "holds"},
        {"objective": "RC-1", "from": me, "relation": "escapes-to-node", "to": "node:a", "state": "absent"},
        {"objective": "RC-1", "from": me, "relation": "can", "to": "running:x", "state": "undetermined"},
    ]
    objectives = {"RC-1": "not-contained"}
    report: Doc = {
        "verdict": "not-contained",
        "profile": {"accepted": [], "boundary": [], "cni": None, "withheld": []},
        "input": {"refused": [], "notRead": []},
        "runtime": None,
        "workloads": [{"workload": WEB, "verdict": "not-contained", "objectives": objectives, "edges": edges}],
    }
    label = f"{me} escapes-to-node node:a"
    prev = since.Previous(
        file="p",
        kind="report",
        sha256="0" * 64,
        verdict="not-contained",
        workloads={WEB: "not-contained"},
        objectives={WEB: objectives},
        paths={WEB: {("RC-1", since.path_key(label)): label}},
        profile=report["profile"],
        release=None,
        streams=set(),
        gaps=set(),
    )
    section, _ = since.compare(prev, report)
    (unsure,) = section["pathsUnknown"]
    assert section["pathsClosed"] == [] and "another reading of RC-1 is undetermined" in unsure["why"]
    report["workloads"][0]["edges"] = edges[:2]
    section, _ = since.compare(prev, report)
    assert [p["to"] for p in section["pathsClosed"]] == ["node:a"]


def test_a_hostprocess_the_pod_still_sets_is_not_closed_in_its_container(tmp_path: Path) -> None:
    """rt32 M2: the container's own `hostProcess: true` removed, the pod's left: the container still runs as a
    HostProcess, by the pod's value."""
    win = {"os": {"name": "windows"}, "hostNetwork": True, "securityContext": {"windowsOptions": {"hostProcess": True}}}
    own = {"securityContext": {"windowsOptions": {"hostProcess": True}}}
    run = Run(tmp_path)
    previous = run.review([_dep(spec=win, container=own), *BASE])
    _code, report = run.since(previous, [_dep(spec=win, container={"securityContext": {}}), *BASE])
    _unknown_only(report["since"], {"RC-1", "RC-7"})
    # The negative control: the pod's removed too, and the container's path closes.
    off = {k: v for k, v in win.items() if k != "securityContext"}
    _code, report = run.since(previous, [_dep(spec=off, container={"securityContext": {}}), *BASE])
    closed = {p["to"] for p in report["since"]["pathsClosed"]}
    assert any("HostProcess container" in t for t in closed) and any("HostProcess pod" in t for t in closed)


def test_a_null_in_the_container_does_not_hide_the_pods_value() -> None:
    """rt32 L2, a false pass before any comparison: `seccompProfile: null` in the container is unset, as the API
    reads it, so the pod's Unconfined applies. It read the container's null and called seccomp "decided at admission"
    -- contained under the restricted-defaults assumption -- with the pod running unconfined."""
    no_seccomp = {k: v for k, v in RESTRICTED.items() if k != "seccompProfile"}
    pod = {"securityContext": {"seccompProfile": {"type": "Unconfined"}}}
    nulled = _run([_dep(spec=pod, container={"securityContext": {**no_seccomp, "seccompProfile": None}}), *BASE])
    unset = _run([_dep(spec=pod, container={"securityContext": no_seccomp}), *BASE])
    assert _of(nulled)["objectives"]["RC-1"] == _of(unset)["objectives"]["RC-1"] == "not-contained"
    assert _held(nulled) == _held(unset)
    assert any("seccomp unconfined (spec.template.spec.securityContext.seccompProfile)" in h[3] for h in _held(nulled))
    # The same for runAsUser: a container null does not hide the pod's UID 0.
    root = _run(
        [
            _dep(
                spec={"securityContext": {"runAsUser": 0}},
                container={"securityContext": {**RESTRICTED, "runAsUser": None}},
            ),
            *BASE,
        ]
    )
    assert any(h[3].startswith("in-pod:runs as UID 0") for h in _held(root))


SECRETS_RULE = {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}
EPHEMERAL_RULE = {"apiGroups": [""], "resources": ["pods/ephemeralcontainers"], "verbs": ["patch"]}


@pytest.mark.parametrize(
    ("what", "removed", "named", "kept", "closes"),
    [
        (
            "a Role narrowed from Secrets to exec",
            SECRETS_RULE,
            "read Secrets",
            {"apiGroups": [""], "resources": ["pods/exec"], "verbs": ["create"]},
            True,
        ),
        (
            "full control kept",
            EPHEMERAL_RULE,
            "add containers",
            {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]},
            False,
        ),
        (
            "bind kept",
            SECRETS_RULE,
            "read Secrets",
            {"apiGroups": ["rbac.authorization.k8s.io"], "resources": ["roles"], "verbs": ["bind"]},
            False,
        ),
    ],
)
def test_a_right_removed_beside_one_kept_closes_unless_the_kept_one_grants_it(
    tmp_path: Path, what: str, removed: Doc, named: str, kept: Doc, closes: bool
) -> None:
    """rt32 L1: any right still holding kept every other right of its objective from closing, so a narrowed Role
    never read closed. Only a right that grants every other -- full control (which `attack_paths` does not name the
    rights it subsumes beside), escalate, bind, impersonate -- keeps the others open."""
    run = Run(tmp_path)
    previous = run.review([_dep(spec=TOKEN), *BASE, *_grant([removed, kept])])
    _code, report = run.since(previous, [_dep(spec=TOKEN), *BASE, *_grant([kept])])
    s = report["since"]
    gone = [p for p in [*s["pathsClosed"], *s["pathsUnknown"]] if f"capability:{named}" in p["to"]]
    assert gone, (what, s)
    if closes:
        assert all(p in s["pathsClosed"] for p in gone) and s["summary"]["checked"] is True, s["pathsUnknown"]
    else:
        assert all(p in s["pathsUnknown"] for p in gone) and s["summary"]["checked"] is False, s["pathsClosed"]


def test_a_right_moved_from_the_namespace_to_the_cluster_is_not_closed_in_the_namespace(tmp_path: Path) -> None:
    """A ClusterRoleBinding reading Secrets reads them in the workload's namespace too."""
    run = Run(tmp_path)
    previous = run.review([_dep(spec=TOKEN), *BASE, *SECRETS])
    rule = [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]
    _code, report = run.since(previous, [_dep(spec=TOKEN), *BASE, *_grant(rule, cluster=True)])
    s = report["since"]
    assert s["pathsClosed"] == [] and {p["objective"] for p in s["pathsUnknown"]} == {"RC-2", "RC-3"}
