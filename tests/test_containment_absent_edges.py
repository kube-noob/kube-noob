"""The in-pod and RBAC readers read each path class they decide closed by its own name (G526).

`--since` (G523) reads a previously proven path closed only on an edge of this run that reads that same path absent.
The network reader writes one per destination; the in-pod reader wrote "node:no escape route" and the RBAC reader
"capability:any escalation right", which name no path a previous review proved, so a real fix -- `privileged`
removed, a Role deleted -- read `unknown`, and `checked: false`. With its edges kept, each now also writes one absent
edge per path class it decided, named exactly as the edge that holds when the class is open.

The rules this file holds:

- **Nothing that was decided changes**: over every containment fixture, generated bundles and the cases below, with
  and without the profile's assumptions, every verdict, objective, reason, contradiction, ledger and exit code is the
  same with the absences written and without them; the only difference is absent edges, and none of them names a
  path another reading holds. The report `--format json` prints is the same bytes, and the SARIF and OSCAL documents
  are the same documents (an absent edge is no result).
- **Each absence is keyed as its open edge**: for every class, the edge a field writes when it opens the path and
  the absent edge it writes when it closes it have the same objective, from, relation and destination.
- **A fix closes the path**: `privileged` removed, `hostPID` removed, a Role deleted, a token no longer mounted --
  `closed`, `checked: true`, `regressed: false`.
- **Never an unknown turned absent**: a field of the wrong shape, an unread binding, an unexplained rule, an
  assumption the profile does not accept, an input nobody read -- no absence, and the path stays `unknown`.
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
from kube_noob.containment import assess, identity, inpod, profile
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


def _without_absences(monkeypatch: pytest.MonkeyPatch) -> None:
    """The readers as they were before G526: the call site in `assess` asks for absences; this refuses them."""
    real_inpod, real_identity = inpod.objectives, identity.objectives
    monkeypatch.setattr(assess.inpod, "objectives", lambda *a, **k: real_inpod(*a, **{**k, "absences": False}))
    monkeypatch.setattr(assess.identity, "objectives", lambda *a, **k: real_identity(*a, **{**k, "absences": None}))


def _prof(accepted: frozenset[str] = ALL) -> profile.Profile:
    return profile.Profile(accepted, None, "", ())


def _run(docs: list[Any], accepted: frozenset[str] = ALL, keep: bool = True) -> Doc:
    return assess.assess_documents(copy.deepcopy(docs), _prof(accepted), input_digest="d" * 64, keep_edges=keep)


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
def test_no_verdict_objective_reason_or_exit_code_changes_over_the_corpus(
    monkeypatch: pytest.MonkeyPatch, accepted: str
) -> None:
    absences_written = 0
    for name, text, own in _corpus():
        prof = _prof(own if accepted == "the bundle's own" else frozenset())
        with_absences = assess.assess_text(text, prof, keep_edges=True)
        plain = assess.assess_text(text, prof)
        with monkeypatch.context() as m:
            _without_absences(m)
            before = assess.assess_text(text, prof, keep_edges=True)
        # Everything but the edges is the same, field for field, and so is the report without its edges.
        assert _without_edges(with_absences) == _without_edges(before) == plain, name
        for now, was in zip(with_absences["workloads"], before["workloads"], strict=True):
            assert now["everyReason"] == was["everyReason"], (name, now["workload"])
            ids = {json.dumps(e, sort_keys=True) for e in now["edges"]}
            old = {json.dumps(e, sort_keys=True) for e in was["edges"]}
            added = [json.loads(e) for e in ids - old]
            assert old <= ids, (name, now["workload"])
            assert {e["state"] for e in added} <= {"absent"}, (name, now["workload"])
            # No absence names a path another reading of this workload holds or leaves undetermined.
            others = {e["id"] for e in was["edges"]}
            assert not {e["id"] for e in added} & others, (name, now["workload"])
            # An absence rests on nothing the profile did not accept: it would be a reason of its own.
            assert not {a for e in added for a in e["assumptions"]} - prof.closes, (name, now["workload"])
            absences_written += len(added)
    # The negative control is not vacuous: the corpus has absences to write.
    assert absences_written > 1000


def test_the_exit_codes_and_every_rendered_document_are_the_same_with_and_without_absences(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The report `--format json` prints carries no edges, so its bytes cannot move; SARIF and OSCAL keep every edge
    to read and must give no result, count or path for an absent one."""
    runs = 0
    for name, text, own in _fixture_bundles()[:3] + [(n, yaml.safe_dump_all(d), ALL) for n, d in CASES.items()]:
        m = tmp_path / f"{runs}.yaml"
        m.write_text(text, encoding="utf-8")
        p = tmp_path / f"{runs}.profile.yaml"
        body = {"apiVersion": profile.API_VERSION, "kind": profile.KIND, "spec": {"acceptedAssumptions": sorted(own)}}
        p.write_text(yaml.safe_dump(body), encoding="utf-8")
        runs += 1
        for flags in (["--format", "json"], ["--format", "sarif"], ["--oscal", "--format", "json"]):
            argv = ["posture", "contain", "-f", str(m), "--profile", str(p), *flags]
            code, out, _err = _main(argv)
            with monkeypatch.context() as mp:
                _without_absences(mp)
                code_before, out_before, _ = _main(argv)
            assert code == code_before, (name, flags)
            if "--oscal" in flags:
                # Each OSCAL document has its own uuids and time: compare what it says.
                now, was = json.loads(out), json.loads(out_before)
                assert _oscal_said(now) == _oscal_said(was), name
            else:
                assert out == out_before, (name, flags)
    assert runs > 10


def _oscal_said(doc: Doc) -> Any:
    text = json.dumps(doc, sort_keys=True)
    import re

    text = re.sub(r'"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"', '"<uuid>"', text)
    text = re.sub(r'"\d{4}-\d{2}-\d{2}T[^"]*"', '"<time>"', text)
    return json.loads(text)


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

    def review(self, docs: list[Any], accepted: frozenset[str] = ALL) -> Path:
        _code, out, err = _main(["posture", "contain", *self.files(docs, accepted), "--format", "json"])
        assert out, err
        path = self.root / f"previous{self.n}.json"
        path.write_text(out, encoding="utf-8")
        return path

    def since(self, previous: Path, docs: list[Any], accepted: frozenset[str] = ALL) -> tuple[int, Doc]:
        code, out, err = _main(
            ["posture", "contain", *self.files(docs, accepted), "--since", str(previous), "--format", "json"]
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


def test_without_kept_edges_nothing_is_written() -> None:
    """The report every other command reads is assessed without absences: they exist for `--since` and the exports."""
    plain = _run(CASES["contained"], keep=False)
    assert "edges" not in _of(plain)
    called: list[Any] = []
    real = inpod.objectives

    def spy(*a: Any, **k: Any) -> Any:
        called.append(k.get("absences"))
        return real(*a, **k)

    with pytest.MonkeyPatch.context() as m:
        m.setattr(assess.inpod, "objectives", spy)
        _run(CASES["contained"], keep=False)
        _run(CASES["contained"], keep=True)
    assert called == [False, True]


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
