"""`kube-noob prove`: a prediction is held to what the cluster then did (G616).

The cluster here answers like the read-only backend, with Endpoints worked out from its pods. The same is done on real
clusters by scripts/plan_kind_test.py."""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from kube_noob import impact, proof
from kube_noob.cli import main
from tests.test_plan_impact import Cluster, _o, _pod, shop

Obj = dict[str, Any]
Step = Callable[["Live"], None]


class Live(Cluster):
    """A cluster that changes: Endpoints follow the pods, and steps can run between two readings."""

    def __init__(self, objects: list[Obj] | None = None, refuse: set[str] | None = None) -> None:
        super().__init__([*(shop() if objects is None else objects), _o("Namespace", "kube-system", None)], refuse)
        self.steps: list[Step] = []

    def get(self, resource: str, name: str | None = None, namespace: str | None = None, **kw: Any) -> Obj:
        if resource == "endpoints" and resource not in self.refuse:
            return {"kind": "EndpointsList", "items": [self.endpoints(s) for s in self.all("Service", namespace)]}
        return super().get(resource, name, namespace, **kw)

    def all(self, kind: str, namespace: str | None = None) -> list[Obj]:
        return [o for o in self.objects if o["kind"] == kind and namespace in {None, o["metadata"].get("namespace")}]

    def endpoints(self, s: Obj) -> Obj:
        ns, want = s["metadata"]["namespace"], s["spec"]["selector"].items()
        up = [p for p in self.all("Pod", ns) if want <= p["metadata"]["labels"].items() and impact._ready(p)]
        subsets = [{"addresses": [{"ip": "10.0.0.1"}] * len(up)}] if up else []
        return {"kind": "Endpoints", "metadata": {"name": s["metadata"]["name"], "namespace": ns}, "subsets": subsets}

    def drop(self, kind: str, *names: str) -> None:
        self.objects = [o for o in self.objects if not (o["kind"] == kind and o["metadata"]["name"] in names)]

    def one(self, kind: str, name: str) -> Obj:
        return next(o for o in self.objects if o["kind"] == kind and o["metadata"]["name"] == name)


def promise(world: Live, command: str) -> Obj:
    result, model = impact.study(command, lambda _: (impact.LiveWorld(world), "here", "shop"))
    return proof.promise(result, model)


def settle(doc: Obj, world: Live, wait: float = 10) -> Obj:
    now = [0.0]

    def sleep(seconds: float) -> None:
        now[0] += seconds
        if world.steps:
            world.steps.pop(0)(world)

    return proof.settle(doc, lambda: impact.LiveWorld(world), wait, lambda: now[0], sleep)


WEB = ("web-1-a", "web-1-b", "web-1-c")
TO_ZERO = "kubectl scale deploy/web --replicas=0"


def scaled(world: Live, count: int = 0) -> None:
    world.one("Deployment", "web")["spec"]["replicas"] = count
    world.drop("Pod", *WEB[count:])


def test_a_promise_that_came_true_is_held() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    assert [c["name"] for c in doc["claims"]["dark"]] == ["web"]
    assert [c["name"] for c in doc["claims"]["keeps"]] == ["db"]
    scaled(world)
    out = settle(doc, world)
    assert (out["outcome"], proof.exit_code(out), out["why"]) == ("held", 0, [])
    assert out["held"] == 5, "three pods stopped, one Service dark, one still answering"


def test_what_takes_a_moment_is_waited_for() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    world.one("Deployment", "web")["spec"]["replicas"] = 0
    world.steps = [lambda w: w.drop("Pod", "web-1-a"), lambda w: w.drop("Pod", "web-1-b", "web-1-c")]
    assert settle(doc, world)["outcome"] == "held"


def test_harm_plan_did_not_name_is_a_miss() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    world.drop("Pod", "db-0", "db-1")
    out = settle(doc, world)
    assert (out["outcome"], proof.exit_code(out)) == ("wrong", 1)
    assert out["why"] == ["Service shop/db answered before and does not now, unforeseen"]


def test_harm_plan_named_that_did_not_come_is_a_miss() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    world.one("Deployment", "web")["spec"]["replicas"] = 0
    out = settle(doc, world)
    assert out["outcome"] == "wrong"
    assert any("Service shop/web was to go dark and answers" in w for w in out["why"])
    assert any("pod shop/web-1-a was to stop" in w for w in out["why"])


def test_a_state_that_is_passing_does_not_settle_it() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    world.steps = [lambda w: w.drop("Pod", "db-0", "db-1")]
    assert settle(doc, world)["outcome"] == "wrong", "the second reading saw what the first did not"


def test_a_command_that_did_not_run_is_not_scored() -> None:
    world = Live()
    out = settle(promise(world, TO_ZERO), world)
    assert (out["outcome"], proof.exit_code(out)) == ("not-settled", 5)
    assert "does not ask for 0 pods" in out["why"][0]


def test_another_cluster_settles_nothing() -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    world.one("Namespace", "kube-system")["metadata"]["uid"] = "other"
    assert settle(doc, world)["why"] == ["this is another cluster"]
    world.drop("Namespace", "kube-system")
    assert settle(doc, world)["outcome"] == "not-settled"


@pytest.mark.parametrize("resource", ["pods", "endpoints", "services", "deployments", "namespaces"])
def test_what_cannot_be_read_is_not_held(resource: str) -> None:
    world = Live()
    doc = promise(world, TO_ZERO)
    scaled(world)
    world.refuse = {resource}
    assert settle(doc, world)["outcome"] == "not-settled"


def test_scaling_down_counts_the_pods_that_went() -> None:
    line = "kubectl scale deploy/web --replicas=2"
    for left, want in ((2, "held"), (1, "wrong"), (3, "wrong")):
        world = Live()
        doc = promise(world, line)
        scaled(world, left)
        world.one("Deployment", "web")["spec"]["replicas"] = 2
        assert settle(doc, world)["outcome"] == want, left


def _renew(world: Live, *names: str, ready: bool = True) -> None:
    for n in names:
        p = world.one("Pod", n)
        p["metadata"] = {**p["metadata"], "uid": f"new-{n}"}
        p["status"]["conditions"][0]["status"] = str(ready)


def test_a_restart_is_held_when_every_pod_is_new_and_the_service_answers() -> None:
    line = "kubectl rollout restart deploy/web"

    def restarted(world: Live) -> None:
        impact_path = world.one("Deployment", "web")["spec"].setdefault("template", {}).setdefault("metadata", {})
        impact_path["annotations"] = {"kubectl.kubernetes.io/restartedAt": "2026-12-23T00:00:00Z"}

    for names, ready, want in ((WEB, True, "held"), (WEB[:2], True, "wrong"), (WEB, False, "wrong")):
        world = Live()
        doc = promise(world, line)
        restarted(world)
        _renew(world, *names, ready=ready)
        assert settle(doc, world)["outcome"] == want, (names, ready)
    world = Live()
    assert "was not restarted" in settle(promise(world, line), world)["why"][0]


def test_a_gap_that_nobody_watched_is_said_and_not_claimed() -> None:
    world = Live()
    world.drop("Pod", "web-1-b", "web-1-c")
    doc = promise(world, "kubectl delete pod web-1-a")
    assert [g["name"] for g in doc["claims"]["gaps"]] == ["web"]
    _renew(world, "web-1-a")
    out = settle(doc, world)
    assert out["outcome"] == "held" and "Service shop/web" in out["notSeen"][0]


def test_volumes_that_go_and_stay() -> None:
    def deleted(world: Live) -> None:
        world.drop("PersistentVolumeClaim", "data-db-0", "data-db-1")
        world.drop("PersistentVolume", "pv-0")

    line = "kubectl delete pvc data-db-0 data-db-1"
    world = Live()
    world.drop("Pod", "db-0", "db-1")
    doc = promise(world, line)
    assert [v["name"] for v in doc["claims"]["lost"]] == ["pv-0"]
    assert [v["name"] for v in doc["claims"]["kept"]] == ["pv-1"]
    deleted(world)
    assert settle(doc, world)["outcome"] == "held"
    world.drop("PersistentVolume", "pv-1")
    assert settle(doc, world)["why"] == ["volume pv-1 was to be kept and is gone"]


def test_a_drain_is_told_by_its_node() -> None:
    world = Live()
    world.objects.append(_o("Node", "n1", None, spec={}))
    doc = promise(world, "kubectl drain n1 --ignore-daemonsets")
    assert "is not cordoned" in settle(doc, world)["why"][0]
    world.one("Node", "n1")["spec"]["unschedulable"] = True
    _renew(world, *WEB, "worker-1-a")
    assert settle(doc, world)["outcome"] == "held"
    with pytest.raises(proof.ProofError, match="cordoned already"):
        promise(world, "kubectl drain n1 --ignore-daemonsets")


@pytest.mark.parametrize(
    ("line", "why"),
    [
        ("kubectl get pods", "not one plan models"),
        ("kubectl delete deploy nothing", "names nothing"),
        ("kubectl scale deploy/web --replicas=3", "names nothing"),
        ("kubectl delete ns kube-system", "refused or hangs"),
        ("kubectl drain n9", "nothing to promise|could not be read"),
    ],
)
def test_no_promise_where_nothing_could_be_checked(line: str, why: str) -> None:
    with pytest.raises(proof.ProofError, match=why):
        promise(Live(), line)


@pytest.mark.parametrize("resource", ["endpoints", "namespaces"])
def test_no_promise_when_what_checks_it_cannot_be_read(resource: str) -> None:
    with pytest.raises(proof.ProofError):
        promise(Live(refuse={resource}), TO_ZERO)


# -- the record -----------------------------------------------------------------------------------------------------


def _entry(book: proof.Book, name: str, outcome: str = "held", verdict: str = "allow") -> Obj:
    world = Live()
    doc = promise(world, TO_ZERO)
    doc = {**{k: v for k, v in doc.items() if k != "id"}, "command": name, "verdict": verdict}
    doc = {"id": proof.digest_of(doc)[:12], **doc}
    book.keep(doc)
    out = {"promise": doc["id"], "command": name, "verdict": verdict, "outcome": outcome, "held": 1, "why": ["w"]}
    return book.settle(doc, out)


def test_the_score_counts_misses_and_not_what_plan_had_not_determined(tmp_path: Path) -> None:
    book = proof.Book(tmp_path)
    for name, outcome, verdict in (("a", "held", "allow"), ("b", "wrong", "deny"), ("c", "held", "not-determined")):
        _entry(book, name, outcome, verdict)
    score = proof.track(*book.entries())
    assert (score["held"], score["scored"], score["broken"]) == (1, 2, None)
    assert score["clusters"][0]["notScored"] == 1
    assert [m["command"] for m in score["misses"]] == ["b"]
    assert "1 of 2" in proof.track_text(score) and "MISS" in proof.track_text(score)


def test_hostile_text_in_the_record_reaches_no_terminal(
    live: Live, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _entry(proof.Book(tmp_path / "data"), "kubectl\u202e delete\x1b[2J ns\nMISS forged", "wrong")
    for args in (["prove", "--record"], ["--format", "json", "prove", "--record"]):
        assert main(args) == 0
        out = capsys.readouterr().out
        assert "\u202e" not in out and "\x1b" not in out
    assert main(["prove", "--record"]) == 0
    assert not any(line.startswith("MISS forged") for line in capsys.readouterr().out.splitlines())


@pytest.mark.parametrize("edit", ["drop", "change", "cut", "swap"])
def test_a_record_that_was_edited_says_so(tmp_path: Path, edit: str) -> None:
    book = proof.Book(tmp_path)
    for name, outcome in (("a", "held"), ("b", "wrong"), ("c", "held")):
        _entry(book, name, outcome)
    path = book.dir / proof.RECORD
    lines = path.read_text().splitlines()
    if edit == "drop":
        lines.pop(1)
    elif edit == "change":
        lines[1] = lines[1].replace('"wrong"', '"held"')
    elif edit == "cut":
        lines[2] = lines[2][:40]
    else:
        lines[0], lines[1] = lines[1], lines[0]
    path.write_text("\n".join(lines) + "\n")
    entries, broken = book.entries()
    assert broken and len(entries) < 3
    with pytest.raises(proof.ProofError, match="Nothing was added"):
        _entry(book, "d")


def test_a_promise_counts_once_and_one_that_held_is_forgotten(tmp_path: Path) -> None:
    book = proof.Book(tmp_path)
    first = _entry(book, "a")
    assert not list(book.dir.glob("*.json"))
    assert _entry(book, "b", "wrong")["after"] == first["digest"]
    assert len(list(book.dir.glob("*.json"))) == 1
    doc = book.load(book.entries()[0][1]["promise"])
    again = {"promise": doc["id"], "command": "b", "verdict": "allow", "outcome": "held", "held": 9, "why": []}
    assert book.settle(doc, again)["outcome"] == "wrong" and len(book.entries()[0]) == 2


def test_a_promise_that_was_edited_proves_nothing(tmp_path: Path) -> None:
    book = proof.Book(tmp_path)
    doc = promise(Live(), TO_ZERO)
    path = book.keep(doc)
    assert path.stat().st_mode & 0o077 == 0 and book.dir.stat().st_mode & 0o077 == 0
    path.write_text(path.read_text().replace('"db"', '"xx"', 1))
    with pytest.raises(proof.ProofError, match="changed after it was made"):
        book.load(doc["id"])


# -- a miss as a case -----------------------------------------------------------------------------------------------

LINES = [
    TO_ZERO,
    "kubectl scale deploy/web --replicas=1",
    "kubectl scale sts db --replicas=1",
    "kubectl delete pod web-1-a",
    "kubectl delete sts db",
    "kubectl delete svc web db",
    "kubectl delete pvc data-db-0",
    "kubectl delete deploy --all",
    "kubectl rollout restart deploy/web",
    "kubectl delete ns shop",
]


@pytest.mark.parametrize("line", LINES)
def test_a_case_gives_the_same_answer_and_holds_no_name(line: str, tmp_path: Path) -> None:
    world = Live()
    world.objects.append(_pod("web-1-z", None, {"app": "secretive", "team": "payments"}))
    doc = promise(world, line)
    assert "none" not in doc["case"], doc["case"]
    entry = {"why": ["Service shop/web answered before and does not now, unforeseen"]}
    text = proof.case_text(doc, entry)
    for name in ("shop", "web", "worker", "debug", "secretive", "payments", "example", "data", "team"):
        assert not re.search(rf"(?<![a-z]){name}(?![a-z])", text), name
    f = tmp_path / "case.yaml"
    f.write_text(text)
    want = {"allow": 0, "deny": 1}.get(doc["verdict"], 5)
    assert main(["plan", "-f", str(f), "--complete", doc["case"]["command"]]) == want


def test_every_text_field_of_an_object_is_renamed_or_left_out() -> None:
    """Whatever stands in a field, only a word of the API survives, so a new field cannot leak what it holds."""

    def fill(shape: Any) -> Any:
        if isinstance(shape, dict):
            return {**{k: fill(v) for k, v in shape.items()}, "unknownField": "hunter2"}
        if isinstance(shape, list):
            return [fill(shape[0])]
        if shape in {"map", "marks", "selector"}:
            return {"hunter2": "hunter2", "helm.sh/resource-policy": "hunter2"}
        return "hunter2"

    out = json.dumps(proof._Names().reduce(fill(proof._FIELDS), proof._FIELDS))
    assert "hunter2" not in out and "unknownField" not in out


# -- the commands ---------------------------------------------------------------------------------------------------


@pytest.fixture
def live(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Live:
    from kube_noob.debug import cluster

    world = Live()
    world.current = lambda: ("here", "shop")  # type: ignore[attr-defined]
    monkeypatch.setattr(cluster, "get_backend", lambda settings: world)
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(proof.time, "sleep", lambda _: None)
    return world


def _run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, Any, str]:
    code = main(["--format", "json", *args])
    got = capsys.readouterr()
    return code, json.loads(got.out) if got.out.strip().startswith("{") else got.out, got.err


def test_plan_prove_and_the_record(live: Live, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    code, made, _ = _run(capsys, "--cluster-enabled", "plan", "--promise", TO_ZERO)
    assert code == 1 and re.fullmatch("[0-9a-f]{12}", made["promise"])
    assert _run(capsys, "prove")[0] == 2, "the cluster is only read when that is asked for"
    assert _run(capsys, "--cluster-enabled", "prove", "--wait", "0")[1]["outcome"] == "not-settled"
    scaled(live)
    assert _run(capsys, "--cluster-enabled", "prove")[:1] == (0,)
    assert _run(capsys, "prove", made["promise"])[1]["outcome"] == "held", "settled once, it is read from the record"
    assert _run(capsys, "--cluster-enabled", "prove")[0] == 2, "no promise is open"

    code, made, _ = _run(capsys, "--cluster-enabled", "plan", "--promise", "kubectl delete pod debug")
    live.drop("Pod", "debug", "db-0", "db-1")
    assert _run(capsys, "--cluster-enabled", "prove", "--wait", "0")[0] == 1
    code, score, _ = _run(capsys, "prove", "--record")
    assert (code, score["held"], score["scored"], len(score["misses"])) == (0, 1, 2, 1)
    case = tmp_path / "case.yaml"
    assert main(["prove", made["promise"], "--case", str(case)]) == 0
    assert "# seen: a Service answered before" in case.read_text() and "debug" not in case.read_text()
    assert main(["prove", made["promise"], "--case", str(case)]) == 2, "it does not overwrite"
    capsys.readouterr()
    (tmp_path / "data" / "promises" / proof.RECORD).write_text("{}\n")
    assert _run(capsys, "prove", "--record")[0] == 5


def test_no_promise_is_said_and_the_answer_stands(live: Live, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = _run(capsys, "--cluster-enabled", "plan", "--promise", "kubectl delete ns kube-system")
    assert code == 1 and out["promise"] is None and "no promise is kept" in err


@pytest.mark.parametrize(
    "args",
    [
        ["prove", "../../etc/passwd"],
        ["prove", "0123456789ab"],
        ["prove", "--case", "x"],
        ["prove", "0123456789ab", "--case", "x"],
        ["prove", "--record", "0123456789ab"],
        ["prove", "--wait", "-1"],
        ["prove", "--wait", "nan"],
    ],
)
def test_usage_errors(live: Live, args: list[str]) -> None:
    try:
        assert main(["--cluster-enabled", *args]) == 2
    except SystemExit as exc:
        assert exc.code == 2


def test_the_objects_are_not_changed_by_looking() -> None:
    world = Live()
    before = copy.deepcopy(world.objects)
    promise(world, TO_ZERO)
    assert world.objects == before
