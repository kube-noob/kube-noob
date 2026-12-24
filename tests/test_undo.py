"""Putting a change back without taking back what somebody else did (G637)."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from kube_noob import impact, undo
from kube_noob.cli import main
from kube_noob.debug.cluster import masked
from kube_noob.errors import ConfigError

Obj = dict[str, Any]


class Cluster(impact.LiveWorld):
    """What the API server holds, and what it does with the commands of a script."""

    source = "a cluster"

    def __init__(self, *objects: Obj) -> None:
        self.unread: dict[str, str] = {}
        self.rv = 100
        self.held: dict[tuple[str, str, str], Obj] = {}
        for o in [_o("Namespace", "kube-system", api="v1"), _o("Namespace", "shop", api="v1"), *objects]:
            self.put(o)

    def key(self, o: Obj) -> tuple[str, str, str]:
        return o["kind"], o["metadata"].get("namespace", ""), o["metadata"]["name"]

    def put(self, o: Obj) -> Obj:
        o, old = copy.deepcopy(o), self.held.get(self.key(o))
        self.rv += 1
        same = old is not None and old.get("spec") == o.get("spec")
        gen = 1 if old is None else old["metadata"]["generation"] + (not same)
        uid = old["metadata"]["uid"] if old else f"u{self.rv}"
        o["metadata"] |= {"resourceVersion": str(self.rv), "uid": uid, "generation": gen}
        self.held[self.key(o)] = o
        return o

    def get(self, kind: str, name: str, ns: str = "shop") -> Obj:
        return self.held[(kind, ns, name)]

    def edit(self, kind: str, name: str, ns: str = "shop", **spec: Any) -> None:
        o = copy.deepcopy(self.get(kind, name, ns))
        o["spec"] |= spec
        self.put(o)

    def items(self, resource: str, namespace: str | None = None) -> list[Obj]:
        kind = impact._KIND_OF.get(resource)
        return [masked(o) for (k, ns, _), o in self.held.items() if k == kind and namespace in (None, ns)]

    def run(self, r: Obj) -> None:
        for c in r["commands"]:
            words = c["run"]
            if "patch" in words:
                self._patch(words, json.loads(words[-1]))
            elif "create" in words:
                o = json.loads(c["stdin"])
                assert self.key(o) not in self.held, "the API server refuses to make what is there"
                self.put(o)
            else:
                parts, when = words[words.index("--raw") + 1].split("/"), json.loads(c["stdin"])["preconditions"]
                kind = impact._KIND_OF[parts[-2]]
                key = (kind, parts[parts.index("namespaces") + 1] if "namespaces" in parts[:-2] else "", parts[-1])
                meta = self.held[key]["metadata"]
                assert when == {"uid": meta["uid"], "resourceVersion": meta["resourceVersion"]}, "409"
                del self.held[key]

    def _patch(self, words: list[str], ops: list[Obj]) -> None:
        ns = words[words.index("-n") + 1] if "-n" in words else ""
        at = words.index("patch")
        key = (impact._KIND_OF[words[at + 1].split(".")[0]], ns, words[at + 2])
        o = copy.deepcopy(self.held[key])
        for op in ops:
            *way, last = [p.replace("~1", "/").replace("~0", "~") for p in op["path"].split("/")[1:]]
            here: Any = o
            for step in way:
                here = here[int(step)] if isinstance(here, list) else here[step]
            place: Any = int(last) if isinstance(here, list) and last != "-" else last
            if op["op"] == "test":
                assert here[place] == op["value"], "the API server refuses a patch whose test fails"
            elif op["op"] == "remove":
                del here[place]
            elif isinstance(here, list):
                if op["op"] == "replace":
                    here[place] = op["value"]
                else:
                    here.insert(len(here) if place == "-" else place, op["value"])
            else:
                assert op["op"] == "add" or place in here
                here[place] = op["value"]
        self.put(o)


def _o(kind: str, name: str, ns: str = "", api: str = "apps/v1", **rest: Any) -> Obj:
    meta = {"name": name, **({"namespace": ns} if ns else {}), **rest.pop("meta", {})}
    return {"apiVersion": api, "kind": kind, "metadata": meta, **rest}


def _web(**spec: Any) -> Obj:
    env = [{"name": "MODE", "value": "a"}, {"name": "DB_PASSWORD", "value": "hunter2"}]
    boxes = [{"name": "app", "image": "app:1", "env": env}, {"name": "log", "image": "log:1"}]
    template = {"metadata": {"labels": {"app": "web"}}, "spec": {"containers": boxes}}
    return _o("Deployment", "web", "shop", spec={"replicas": 3, "selector": {"matchLabels": {"app": "web"}},
                                                "template": template, **spec})  # fmt: skip


def _kept(c: Cluster, command: str, files: Any = None, by: str = undo.PERSON) -> Obj:
    text = json.dumps({"apiVersion": "v1", "kind": "List", "items": files if isinstance(files, list) else [files]})
    result, model = impact.study(command, lambda context: (c, context, "shop"), lambda names: [text])
    return undo.keep(result, model, by)


def _spec(o: Obj) -> Obj:
    return dict(o["spec"])


def test_a_scale_is_put_back_and_the_patch_names_the_state_it_was_made_for() -> None:
    c = Cluster(_web())
    kept = _kept(c, "kubectl scale deploy/web --replicas=0")
    c.edit("Deployment", "web", replicas=0)
    r = undo.undo([kept], c)
    assert (r["verdict"], r["back"]) == ("ready", ["Deployment shop/web: spec.replicas"])
    run = r["commands"][0]["run"]
    assert run[:6] == ["kubectl", "-n", "shop", "patch", "deployments.apps", "web"]
    assert json.loads(run[-1])[0] == {"op": "test", "path": "/metadata/generation", "value": 2}
    c.run(r)
    assert _spec(c.get("Deployment", "web"))["replicas"] == 3
    assert undo.undo([kept], c)["verdict"] == "nothing-to-do", "a second time there is nothing left"


def test_what_somebody_set_since_is_left_alone_and_named() -> None:
    c = Cluster(_web())
    kept = _kept(c, "kubectl scale deploy/web --replicas=0")
    c.edit("Deployment", "web", replicas=0)
    c.edit("Deployment", "web", replicas=5)
    c.get("Deployment", "web")["metadata"]["managedFields"] = [
        {
            "manager": "ops-bot",
            "operation": "Update",
            "time": "2026-12-24T10:00:00Z",
            "fieldsV1": {"f:spec": {"f:replicas": {}}},
        }
    ]
    r = undo.undo([kept], c)
    assert r["verdict"] == "conflict" and not r["commands"] and undo.exit_code(r) == 1
    assert "spec.replicas is neither" in r["conflicts"][0] and "ops-bot" in r["conflicts"][0]


def test_a_later_change_of_something_else_stays() -> None:
    c = Cluster(_web())
    kept = _kept(c, "kubectl set image deploy/web app=app:2")
    for image in ("app", "log"):
        o = copy.deepcopy(c.get("Deployment", "web"))
        next(b for b in o["spec"]["template"]["spec"]["containers"] if b["name"] == image)["image"] = f"{image}:2"
        c.put(o)
    r = undo.undo([kept], c)
    assert r["back"] == ["Deployment shop/web: spec.template.spec.containers[app].image"]
    c.run(r)
    boxes = _spec(c.get("Deployment", "web"))["template"]["spec"]["containers"]
    assert [b["image"] for b in boxes] == ["app:1", "log:2"]


def test_somebody_who_comes_in_between_makes_the_api_server_refuse_it() -> None:
    c = Cluster(_web())
    kept = _kept(c, "kubectl scale deploy/web --replicas=0")
    c.edit("Deployment", "web", replicas=0)
    r = undo.undo([kept], c)
    c.edit("Deployment", "web", paused=True)
    with pytest.raises(AssertionError, match="refuses a patch"):
        c.run(r)


def test_a_dropped_container_and_variable_come_back_to_their_places() -> None:
    c = Cluster(_web())
    was = copy.deepcopy(_spec(c.get("Deployment", "web")))
    boxes = copy.deepcopy(was["template"]["spec"]["containers"])
    boxes[1]["env"] = [{"name": "NEW", "value": "1"}]
    patch = json.dumps({"spec": {"template": {"spec": {"containers": [boxes[1]]}}}})
    kept = _kept(c, f"kubectl patch deploy web --type=merge -p '{patch}'")
    c.edit("Deployment", "web", template={**was["template"], "spec": {"containers": [boxes[1]]}})
    r = undo.undo([kept], c)
    # The container that went held a password, so it is not made up again.
    assert r["verdict"] == "partly" and "looks like a credential" in r["cannot"][0]
    plain = _web()
    plain["spec"]["template"]["spec"]["containers"][0]["env"].pop()
    c = Cluster(plain)
    kept = _kept(c, f"kubectl patch deploy web --type=merge -p '{patch}'")
    c.edit("Deployment", "web", template={**plain["spec"]["template"], "spec": {"containers": [boxes[1]]}})
    c.run(undo.undo([kept], c))
    assert _spec(c.get("Deployment", "web")) == plain["spec"]


def test_a_container_that_went_does_not_send_the_rest_to_its_neighbour() -> None:
    """A patch finds a container by its number, and that number moves when another is put back before it."""
    box = {n: {"name": n, "image": f"{n}:1"} for n in ("app", "log", "side")}
    box["log"]["args"] = ["-v"]
    old = _web(template={"metadata": {"labels": {"app": "web"}}, "spec": {"containers": list(box.values())}})
    c = Cluster(old)
    left = [{"name": "new", "image": "new:1"}, {"name": "log", "image": "log:2"}]
    patch = json.dumps({"spec": {"template": {"spec": {"containers": left}}}})
    kept = _kept(c, f"kubectl patch deploy web --type=merge -p '{patch}'")
    template = old["spec"]["template"]
    c.edit(
        "Deployment", "web", template={**template, "spec": {"containers": [*left, {"name": "mesh", "image": "m:1"}]}}
    )
    r = undo.undo([kept], c)
    c.run(r)
    boxes = _spec(c.get("Deployment", "web"))["template"]["spec"]["containers"]
    assert {b["name"]: b for b in boxes} == {**box, "mesh": {"name": "mesh", "image": "m:1"}}, "each has its own"


def test_what_two_commands_took_out_of_one_list_comes_back_in_its_order() -> None:
    names = ["a", "b", "c"]
    c = Cluster(_web(**_boxes([{"name": n, "image": "i"} for n in names])["spec"]))
    records = []
    for left in (["a", "c"], ["a"]):
        body = _boxes([{"name": n, "image": "i"} for n in left])
        records.append(_kept(c, f"kubectl patch deploy web --type=merge -p '{json.dumps(body)}'"))
        c.edit("Deployment", "web", **body["spec"])
    c.run(undo.undo(records, c))
    assert [b["name"] for b in _spec(c.get("Deployment", "web"))["template"]["spec"]["containers"]] == names


def test_the_last_container_is_not_taken_away() -> None:
    c = Cluster(_web(template={"metadata": {}, "spec": {"containers": [{"name": "app", "image": "app:1"}]}}))
    both = [{"name": "app", "image": "app:1"}, {"name": "new", "image": "new:1"}]
    kept = _kept(c, f"kubectl patch deploy web --type=merge -p '{json.dumps(_boxes(both))}'")
    c.edit("Deployment", "web", **_boxes(both[1:])["spec"])
    r = undo.undo([kept], c)
    assert r["verdict"] == "not-determined" and not r["commands"]


def _boxes(held: list[Obj]) -> Obj:
    return {"spec": {"template": {"metadata": {}, "spec": {"containers": held}}}}


def test_a_patch_that_scales_as_well_is_one_change() -> None:
    """The API server writes defaults into it, and those are not somebody else's."""
    c = Cluster(_web(replicas=0))
    boxes = [{"name": "app", "image": "app:2"}, {"name": "log", "image": "log:1"}]
    patch = {"spec": {"replicas": 2, **_boxes(boxes)["spec"]}}
    kept = _kept(c, f"kubectl patch deploy web --type=merge -p '{json.dumps(patch)}'")
    assert len(kept["changes"]) == 1
    boxes[1]["resources"] = {}
    c.edit("Deployment", "web", replicas=2, **_boxes(boxes)["spec"])
    assert undo.undo([kept], c)["conflicts"] == []


def test_a_change_of_labels_alone_is_kept_too() -> None:
    c = Cluster(_web())
    patch = json.dumps({"metadata": {"labels": {"team": "a"}, "annotations": {"example.com/n": "1"}}})
    kept = _kept(c, f"kubectl patch deploy web --type=merge -p '{patch}'")
    after = copy.deepcopy(c.get("Deployment", "web"))
    after["metadata"] |= {"labels": {"team": "a"}, "annotations": {"example.com/n": "1"}}
    c.put(after)
    c.run(undo.undo([kept], c))
    meta = c.get("Deployment", "web")["metadata"]
    assert not meta["labels"] and not meta["annotations"]


def test_a_value_like_a_password_is_never_written_down() -> None:
    c = Cluster(_web())
    doc = _kept(c, "kubectl delete deploy web")
    assert "hunter2" not in json.dumps(doc)
    other = copy.deepcopy(_web())
    other["spec"]["template"]["spec"]["containers"][0]["env"][1]["value"] = "correct horse"
    doc = _kept(c, "kubectl apply -f x.yaml", {**other, "spec": {**other["spec"], "replicas": 1}})
    assert "hunter2" not in json.dumps(doc) and "correct horse" not in json.dumps(doc)


def test_what_was_deleted_is_made_again_without_what_the_server_wrote() -> None:
    service = _o("Service", "web", "shop", "v1", spec={"selector": {"app": "web"}, "clusterIP": "10.0.0.7"})
    c = Cluster(service)
    kept = _kept(c, "kubectl delete svc web")
    del c.held[("Service", "shop", "web")]
    r = undo.undo([kept], c)
    made = json.loads(r["commands"][0]["stdin"])
    assert made["spec"] == service["spec"] and set(made["metadata"]) == {"name", "namespace"}
    assert "asks for its old address" in r["notes"][0]
    c.put(service)
    r = undo.undo([kept], c)
    assert r["verdict"] == "conflict" and "made again since" in r["conflicts"][0]


def test_a_volume_does_not_come_back() -> None:
    c = Cluster(_o("PersistentVolumeClaim", "data", "shop", "v1", spec={"volumeName": "pv1"}))
    kept = _kept(c, "kubectl delete pvc data")
    del c.held[("PersistentVolumeClaim", "shop", "data")]
    r = undo.undo([kept], c)
    assert r["verdict"] == "partly" and not r["commands"] and "an empty volume" in r["cannot"][0]


def test_what_the_command_made_is_deleted_only_as_it_was_made() -> None:
    c = Cluster()
    policy = _o(
        "NetworkPolicy", "deny", "shop", "networking.k8s.io/v1", spec={"podSelector": {}, "policyTypes": ["Ingress"]}
    )
    kept = _kept(c, "kubectl apply -f x.yaml", policy)
    c.put(policy)
    r = undo.undo([kept], c)
    path = "/apis/networking.k8s.io/v1/namespaces/shop/networkpolicies/deny"
    assert r["commands"][0]["run"][-3:] == [path, "-f", "-"]
    c.edit("NetworkPolicy", "deny", podSelector={"matchLabels": {"a": "b"}})
    assert "not the first one it had" in undo.undo([kept], c)["conflicts"][0]
    with pytest.raises(AssertionError, match="409"):
        c.run(r)


def test_a_default_of_the_server_is_not_somebody_elses_change() -> None:
    c = Cluster()
    service = _o("Service", "s", "shop", "v1", spec={"selector": {"app": "web"}, "ports": [{"port": 80}]})
    kept = _kept(c, "kubectl apply -f x.yaml", service)
    filled = copy.deepcopy(service)
    filled["spec"] |= {"clusterIP": "10.0.0.9", "ports": [{"port": 80, "protocol": "TCP", "targetPort": 80}]}
    c.put(filled)
    assert undo.undo([kept], c)["verdict"] == "not-determined", "nothing says who wrote it"
    mine = {"manager": "kubectl-client-side-apply", "operation": "Update", "time": "", "fieldsV1": {}}
    c.get("Service", "s")["metadata"]["managedFields"] = [mine]
    assert undo.undo([kept], c)["verdict"] == "ready"
    c.get("Service", "s")["metadata"]["managedFields"] = [mine, {**mine, "manager": "ops-bot"}]
    assert "ops-bot" in undo.undo([kept], c)["conflicts"][0]


def test_labels_are_compared_since_no_generation_tells_of_them() -> None:
    c = Cluster()
    level = "pod-security.kubernetes.io/enforce"
    kept = _kept(c, f"kubectl label ns shop {level}=restricted")
    space = copy.deepcopy(c.get("Namespace", "shop", ""))
    c.put({**space, "metadata": {**space["metadata"], "labels": {level: "restricted", "team": "a"}}})
    r = undo.undo([kept], c)
    c.run(r)
    assert c.get("Namespace", "shop", "")["metadata"]["labels"] == {"team": "a"}
    c.put({**space, "metadata": {**space["metadata"], "labels": {level: "baseline"}}})
    assert undo.undo([kept], c)["verdict"] == "conflict"


def test_a_label_comes_back_where_no_label_is_left() -> None:
    level = "pod-security.kubernetes.io/enforce"
    c = Cluster()
    space = copy.deepcopy(c.get("Namespace", "shop", ""))
    c.put({**space, "metadata": {**space["metadata"], "labels": {level: "restricted"}}})
    kept = _kept(c, f"kubectl label ns shop {level}-")
    bare = {k: v for k, v in space["metadata"].items() if k != "labels"}
    c.put({**space, "metadata": bare})
    c.run(undo.undo([kept], c))
    assert c.get("Namespace", "shop", "")["metadata"]["labels"] == {level: "restricted"}


def test_a_binding_with_the_group_the_server_writes_is_as_the_change_left_it() -> None:
    group = "rbac.authorization.k8s.io"
    role = _o("Role", "r", "shop", f"{group}/v1", rules=[{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}])
    bob, eve = ({"kind": "User", "name": n} for n in ("bob", "eve"))
    ref = {"apiGroup": group, "kind": "Role", "name": "r"}
    full = [{**u, "apiGroup": group} for u in (bob, eve)]
    binding = _o("RoleBinding", "b", "shop", f"{group}/v1", roleRef=ref, subjects=full[:1])
    everything = [_o(k, "z", ns, f"{group}/v1", roleRef={**ref, "name": "z"}, rules=[])
                  for k, ns in (("ClusterRole", ""), ("ClusterRoleBinding", ""))]  # fmt: skip
    c = Cluster(role, binding, *everything)
    kept = _kept(c, "kubectl apply -f x.yaml", {**binding, "subjects": [bob, eve]})
    c.put({**binding, "subjects": full})
    r = undo.undo([kept], c)
    assert r["verdict"] == "ready", r["conflicts"]
    c.run(r)
    assert c.get("RoleBinding", "b")["subjects"] == full[:1]


def test_a_drain_is_an_uncordon() -> None:
    c = Cluster(_o("Node", "n1", api="v1", spec={}), _o("Node", "n2", api="v1", spec={}))
    kept = _kept(c, "kubectl drain n1 --force --ignore-daemonsets")
    c.edit("Node", "n1", "", unschedulable=True)
    r = undo.undo([kept], c)
    c.run(r)
    assert "unschedulable" not in c.get("Node", "n1", "")["spec"]


def test_several_changes_of_an_agent_are_put_back_as_one() -> None:
    c = Cluster(_web())
    first = _kept(c, "kubectl scale deploy/web --replicas=0", by=undo.HOOK)
    c.edit("Deployment", "web", replicas=0)
    second = _kept(c, "kubectl scale deploy/web --replicas=9", by=undo.HOOK)
    c.edit("Deployment", "web", replicas=9)
    r = undo.undo([first, second], c)
    c.run(r)
    assert _spec(c.get("Deployment", "web"))["replicas"] == 3
    # And with somebody else in between, each value is compared.
    c = Cluster(_web())
    first = _kept(c, "kubectl scale deploy/web --replicas=0")
    c.edit("Deployment", "web", replicas=0)
    c.edit("Deployment", "web", paused=True)
    second = _kept(c, "kubectl scale deploy/web --replicas=9")
    c.edit("Deployment", "web", replicas=9)
    c.run(undo.undo([first, second], c))
    assert _spec(c.get("Deployment", "web"))["replicas"] == 3 and _spec(c.get("Deployment", "web"))["paused"] is True


def test_changes_that_make_and_delete_one_thing_are_not_mixed() -> None:
    c = Cluster(_web())
    first = _kept(c, "kubectl scale deploy/web --replicas=0")
    c.edit("Deployment", "web", replicas=0)
    second = _kept(c, "kubectl delete deploy web")
    del c.held[("Deployment", "shop", "web")]
    r = undo.undo([first, second], c)
    assert r["verdict"] == "conflict" and "one at a time" in r["conflicts"][0]


def test_an_object_made_anew_or_gone_is_another_one() -> None:
    c = Cluster(_web())
    kept = _kept(c, "kubectl scale deploy/web --replicas=0")
    del c.held[("Deployment", "shop", "web")]
    assert "was deleted since" in undo.undo([kept], c)["conflicts"][0]
    c.put(_web(replicas=0))
    assert "another object" in undo.undo([kept], c)["conflicts"][0]


@pytest.mark.parametrize(
    "command", ["kubectl rollout restart deploy/web", "kubectl delete ns shop", "kubectl get pods"]
)
def test_what_cannot_be_put_back_is_said_and_not_kept(command: str) -> None:
    with pytest.raises(undo.UndoError, match="nothing to keep"):
        _kept(Cluster(_web()), command)


def test_a_config_map_in_the_same_files_is_said() -> None:
    config = _o("ConfigMap", "c", "shop", "v1", data={"a": "b"})
    c = Cluster(_web())
    plain = _web(replicas=1)
    plain["spec"]["template"]["spec"]["containers"][0]["env"][1]["value"] = "hunter2"
    kept = _kept(c, "kubectl apply -f x.yaml", [plain, config])
    c.edit("Deployment", "web", replicas=1)
    r = undo.undo([kept], c)
    assert r["verdict"] == "partly" and "ConfigMap shop/c is applied too" in r["cannot"][0] and r["commands"]


def test_another_cluster_is_refused() -> None:
    kept = _kept(Cluster(_web()), "kubectl scale deploy/web --replicas=0")
    other = Cluster(_web())
    other.held[("Namespace", "", "kube-system")]["metadata"]["uid"] = "else"
    with pytest.raises(ConfigError, match="another cluster"):
        undo.undo([kept], other)


def test_the_shelf_keeps_it_for_its_owner_and_notices_an_edit(tmp_path: Path) -> None:
    shelf = undo.Shelf(tmp_path)
    kept = _kept(Cluster(_web()), "kubectl scale deploy/web --replicas=0")
    shelf.put(kept)
    path = tmp_path / "undo" / f"{kept['id']}.json"
    assert path.stat().st_mode & 0o077 == 0 and shelf.last() == kept["id"] and shelf.load(kept["id"]) == kept
    path.write_text(path.read_text().replace('"replicas"', '"replica"'))
    with pytest.raises(undo.UndoError, match="changed after it was kept"):
        shelf.load(kept["id"])
    assert shelf.all() == []
    for bad in ("../../etc/passwd", "0" * 12):
        with pytest.raises(ConfigError):
            shelf.load(bad)


def test_the_script_is_one_a_shell_reads_whatever_the_names_hold(tmp_path: Path) -> None:
    evil = "a'; touch pwned; '$(touch pwned)`touch pwned`"
    web = _web()
    web["spec"]["template"]["metadata"]["annotations"] = {"note": evil}
    web["spec"]["template"]["spec"]["containers"][0]["env"].pop()
    c = Cluster(web, _o("Service", "s", "shop", "v1", spec={"selector": {"x": evil}}))
    patch = json.dumps({"spec": {"template": {"metadata": {"annotations": {"note": "KUBE_NOOB_END"}}}}})
    docs = [_kept(c, f"kubectl patch deploy web --type=merge -p '{patch}'"), _kept(c, "kubectl delete svc s")]
    template = copy.deepcopy(web["spec"]["template"])
    template["metadata"]["annotations"]["note"] = "KUBE_NOOB_END"
    c.edit("Deployment", "web", template=template)
    del c.held[("Service", "shop", "s")]
    r = undo.undo(docs, c)
    text = undo.script(r)
    fake = tmp_path / "bin" / "kubectl"
    fake.parent.mkdir()
    fake.write_text(
        '#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done >> args\ncase "$*" in *"-f -"*) cat >> stdin;; esac\n'
    )
    fake.chmod(0o755)
    (tmp_path / "undo.sh").write_text(text)
    env = {"PATH": f"{fake.parent}:/usr/bin:/bin"}
    subprocess.run([shutil.which("sh") or "/bin/sh", "undo.sh"], cwd=tmp_path, env=env, check=True, timeout=30)
    assert not (tmp_path / "pwned").exists()
    assert json.loads((tmp_path / "stdin").read_text())["spec"]["selector"]["x"] == evil
    given = next(json.loads(x) for x in (tmp_path / "args").read_text().split("\n") if x.startswith("[{"))
    assert given[-1]["value"] == evil


def test_the_command(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    c = Cluster(_web())
    monkeypatch.setenv("KUBE_NOOB_DATA_DIR", str(tmp_path))
    monkeypatch.setattr("kube_noob.cli._live_world", lambda s, context: (c, context, "shop"))
    assert main(["undo", "--list"]) == 0 and "nothing is kept" in capsys.readouterr().out
    assert main(["--cluster-enabled", "undo"]) == 2
    assert main(["--cluster-enabled", "plan", "--keep-undo", "kubectl scale deploy/web --replicas=0"]) == 0
    assert "what it takes to undo it is kept" in capsys.readouterr().out
    c.edit("Deployment", "web", replicas=0)
    assert main(["undo"]) == 2, "the cluster is only read when that is asked for"
    assert main(["--cluster-enabled", "undo"]) == 0
    assert "puts back" in capsys.readouterr().out
    assert main(["--cluster-enabled", "undo", "--script"]) == 0
    out = capsys.readouterr()
    assert out.out.startswith("#!/bin/sh\n") and "kubectl -n shop patch" in out.out and "puts back" in out.err
    assert main(["--cluster-enabled", "undo", "--agent"]) == 2, "none of them was an agent's"
    assert main(["undo", "--since", "2h"]) == 2 and main(["undo", "--list", "--script"]) == 2
    assert main(["--cluster-enabled", "plan", "--keep-undo", "kubectl rollout restart deploy/web"]) in (0, 1, 5)
    assert "nothing is kept to undo it" in capsys.readouterr().err
