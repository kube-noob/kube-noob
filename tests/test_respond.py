"""What to do about a pod that somebody else may be in (G645)."""

from __future__ import annotations

import json
import shlex
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from kube_noob import impact, respond
from kube_noob.cli import main
from kube_noob.containment import runtime

Obj = dict[str, Any]
UID = "aaaabbbb-0000-0000-0000-000000000001"
RBAC = "rbac.authorization.k8s.io/v1"
WHO = "system:serviceaccount:shop:web"


def _o(kind: str, name: str, ns: str = "shop", api: str = "v1", **rest: Any) -> Obj:
    meta = {"name": name, "uid": f"u-{name}", **({"namespace": ns} if ns else {}), **rest.pop("meta", {})}
    return {"apiVersion": api, "kind": kind, "metadata": meta, **rest}


def _pod(name: str = "web-1", owner: str = "ReplicaSet", node: str = "n1", ns: str = "shop", **spec: Any) -> Obj:
    ref = [{"kind": owner, "name": "web", "controller": True}]
    box = {"name": "app", "image": "web:1", **spec.pop("box", {})}
    token = {"name": "t", "projected": {"sources": [{"serviceAccountToken": {}}]}}
    meta = {"uid": UID if name == "web-1" else f"u-{name}", "labels": {"app": "web"}, "ownerReferences": ref}
    held = {"serviceAccountName": "web", "nodeName": node, "containers": [box], "volumes": [token], **spec}
    status = {"phase": "Running", "podIP": "10.1.0.9", "startTime": "2026-12-24T10:00:00Z"}
    return _o("Pod", name, ns, meta=meta, spec=held, status=status)


def _policy(name: str, selector: Any, **spec: Any) -> Obj:
    return _o("NetworkPolicy", name, api="networking.k8s.io/v1", spec={"podSelector": selector, **spec})


CNI = _o("DaemonSet", "cilium", "kube-system", "apps/v1")
SA = _o("ServiceAccount", "web")
ROLE = _o("Role", "web", api=RBAC, rules=[{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}])
BIND = _o("RoleBinding", "web", api=RBAC, roleRef={"kind": "Role", "name": "web"},
          subjects=[{"kind": "ServiceAccount", "name": "web"}, {"kind": "User", "name": "bob"}])  # fmt: skip


def _world(*objects: Obj, bare: bool = False) -> impact.FileWorld:
    items = [*objects, *([] if bare else [CNI, SA, ROLE, BIND])]
    return impact.FileWorld(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}), complete=True)


def _line(verb: str, resource: str, name: str = "", at: str = "10:05:00", **more: Any) -> str:
    sub = more.get("sub", "")
    extra = {"authentication.kubernetes.io/pod-name": [more.get("pod", "web-1")],
             "authentication.kubernetes.io/pod-uid": [more.get("uid", UID)]}  # fmt: skip
    user = {"username": more.get("who", WHO), **({} if more.get("loose") else {"extra": extra})}
    ref = {"resource": resource, "namespace": more.get("ns", "shop"), "name": name, "subresource": sub,
           "apiGroup": more.get("group", "")}  # fmt: skip
    when = f"2026-12-24T{at}Z"
    return json.dumps({
        "kind": "Event", "auditID": f"{verb}{resource}{name}{at}", "stage": "ResponseComplete", "level": "Metadata",
        "verb": verb, "user": user if more.get("code") != 401 else {}, "objectRef": ref, "stageTimestamp": when,
        "requestReceivedTimestamp": when, "sourceIPs": [more.get("source", "10.1.0.9")], "requestURI": "/x",
        "responseStatus": {"code": more.get("code", 200)},
    })  # fmt: skip


START = _line("list", "configmaps", at="09:59:00", who="system:admin", loose=True)


def _log(*lines: str) -> runtime.Log:
    return runtime.read([START, *lines])


def _ask(world: impact.World, *lines: str, name: str = "web-1") -> Obj:
    return respond.respond(world, "shop", name, _log(*lines))


def _patches(script: str, kind: str) -> list[tuple[str, list[Obj]]]:
    out = []
    for line in script.splitlines():
        words = shlex.split(line, comments=True)
        if "patch" in words and words[words.index("patch") + 1] == kind:
            out.append((words[words.index("patch") + 2], json.loads(words[-1])))
    return out


def test_a_policy_that_allows_something_is_changed_to_leave_the_pod_out() -> None:
    held = [
        _policy("all", {}, ingress=[{}]),
        _policy("not-db", {"matchExpressions": [{"key": "app", "operator": "NotIn", "values": ["db"]}]}, egress=[{}]),
        _policy("web", {"matchLabels": {"app": "web"}}, ingress=[{}]),
        _policy("deny", {}, policyTypes=["Ingress"]),
        _policy("dead-rules", {}, policyTypes=["Ingress"], egress=[{}]),
    ]
    r = _ask(_world(_pod(), *held))
    assert [x["policy"] for x in r["cut"]["stillAllowed"]] == ["all", "not-db"], "web goes with the label"
    assert (r["verdict"], respond.exit_code(r)) == ("covered", 0)
    changed = dict(_patches(respond.script(r, "cut"), "networkpolicy"))
    rule = {"key": respond.MARK, "operator": "DoesNotExist"}
    assert changed["all"][-1] == {"op": "add", "path": "/spec/podSelector/matchExpressions", "value": [rule]}
    assert changed["not-db"][-1] == {"op": "add", "path": "/spec/podSelector/matchExpressions/-", "value": rule}
    ((pod, ops),) = _patches(respond.script(r, "cut"), "pod")
    assert pod == "web-1" and ops[0] == {"op": "test", "path": "/metadata/uid", "value": UID}
    assert ops[-1] == {"op": "add", "path": "/metadata/labels", "value": {respond.MARK: "aaaabbbb"}}


def _cut(pod: Obj) -> Obj:
    labels = json.dumps(pod["metadata"]["labels"])
    meta = {**pod["metadata"], "labels": {respond.MARK: "aaaabbbb"}, "annotations": {respond.BEFORE: labels}}
    return {**pod, "metadata": meta}


def test_the_quarantine_is_one_for_all_pods_that_are_cut_off() -> None:
    """With a policy for this pod's own mark, cutting off the next one would let it go."""
    r = _ask(_world(_pod()))
    assert r["cut"]["policy"]["spec"]["podSelector"] == {
        "matchExpressions": [{"key": respond.MARK, "operator": "Exists"}]
    }


def test_restore_goes_by_what_is_there_and_leaves_another_pod_cut_off() -> None:
    assert _ask(_world(_pod()))["scripts"]["restore"] == [], "nothing was cut off yet"
    out = {"key": respond.MARK, "operator": "DoesNotExist"}
    held = _policy("all", {"matchExpressions": [{"key": "x", "operator": "Exists"}, out]}, ingress=[{}])
    r = _ask(_world(_cut(_pod()), held))
    assert r["alreadyCutOff"] and not _patches(respond.script(r, "cut"), "pod"), "it is not cut off twice"
    script = respond.script(r, "restore")
    ((_, ops),) = _patches(script, "pod")
    assert ops[1] == {"op": "replace", "path": "/metadata/labels", "value": {"app": "web"}}
    ((_, back),) = _patches(script, "networkpolicy")
    at = "/spec/podSelector/matchExpressions/1"
    assert back == [{"op": "test", "path": at, "value": out}, {"op": "remove", "path": at}]
    assert "delete networkpolicy kube-noob-quarantine" in script
    r = _ask(_world(_cut(_pod()), _cut(_pod("web-2")), held))
    script = respond.script(r, "restore")
    assert _patches(script, "pod") and not _patches(script, "networkpolicy") and "delete" not in script
    lost = _cut(_pod())
    del lost["metadata"]["annotations"]
    r = _ask(_world(lost))
    assert r["scripts"]["restore"] == [] and any("which labels the pod had" in x for x in r["notDetermined"])


def test_what_the_owner_does_is_said() -> None:
    r = _ask(_world(_pod(owner="StatefulSet")))
    assert any("one pod less until this one is deleted" in x for x in r["breaks"])
    assert any("starts another pod at once" in x for x in _ask(_world(_pod()))["notes"])


def test_the_node_counts_as_theirs_where_the_pod_can_take_it() -> None:
    beside = _pod("pay-1", ns="bank", box={"envFrom": [{"secretRef": {"name": "card"}}]})
    far = _pod("far-1", ns="bank", node="n2", box={"envFrom": [{"secretRef": {"name": "other"}}]})
    r = _ask(_world(_pod(box={"securityContext": {"privileged": True}}), beside, far))
    assert r["verdict"] == "way-open" and "take over the node n1" in r["waysOpen"][0]
    assert r["onNode"]["pods"] == ["bank/pay-1"] and r["onNode"]["accounts"] == ["ServiceAccount bank/web"]
    assert {"secret": "bank/card", "why": "in another pod of the node n1"} in r["rotate"]
    assert "bank/other" not in json.dumps(r["rotate"]) and "kubectl cordon n1" in respond.script(r, "cut")


@pytest.mark.parametrize(
    ("spec", "cni", "says", "code"),
    [
        ({"hostNetwork": True}, CNI, "the node's own network", 1),
        ({}, _o("DaemonSet", "kube-flannel-ds", "kube-flannel", "apps/v1"), "Flannel does not enforce", 1),
        ({}, _o("DaemonSet", "aws-node", "kube-system", "apps/v1"), "only when that is switched on", 1),
        ({}, _o("DaemonSet", "logs", "kube-system", "apps/v1"), "no network plugin known here", 5),
    ],
)
def test_a_quarantine_that_nothing_enforces_is_said(spec: Obj, cni: Obj, says: str, code: int) -> None:
    r = _ask(_world(_pod(**spec), cni, SA, ROLE, BIND, bare=True))
    assert any(says in x for x in [*r["waysOpen"], *r["notDetermined"]]) and respond.exit_code(r) == code


def test_a_policy_that_is_asked_first_is_not_passed_over() -> None:
    first = _o("AdminNetworkPolicy", "allow-monitoring", "", "policy.networking.k8s.io/v1alpha1", spec={})
    r = _ask(_world(_pod(), first))
    assert r["verdict"] == "not-determined" and any("allow-monitoring may allow" in x for x in r["notDetermined"])


def test_the_account_leaves_its_bindings_and_nobody_else_does() -> None:
    r = _ask(_world(_pod(), _pod("web-2")))
    ((name, ops),) = _patches(respond.script(r, "rights"), "rolebindings.rbac.authorization.k8s.io")
    assert name == "web" and ops[-1]["value"] == [{"kind": "User", "name": "bob"}]
    assert ops[1] == {"op": "test", "path": "/subjects", "value": BIND["subjects"]}, "a later change is not lost"
    assert any("1 other pod of ServiceAccount shop/web will lose" in x for x in r["breaks"])
    assert any(x["secret"] == "every Secret of shop" for x in r["rotate"])


def test_rights_that_come_through_a_group_cannot_be_taken_from_one_account() -> None:
    group = _o("ClusterRoleBinding", "wide", "", RBAC, roleRef={"kind": "ClusterRole", "name": "all"},
               subjects=[{"kind": "Group", "name": "system:serviceaccounts:shop"}])  # fmt: skip
    rules = [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
    r = _ask(_world(_pod(), group, _o("ClusterRole", "all", "", RBAC, rules=rules)))
    assert any("ClusterRoleBinding wide gives" in x and "through a group" in x for x in r["waysOpen"])
    assert "wide" not in respond.script(r, "rights")


def test_what_its_token_did_is_told_from_what_others_did() -> None:
    r = _ask(
        _world(_pod(), _o("CronJob", "backup", api="batch/v1")),
        _line("get", "secrets", "stripe"),
        _line("get", "secrets", "not-got", code=403),
        _line("get", "secrets", "earlier", uid="another-pod-of-that-name"),
        _line("create", "cronjobs", "backup", group="batch"),
        _line("create", "cronjobs", "gone-again", group="batch"),
        _line("create", "selfsubjectaccessreviews", group="authorization.k8s.io"),
        _line("create", "pods", "db-0", sub="exec"),
        _line("create", "serviceaccounts", "ci", sub="token"),
        _line("list", "configmaps", at="10:06:00", who="system:serviceaccount:shop:ci", loose=True, source="6.6.6.6"),
    )
    did, ways = r["did"], " ".join(r["waysOpen"])
    assert did["secrets"] == ["shop/stripe"] and did["refused"] == 1
    assert r["rotate"][0] == {"secret": "shop/stripe", "why": "read with the pod's token, by the audit log"}
    assert "it made cronjobs shop/backup" in ways and "gone-again" not in ways
    assert "it went into the pod shop/db-0" in ways and "a token for the account shop/ci" in ways
    assert did["elsewhere"][0]["from"] == "6.6.6.6" and "selfsubject" not in json.dumps(did["wrote"])
    assert not r["accountAgain"], "no token of its own account is out"
    assert respond.exit_code(r) == 1


def test_a_token_that_names_no_pod_means_the_account_is_made_again() -> None:
    r = _ask(_world(_pod()), _line("create", "serviceaccounts", "web", sub="token"))
    assert r["accountAgain"] and any("refused until they are restarted" in x for x in r["breaks"])
    script = respond.script(r, "account")
    assert "delete serviceaccount web" in script and "kubectl create -f -" in script and "uid" not in script
    default = _ask(_world({**_pod(), "spec": {**_pod()["spec"], "serviceAccountName": "default"}},
                          _o("ServiceAccount", "default")))  # fmt: skip
    assert "kubectl apply -f -" in respond.script(default, "account"), "its controller may be first"


def test_without_the_log_it_does_not_say_that_nothing_was_done() -> None:
    r = respond.respond(_world(_pod()), "shop", "web-1")
    assert r["verdict"] == "not-determined" and any("--audit-log" in x for x in r["notDetermined"])
    late = respond.respond(_world(_pod()), "shop", "web-1", runtime.read([_line("get", "secrets", "a", at="11:00:00")]))
    assert any("before the audit log begins" in x for x in late["notDetermined"])


def _steady(until: int, *more: str) -> list[str]:
    lines = [_line("list", "configmaps", at=f"10:{s // 60:02}:{s % 60:02}", who="system:x", loose=True)
             for s in range(until)]  # fmt: skip
    return [START, *lines, *more]


def _later(lines: list[str], since: str = "2026-12-24T10:10:00Z") -> Obj:
    when = runtime.parse_time(since)
    r = respond.respond(_world(_pod()), "shop", "web-1", runtime.read(lines), when, respond.knocks(lines))
    return {**r["after"], "all": r}


def test_afterwards_a_silence_counts_only_where_the_log_goes_on() -> None:
    a = _later(_steady(1500))
    assert a["verdict"] == "quiet" and a["all"]["verdict"] == "covered"
    assert "nobody acted with its tokens" in respond.text(a["all"])
    assert _later(_steady(300))["verdict"] == "not-determined", "it ends before"
    gap = [
        x for x in _steady(1500) if not "2026-12-24T10:12" <= json.loads(x)["stageTimestamp"][:16] <= "2026-12-24T10:20"
    ]
    assert _later(gap)["verdict"] == "not-determined", "it has a gap"
    assert _later([START, _line("get", "pods", "a", at="10:30:00", who="x", loose=True)])["verdict"] == "not-determined"


def test_afterwards_somebody_who_still_acts_is_found_and_other_pods_are_not_accused() -> None:
    other = _line("get", "secrets", "mine", at="10:20:00", pod="web-2", uid="u-web-2")
    assert _later(_steady(1500, other))["verdict"] == "quiet", "another pod of the account goes on working"
    a = _later(_steady(1500, _line("list", "secrets", at="10:20:00", loose=True, source="6.6.6.6")))
    assert a["verdict"] == "still-acting" and a["acts"][0]["from"] == "6.6.6.6"
    assert respond.exit_code(a["all"]) == 1


def test_a_pod_that_was_ended_is_asked_about_by_what_was_kept_of_it() -> None:
    lines = _steady(1500, _line("list", "secrets", at="10:20:00", loose=True, source="6.6.6.6"))
    when, log = runtime.parse_time("2026-12-24T10:10:00Z"), runtime.read(lines)
    new = _pod()
    new["metadata"]["uid"] = "another"
    for there in ([], [new]):
        r = respond.respond(_world(_pod("web-2"), *there), "shop", "web-1", log, when, saved=_pod())
        assert r["ended"] and r["verdict"] == "still-acting" and r["uid"] == UID
        assert [s for s in respond.STEPS if r["scripts"][s]] == ["rights", "account"]
        assert "web-1 on n1, ended" in respond.text(r)
    with pytest.raises(respond.RespondError, match="--pod-file"):
        respond.respond(_world(_pod("web-2")), "shop", "web-1", log)
    with pytest.raises(respond.RespondError, match="is not shop/web-2"):
        respond.respond(_world(_pod("web-2")), "shop", "web-2", log, saved=_pod())


def test_a_dead_token_that_is_still_tried_gives_its_address_away() -> None:
    tried = [_line("list", "secrets", at="10:20:00", code=401, source="6.6.6.6"),
             _line("list", "secrets", at="10:21:00", code=401, source="6.6.6.6"),
             _line("list", "pods", at="10:21:00", code=401, source="10.1.0.9"),
             _line("list", "pods", at="10:01:00", code=401, source="7.7.7.7")]  # fmt: skip
    a = _later(_steady(1500, *tried))
    assert [(x["from"], x["times"], x["who"]) for x in a["tried"]] == [
        ("6.6.6.6", 2, ""), ("10.1.0.9", 1, "pod shop/web-1")]  # fmt: skip
    assert "whoever has a stolen token may be there" in respond.text(a["all"])


def test_the_scripts_are_ones_a_shell_reads_whatever_the_names_hold(tmp_path: Path) -> None:
    evil = "x'; touch PWNED; '"
    pod = _pod(box={"name": evil})
    pod["spec"]["nodeName"] = evil
    pod["metadata"]["labels"] = {"app": evil}
    pod["spec"]["containers"][0]["securityContext"] = {"privileged": True}
    held = [_policy(evil, {}, ingress=[{}]), {**SA, "metadata": {**SA["metadata"], "labels": {"a": evil}}}]
    r = _ask(_world(pod, *held, ROLE, BIND, CNI, bare=True))
    fake = tmp_path / "kubectl"
    fake.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake.chmod(0o755)
    for step in respond.STEPS:
        folder = tmp_path / step
        folder.mkdir()
        done = subprocess.run([shutil.which("sh") or "sh"], input=respond.script(r, step), text=True, cwd=folder,
                              capture_output=True, timeout=60, check=False,
                              env={"PATH": f"{tmp_path}:/usr/bin:/bin"})  # fmt: skip
        assert done.returncode == 0, (step, done.stderr)
        assert not list(tmp_path.rglob("PWNED")), step


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    items = [_pod(), CNI, SA, ROLE, BIND]
    f, log = tmp_path / "all.json", tmp_path / "audit.log"
    f.write_text(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}), encoding="utf-8")
    log.write_text(START + "\n", encoding="utf-8")
    base = ["respond", "web-1", "-n", "shop", "-f", str(f), "--complete", "--audit-log", str(log)]
    assert main(base) == 0 and "covered" in capsys.readouterr().out
    assert main([*base, "--script", "end"]) == 0
    out = capsys.readouterr()
    assert UID in out.out and out.out.startswith("#!/bin/sh") and "respond: covered" in out.err
    assert main(["--format", "json", *base]) == 0 and json.loads(capsys.readouterr().out)["pod"] == "shop/web-1"
    assert main(["respond", "nobody", "-n", "shop", "-f", str(f)]) != 0 and "no pod nobody" in capsys.readouterr().err
    assert main(["respond", "web-1", "-n", "shop"]) == 2
    assert main([*base[:7], "--after", "2026-12-24T10:00:00Z"]) == 2
