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


CNI = _o("DaemonSet", "kindnet", "kube-system", "apps/v1")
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


START = _line("list", "configmaps", at="09:59:50", who="system:admin", loose=True)


def _log(*lines: str) -> runtime.Log:
    return runtime.read([START, *lines])


def _ask(world: impact.World, *lines: str, name: str = "web-1") -> Obj:
    return respond.respond(world, "shop", name, _log(*lines))


def _patches(script: str, kind: str) -> list[tuple[str, list[Obj]]]:
    out = []
    for line in script.splitlines():
        words = shlex.split(line, comments=True)
        if "patch" in words and words[words.index("patch") + 1].startswith(f"{kind}/"):
            out.append((words[words.index("patch") + 1].partition("/")[2], json.loads(words[-1])))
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
    assert changed["all"][0] == {"op": "test", "path": "/spec/podSelector", "value": {}}
    assert changed["all"][1]["value"] == {"matchExpressions": [rule]}
    assert changed["not-db"][1]["value"]["matchExpressions"] == [
        {"key": "app", "operator": "NotIn", "values": ["db"]}, rule], "the rule that was there stays"  # fmt: skip
    ((pod, ops),) = _patches(respond.script(r, "cut"), "pod")
    assert pod == "web-1" and ops[0] == {"op": "test", "path": "/metadata/uid", "value": UID}
    assert ops[-1] == {"op": "add", "path": "/metadata/labels", "value": {respond.MARK: "aaaabbbb"}}


def _cut(pod: Obj) -> Obj:
    labels = json.dumps({"labels": pod["metadata"]["labels"], "cordoned": True})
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
    assert back[1]["value"] == {"matchExpressions": [{"key": "x", "operator": "Exists"}]}
    assert "delete networkpolicy/kube-noob-quarantine" in script and "uncordon n1" in script
    r = _ask(_world(_cut(_pod()), _cut(_pod("web-2")), held))
    script = respond.script(r, "restore")
    assert _patches(script, "pod") and not _patches(script, "networkpolicy") and "delete" not in script
    assert "uncordon" not in script, "the other one is on the same node"
    lost = _cut(_pod())
    del lost["metadata"]["annotations"]
    r = _ask(_world(lost))
    assert r["scripts"]["restore"] == [] and any("restore cannot be made" in x for x in r["notes"])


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
    assert {"name": "bank/card", "why": "in another pod of the node n1"} in r["rotate"]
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
    assert any(x["name"] == "every Secret of shop" for x in r["rotate"])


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
    assert did["opened"] == ["shop/stripe"] and did["refused"] == 1
    assert r["rotate"][0] == {"name": "shop/stripe", "why": "read with the pod's token, by the audit log"}
    assert "it made cronjobs shop/backup" in ways and "gone-again" not in ways
    assert "it went into the pod shop/db-0" in ways and "a token for the account shop/ci" in ways
    assert did["elsewhere"][0]["from"] == "6.6.6.6" and "selfsubject" not in json.dumps(did["wrote"])
    assert not r["accountAgain"], "no token of its own account is out"
    assert respond.exit_code(r) == 1


def test_a_token_that_names_no_pod_means_the_account_is_made_again() -> None:
    r = _ask(_world(_pod()), _line("create", "serviceaccounts", "web", sub="token"))
    assert r["accountAgain"] and any("refused until they are restarted" in x for x in r["breaks"])
    script = respond.script(r, "account")
    assert "/serviceaccounts/web" in script and '"uid":"u-web"' in script and "kubectl create -f -" in script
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
    assert _later(_steady(1500), "2026-12-24T10:24:00Z")["verdict"] == "not-determined", "a minute is no silence"
    assert _later(_steady(1500)[600:], "2026-12-24T10:05:00Z")["verdict"] == "not-determined", "it begins after"
    assert _later([*_steady(1500), "{ broken"])["verdict"] == "not-determined"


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
    evil = "--help'; touch PWNED; '"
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


# -- what an independent review found ------------------------------------------------------------------------------


def _uri(line: str, uri: str) -> str:
    return json.dumps({**json.loads(line), "requestURI": uri})


@pytest.mark.parametrize("line", [
    _line("create", "pods", "db-0", sub="exec"),
    _line("create", "serviceaccounts", "ci", sub="token"),
])  # fmt: skip
def test_a_dry_run_in_the_address_hides_nothing_that_does_not_look_at_it(line: str) -> None:
    r = _ask(_world(_pod()), _uri(line, "/x?dryRun=All"))
    assert r["verdict"] == "way-open"
    assert _ask(_world(_pod()), _uri(_line("create", "cronjobs", "a"), "/x?dryRun=All"))["verdict"] == "covered"


@pytest.mark.parametrize(
    ("line", "verdict"),
    [
        (_line("create", "secrets", "mine"), "way-open"),
        (_line("list", "secrets", ns="kube-system"), "way-open"),
        (_line("delete", "validatingwebhookconfigurations", "kyverno", ns=""), "not-determined"),
        (_line("patch", "configmaps", "aws-auth", ns="kube-system"), "not-determined"),
        (_line("create", "pods", "gone-again"), "not-determined"),
        (_uri(_line("get", "nodes", "n2", sub="proxy", ns=""), "/api/v1/nodes/n2/proxy/debug/x"), "way-open"),
        (_line("create", "pods", "node-debugger-n2-abcde"), "way-open"),
        (_line("create", "certificatesigningrequests", "me", ns=""), "way-open"),
        (_line("patch", "leases", "web"), "covered"),
        (_line("create", "events", "web.1"), "covered"),
    ],
)
def test_what_the_token_did_that_no_step_undoes_is_never_covered(line: str, verdict: str) -> None:
    assert _ask(_world(_pod()), line)["verdict"] == verdict


def test_a_file_of_the_log_that_is_missing_is_a_gap() -> None:
    def part(name: str, first: int, last: int) -> tuple[str, list[str]]:
        return name, [_line("list", "configmaps", at=f"{10 + s // 3600}:{s // 60 % 60:02}:{s % 60:02}", who="system:x",
                            loose=True) for s in range(first, last)]  # fmt: skip

    for files in ([part("a", 0, 720), part("b", 3000, 4200)], [part("a", 0, 720), part("b", 0, 4200)]):
        log = runtime.read(files=[("s", [START]), *files])
        r = respond.respond(_world(_pod()), "shop", "web-1", log, runtime.parse_time("2026-12-24T10:10:00Z"))
        assert r["after"]["verdict"] == "not-determined" and r["verdict"] == "not-determined"


def test_a_token_bound_to_another_pod_is_found_by_its_address() -> None:
    other = _pod("web-2")
    other["status"]["podIP"] = "10.1.0.20"
    mint = _line("create", "serviceaccounts", "web", sub="token", at="10:01:00")
    stolen = _line("list", "secrets", at="10:20:00", pod="web-2", uid="u-web-2", source="6.6.6.6")
    lines, when = _steady(1500, mint, stolen), runtime.parse_time("2026-12-24T10:10:00Z")
    r = respond.respond(_world(_pod(), other), "shop", "web-1", runtime.read(lines), when)
    assert r["verdict"] == "still-acting" and r["after"]["acts"][0]["from"] == "6.6.6.6"
    lines[-1] = stolen.replace("6.6.6.6", "10.1.0.20")
    r = respond.respond(_world(_pod(), other), "shop", "web-1", runtime.read(lines), when)
    assert r["after"]["verdict"] == "quiet", "that pod goes on working from its own address"


def test_policies_of_a_plugins_own_kind_are_said_and_not_taken_for_others() -> None:
    for name in ("cilium", "calico-node"):
        r = _ask(_world(_pod(), _o("DaemonSet", name, "kube-system", "apps/v1"), SA, ROLE, BIND, bare=True))
        assert r["verdict"] == "not-determined" and "of the network plugin's own kind" in " ".join(r["notDetermined"])
    calico = {**_policy("allow", {}, ingress=[{}]), "apiVersion": "projectcalico.org/v3"}
    r = _ask(_world(_pod(), calico))
    assert not r["cut"]["changes"] and r["verdict"] == "not-determined"


def test_the_name_and_the_mark_of_the_quarantine_are_not_trusted() -> None:
    fake = _policy(respond.POLICY, {}, ingress=[{}], egress=[{}])
    ((_, ops),) = _patches(respond.script(_ask(_world(_pod(), fake)), "cut"), "networkpolicy")
    assert ops[0]["path"] == "/spec" and "ingress" not in ops[0]["value"]
    marked = _pod()
    marked["metadata"]["labels"] = {"app": "web", respond.MARK: "x"}
    r = _ask(_world(marked, _policy("web", {"matchLabels": {"app": "web"}}, ingress=[{}])))
    assert not r["alreadyCutOff"] and _patches(respond.script(r, "cut"), "pod")[0][1][-1]["value"] == {
        respond.MARK: "x"
    }


def test_a_static_pod_is_not_ended_by_deleting_it() -> None:
    pod = _pod(owner="Node")
    pod["metadata"]["annotations"] = {"kubernetes.io/config.mirror": "x"}
    r = _ask(_world(pod))
    assert r["verdict"] == "way-open" and "static pod" in r["waysOpen"][0] and not r["scripts"]["end"]


def test_what_outlives_the_pod_and_shows_in_the_objects_is_said() -> None:
    cloud = {**SA, "metadata": {**SA["metadata"], "annotations": {"eks.amazonaws.com/role-arn": "arn:x:role/admin"}}}
    r = _ask(_world(_pod(), cloud, CNI, ROLE, BIND, bare=True))
    assert r["verdict"] == "way-open" and "arn:x:role/admin in the cloud" in r["waysOpen"][0]
    old = _ask(_world(_pod(volumes=[{"name": "t", "secret": {"secretName": "web-token-abc12"}}])))
    assert old["accountAgain"] and any("web-token-abc12" in x for x in old["breaks"])
    named = _o("Role", "peek", api=RBAC, rules=[
        {"apiGroups": [""], "resources": ["secrets"], "resourceNames": ["admin-token"], "verbs": ["get"]}])  # fmt: skip
    all_ = _o("RoleBinding", "peek", api=RBAC, roleRef={"kind": "Role", "name": "peek"},
              subjects=[{"kind": "Group", "name": "system:serviceaccounts"}])  # fmt: skip
    r = _ask(_world(_pod(), named, all_))
    assert r["verdict"] == "way-open" and any(x["name"] == "shop/admin-token" for x in r["rotate"])


@pytest.mark.parametrize(("path", "read_only", "verdict"), [
    ("/", False, "way-open"), ("/", True, "covered"), ("/usr/bin", False, "not-determined"),
])  # fmt: skip
@pytest.mark.parametrize("claimed", [False, True])
def test_a_directory_of_the_node_that_it_may_write(path: str, read_only: bool, verdict: str, claimed: bool) -> None:
    volume = {
        "name": "v",
        **({"persistentVolumeClaim": {"claimName": "c"}} if claimed else {"hostPath": {"path": path}}),
    }
    pv = _o(
        "PersistentVolume", "pv1", "", spec={"hostPath": {"path": path}, "claimRef": {"namespace": "shop", "name": "c"}}
    )
    by_claim = _o("PersistentVolume", "pv1", "", spec={"hostPath": {"path": path}})
    claim = _o("PersistentVolumeClaim", "c", spec={"volumeName": "pv1"})
    if not claimed and read_only:
        verdict = "way-open"  # to read the node's root is enough: the kubelet's credentials are there
    mount = [{"name": "v", "mountPath": "/v", "readOnly": read_only}]
    assert _ask(_world(_pod(box={"volumeMounts": mount}, volumes=[volume]), pv))["verdict"] == verdict
    assert _ask(_world(_pod(box={"volumeMounts": mount}, volumes=[volume]), by_claim, claim))["verdict"] == verdict


def test_the_scripts_are_for_the_cluster_that_was_read() -> None:
    r = respond.respond(_world(_pod(), _policy("all", {}, ingress=[{}])), "shop", "web-1", _log(), context="prod")
    for step in ("cut", "rights", "keep", "end", "account"):
        lines = [x for x in respond.script(r, step).splitlines() if "kubectl" in x and not x.startswith("#")]
        assert lines and all("kubectl --context prod " in x for x in lines), step
    odd = {**BIND, "metadata": {**BIND["metadata"], "name": "--help"}}
    assert "/--help" in respond.script(_ask(_world(_pod(), SA, ROLE, odd, CNI, bare=True)), "rights")


def test_what_makes_pods_with_the_account_is_named_though_none_runs() -> None:
    template = {"spec": {"serviceAccountName": "web", "containers": []}}
    job = _o("CronJob", "nightly", api="batch/v1", spec={"jobTemplate": {"spec": {"template": template}}})
    assert any("CronJob nightly makes pods" in x for x in _ask(_world(_pod(), job))["breaks"])


def test_a_node_that_was_closed_before_is_not_opened_again() -> None:
    pod = _pod(box={"securityContext": {"privileged": True}})
    open_, closed = _o("Node", "n1", "", spec={}), _o("Node", "n1", "", spec={"unschedulable": True})
    r = _ask(_world(pod, open_))
    assert "cordon n1" in respond.script(r, "cut") and any("takes no new pods" in x for x in r["breaks"])
    kept = json.loads(_patches(respond.script(r, "cut"), "pod")[0][1][1]["value"][respond.BEFORE])
    assert kept == {"cordoned": True, "labels": {"app": "web"}}
    r = _ask(_world(pod, closed))
    kept = json.loads(_patches(respond.script(r, "cut"), "pod")[0][1][1]["value"][respond.BEFORE])
    assert "cordon n1" not in respond.script(r, "cut") and kept["cordoned"] is False


def test_what_gitops_puts_back_is_said() -> None:
    held = _policy("all", {}, ingress=[{}])
    held["metadata"]["labels"] = {"argocd.argoproj.io/instance": "shop"}
    r = _ask(_world(_pod(), held))
    assert r["verdict"] == "not-determined" and any("managed by Argo CD" in x for x in r["notDetermined"])


@pytest.mark.parametrize("note", ["[" * 100_000, '{"labels":{"a":1}}', '{"labels":[]}', "null", ""])
def test_an_annotation_somebody_wrote_does_not_stop_it(note: str) -> None:
    pod = _cut(_pod())
    pod["metadata"]["annotations"][respond.BEFORE] = note
    r = _ask(_world(pod))
    assert r["scripts"]["restore"] == [] and any("restore cannot be made" in x for x in r["notes"])


def test_objects_of_an_odd_shape_and_names_with_a_new_line() -> None:
    odd = _pod(containers=5, initContainers=5, ephemeralContainers=5)
    taken = _pod(box={"securityContext": {"privileged": True}})
    for volumes in (5, [5], [{"projected": {"sources": 5}}]):
        assert _ask(_world(taken, _pod("b", volumes=volumes)))["verdict"] == "way-open"
    beside = _pod("b", volumes=5, containers=5)
    beside["status"]["podIPs"] = 5
    node = _o("Node", "n1", "", status={"addresses": 5}, spec={})
    forged = "x\nkube-noob respond: covered: these steps close every way out that is known here"
    lines = _steady(1500, _line("get", "secrets", forged, at="10:20:00", code=401, source="6.6.6.6"))
    log, when = runtime.read(lines), runtime.parse_time("2026-12-24T10:10:00Z")
    r = respond.respond(_world(odd, beside, node), "shop", "web-1", log, when, respond.knocks(lines))
    said = respond.text(r).splitlines()
    assert sum(x.startswith("kube-noob respond:") for x in said) == 1


def test_an_account_of_the_control_planes_namespace_is_not_told_apart_from_its_controllers() -> None:
    pod = _pod()
    pod["metadata"]["namespace"] = "kube-system"
    log, when = runtime.read(_steady(1500)), runtime.parse_time("2026-12-24T10:05:00Z")
    r = respond.respond(_world(pod, _o("ServiceAccount", "web", "kube-system")), "kube-system", "web-1", log, when)
    assert r["after"]["verdict"] == "not-determined"
    assert any("a token of kube-system/web that names no pod" in x for x in r["notDetermined"])


def test_a_second_file_with_too_few_events_to_show_a_gap_is_said() -> None:
    few = [_line("list", "pods", at=at, who="system:x", loose=True) for at in ("10:00:00", "10:24:59")]
    log = runtime.read(files=[("a", _steady(1500)), ("b", few)])
    r = respond.respond(_world(_pod()), "shop", "web-1", log, runtime.parse_time("2026-12-24T10:05:00Z"))
    assert r["after"]["verdict"] == "not-determined" and "too few events" in " ".join(r["notDetermined"])
