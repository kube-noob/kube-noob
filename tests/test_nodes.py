"""`kube-noob posture nodes` (G618): a node is only "fine" for what was read and what the list of fixes covers."""

from __future__ import annotations

import json
from datetime import date, timedelta
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

from kube_noob import node_fixes, nodes
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects, load_documents

TODAY = node_fixes.CHECKED
#: At or above every fix in the list, on a supported minor.
CLEAN = {"kubelet": "v1.37.4", "runtime": "containerd://2.3.4"}


def node(name: str = "n1", kubelet: Any = CLEAN["kubelet"], runtime: Any = CLEAN["runtime"], **info: Any) -> Any:
    held = {"kubeletVersion": kubelet, "containerRuntimeVersion": runtime, "operatingSystem": "linux"}
    held |= {"osImage": "Debian GNU/Linux 12 (bookworm)", **info}
    return {"apiVersion": "v1", "kind": "Node", "metadata": {"name": name}, "status": {"nodeInfo": held}}


def run(*objects: Any, settings: Any = (), accept: Any = (), today: date = TODAY, **kw: Any) -> dict[str, Any]:
    files = [("nodes.yaml", documents_from_objects(list(objects)))] if objects else []
    given = [(name, documents_from_objects([o])) for name, o in settings]
    return nodes.report(files, given, accept, today=today, **kw)


def ids(r: dict[str, Any]) -> set[str]:
    return {f["id"] for f in r["findings"]}


def open_(r: dict[str, Any]) -> str:
    return "\n".join(x["what"] for x in r["notDetermined"])


def configz(anonymous: Any = False, mode: Any = "Webhook", **more: Any) -> dict[str, Any]:
    held = {"authentication": {"anonymous": {"enabled": anonymous}}, "authorization": {"mode": mode}, **more}
    return {"kubeletconfig": held}


def declared(**more: Any) -> dict[str, Any]:
    return {"apiVersion": "kubelet.config.k8s.io/v1beta1", "kind": "KubeletConfiguration", **more}


# -- versions -------------------------------------------------------------------------------------------------------


def test_a_node_with_every_fix_is_ok_and_says_what_it_did_not_see() -> None:
    r = run(node())
    assert (r["verdict"], nodes.exit_code(r), r["findings"], r["notDetermined"]) == ("ok", 0, [], [])
    said = nodes.text(r)
    assert "no version of runc" in said and "settings are not read" in said


@pytest.mark.parametrize("fix", node_fixes.FIXES, ids=lambda f: f.cve)
def test_every_range_ends_exactly_at_its_fix(fix: node_fixes.Fix) -> None:
    """The version before the fix is a finding and the fix itself is not, on every release line of every advisory."""
    for _, end in fix.affected:
        major, minor, patch = (int(x) for x in end.split("."))
        for text, hit in ((f"{major}.{minor}.{patch - 1}", True), (end, False), (f"{end}-rc.1", True)):
            if patch == 0:
                continue
            versions = (
                {"kubelet": f"v{text}"} if fix.component == "kubelet" else {"runtime": f"{fix.component}://{text}"}
            )
            r = run(node(**versions, operatingSystem="windows" if fix.windows_only else "linux"))
            assert (fix.cve in ids(r)) is hit, (fix.cve, text)


def test_the_list_itself_is_sound() -> None:
    for f in node_fixes.FIXES:
        assert f.component in {"kubelet", "containerd", "cri-o"} and f.severity in nodes._ORDER and f.affected
        assert f.source.startswith("https://")
        spans = [(nodes._key(a), nodes._key(b)) for a, b in f.affected]
        assert spans == sorted(spans) and all(a < b for a, b in spans)
        assert all(b <= c for (_, b), (c, _) in pairwise(spans)), f.cve
        for start, end in f.silent:
            assert nodes._within((*nodes._key(start)[:3], 1), f.affected) is None, f.cve
            assert end == "" or nodes._key(start) < nodes._key(end)
    assert len({f.cve for f in node_fixes.FIXES}) == len(node_fixes.FIXES)
    minors = sorted(node_fixes.SUPPORTED_UNTIL)
    assert minors == list(range(minors[0], minors[-1] + 1))
    assert [node_fixes.SUPPORTED_UNTIL[m] for m in minors] == sorted(node_fixes.SUPPORTED_UNTIL.values())


def test_a_release_line_the_advisory_does_not_mention_is_not_called_safe() -> None:
    r = run(node(runtime="containerd://2.0.10"))
    assert (r["verdict"], nodes.exit_code(r)) == ("not-determined", 5)
    assert "CVE-2026-53492" in open_(r) and "2.0 is affected" in open_(r)
    assert "CVE-2026-92574" in open_(run(node(runtime="cri-o://1.37.0")))


@pytest.mark.parametrize(
    "marked",
    [
        {"runtime": "containerd://2.1.4-0ubuntu1"},
        {"runtime": "containerd://2.1.4-k3s1"},
        {"runtime": "containerd://2.1.4+unknown"},
        {"runtime": "containerd://2.1.4", "kubelet": "v1.37.4-gke.1080000"},
        {"runtime": "containerd://2.1.4", "kubelet": "v1.37.4-eks-3025e55"},
        {"runtime": "containerd://2.1.4", "osImage": "Amazon Linux 2023.9.20261101"},
        {"runtime": "containerd://2.1.4", "osImage": "Container-Optimized OS from Google"},
    ],
)
def test_a_vendors_build_below_the_fix_is_neither_vulnerable_nor_fine(marked: dict[str, str]) -> None:
    r = run(node(**marked))
    assert not r["findings"] and nodes.exit_code(r) == 5
    assert "CVE-2026-53488" in open_(r) and "vendor" in open_(r)


def test_openshift_nodes_are_a_vendors_build() -> None:
    r = run(
        node(
            kubelet="v1.34.2",
            runtime="cri-o://1.34.2-3.rhaos4.21.gitabc.el9",
            osImage="Red Hat Enterprise Linux CoreOS 9.6.20261101-0 (Plow)",
        )
    )
    assert not r["findings"] and "CVE-2026-92574" in open_(r)


def test_a_vendors_build_at_the_fix_is_fine() -> None:
    assert run(node(kubelet="v1.37.4-eks-1", runtime="containerd://2.3.4-k3s1"))["verdict"] == "ok"


@pytest.mark.parametrize(
    "bad", [None, 7, "", "1.37", "v1.37", "latest", "v01.2.3", "1.2.3.4", "v1.37.4\n", ["v1"], "٢.٣.٤"]
)
def test_a_version_that_cannot_be_ordered_is_not_determined(bad: Any) -> None:
    assert nodes.exit_code(run(node(kubelet=bad))) == 5
    assert nodes.exit_code(run(node(runtime=f"containerd://{bad}"))) == 5


@pytest.mark.parametrize("runtime", [None, "docker://27.1.0", "containerd", "://", "CONTAINERD://2.3.4", {"a": 1}])
def test_a_runtime_without_a_list_of_fixes_is_not_determined(runtime: Any) -> None:
    r = run(node(runtime=runtime))
    assert nodes.exit_code(r) == 5 and ("container runtime" in open_(r) or "version of containerd" in open_(r))


def test_the_upgrade_named_really_clears_the_list() -> None:
    for component, start in (
        ("containerd", "2.1.4"),
        ("containerd", "2.3.0"),
        ("cri-o", "1.35.1"),
        ("kubelet", "1.35.0"),
    ):
        read = nodes.read_version(start)
        assert read is not None
        to = nodes._clears(component, read.key, windows=True)
        assert to is not None
        given = {"kubelet": f"v{to}"} if component == "kubelet" else {"runtime": f"{component}://{to}"}
        assert run(node(**given, operatingSystem="windows"))["verdict"] == "ok", (component, to)


def test_no_upgrade_is_promised_when_an_advisory_is_silent_about_it() -> None:
    r = run(node(runtime="containerd://2.0.1"))
    assert {f["fix"] for f in r["findings"] if f["id"] == "CVE-2026-53488"} == {
        "Upgrade containerd to 2.0.10 or later."
    }


def test_a_windows_fix_is_asked_of_windows_nodes_only() -> None:
    assert "CVE-2026-76654" in ids(run(node(kubelet="v1.37.0", operatingSystem="windows")))
    assert "CVE-2026-76654" not in ids(run(node(kubelet="v1.37.0")))
    r = run(node(kubelet="v1.37.0", operatingSystem=None))
    assert "does not say its operating system" in open_(r) and nodes.exit_code(r) == 5


def test_support_ends_on_the_day_and_a_vendor_may_go_on() -> None:
    last = node_fixes.SUPPORTED_UNTIL[35]
    old = node(kubelet="v1.35.12")
    assert "unsupported-kubelet" not in ids(run(old, today=last))
    assert "unsupported-kubelet" in ids(run(old, today=last + timedelta(days=1)))
    assert "unsupported-kubelet" in ids(run(node(kubelet="v1.20.15")))
    r = run(node(kubelet="v1.33.13-eks-1"))
    assert "unsupported-kubelet" not in ids(r) and "vendor may support" in open_(r)
    assert "newer than the support dates" in open_(run(node(kubelet="v1.39.0")))
    assert "newer than the support dates" in open_(run(node(kubelet="v2.0.0")))


def test_an_old_list_clears_nobody() -> None:
    for day in (TODAY + timedelta(days=node_fixes.FRESH_DAYS + 1), TODAY - timedelta(days=1)):
        r = run(node(), today=day)
        assert nodes.exit_code(r) == 5 and "last checked" in open_(r)
    assert run(node(), today=TODAY + timedelta(days=node_fixes.FRESH_DAYS))["verdict"] == "ok"


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"status": {}}, "no status.nodeInfo"),
        ({"status": None}, "no status.nodeInfo"),
        ({"metadata": {}}, "without a name"),
        ({"metadata": None}, "without a name"),
    ],
)
def test_a_node_that_cannot_be_read_is_said(change: dict[str, Any], said: str) -> None:
    r = run(node("good"), {**node(), **change})
    assert nodes.exit_code(r) == 5 and said in open_(r)


def test_files_without_a_node_and_two_of_one_name() -> None:
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p"}}
    assert "no Node could be read" in open_(run(pod))
    assert "two Nodes carry this name" in open_(run(node("a"), node("a")))


def test_a_key_written_twice_is_not_read() -> None:
    text = json.dumps(node()).replace('"kubeletVersion"', '"kubeletVersion": "v1.20.0", "kubeletVersion"')
    r = nodes.report([("n", load_documents(text))], today=TODAY)
    assert nodes.exit_code(r) == 5 and "written twice" in open_(r)


# -- accept ---------------------------------------------------------------------------------------------------------


def test_accept_shows_and_does_not_count() -> None:
    held = node(kubelet="v1.35.8", runtime="containerd://2.3.4", operatingSystem="windows")
    assert ids(run(held)) == {"CVE-2026-76654"}
    r = run(held, accept=["CVE-2026-76654"])
    assert r["verdict"] == "ok" and r["findings"][0]["accepted"] and "kept CVE-2026-76654" in nodes.text(r)
    r = run(held, accept=["CVE-2026-76654", "CVE-1999-0001"])
    assert nodes.exit_code(r) == 5 and "CVE-1999-0001" in open_(r)


def test_accept_takes_an_id_and_not_the_first_word_of_a_reason() -> None:
    r = run(node("a"), node("b"), settings=[("a", configz())], accept=["no"])
    assert "no kubelet settings are given" in open_(r) and "nothing here is named no" in open_(r)


def test_accept_settles_a_vendors_build_for_that_cve_only() -> None:
    held = node(runtime="containerd://2.3.3-k3s1")
    assert "CVE-2026-95837" in open_(run(held))
    assert run(held, accept=["CVE-2026-95837"])["verdict"] == "ok"
    both = run(node(runtime="containerd://2.3.1-k3s1"), accept=["CVE-2026-95837"])
    assert "CVE-2026-95837" not in open_(both) and "CVE-2026-53488" in open_(both)


# -- the kubelet's settings -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("held", "want"),
    [
        (configz(), {}),
        (configz(True, "AlwaysAllow"), {"kubelet-open": "critical"}),
        (configz(False, "AlwaysAllow"), {"kubelet-allows-everyone-signed-in": "high"}),
        (configz(True), {"kubelet-anonymous": "medium"}),
        (configz(readOnlyPort=10255), {"kubelet-read-only-port": "medium"}),
        (configz(readOnlyPort=0), {}),
    ],
)
def test_what_the_running_kubelet_uses(held: Any, want: dict[str, str]) -> None:
    r = run(settings=[("n1", held)])
    assert {f["id"]: f["severity"] for f in r["findings"]} == want
    assert nodes.exit_code(r) == (1 if want else 0)


@pytest.mark.parametrize(
    "held",
    [
        {"kubeletconfig": {}},
        configz(None),
        configz("false"),
        configz(False, None),
        configz(False, "webhook"),
        configz(readOnlyPort="0"),
        configz(readOnlyPort=False),
        configz(readOnlyPort=-1),
        {"kubeletconfig": {"authentication": [], "authorization": {"mode": "Webhook"}}},
        {"kubeletconfig": []},
        {"kind": "Status", "apiVersion": "v1", "status": "Failure", "code": 403},
        declared(apiVersion="kubelet.config.k8s.io/v1"),
        [],
    ],
)
def test_settings_that_do_not_say_are_never_fine(held: Any) -> None:
    r = run(settings=[("n1", held)])
    assert nodes.exit_code(r) == 5 and not r["findings"], held


def test_a_file_is_what_was_asked_for_until_somebody_checked_the_flags() -> None:
    r = run(settings=[("n1", declared())])
    assert nodes.exit_code(r) == 5 and "a flag or a drop-in file" in open_(r)
    assert run(settings=[("n1", declared())], no_overrides=True)["verdict"] == "ok"
    bad = declared(authorization={"mode": "AlwaysAllow"})
    assert nodes.exit_code(run(settings=[("n1", bad)])) == 1


def test_settings_and_nodes_are_matched_by_name() -> None:
    r = run(node("a"), node("b"), settings=[("a", configz()), ("c", configz())])
    said = {x["what"]: x["nodes"] for x in r["notDetermined"]}
    assert said["no kubelet settings are given for this node"] == ["b"]
    assert said["settings are given for a node the files do not hold"] == ["c"]
    assert "two settings files" in open_(run(node("a"), settings=[("a", configz()), ("a", configz())]))


def test_weaker_defaults_are_told_and_not_counted() -> None:
    r = run(settings=[("n1", configz())])
    assert r["verdict"] == "ok" and len(r["notes"]) == 2
    assert run(settings=[("n1", configz(seccompDefault=True, podPidsLimit=4096))])["notes"] == []


# -- the command ----------------------------------------------------------------------------------------------------


def _write(tmp_path: Path, **files: Any) -> Path:
    for name, held in files.items():
        (tmp_path / f"{name}.json").write_text(json.dumps(held))
    return tmp_path


def test_the_command_reads_a_node_list_and_a_directory_of_settings(tmp_path: Path, capsys: Any) -> None:
    (tmp_path / "s").mkdir()
    _write(tmp_path / "s", a=configz(), b=configz(True, "AlwaysAllow"))
    held = {"apiVersion": "v1", "kind": "NodeList", "items": [node("a"), node("b")]}
    (tmp_path / "nodes.yaml").write_text(json.dumps(held))
    argv = ["posture", "nodes", "-f", str(tmp_path / "nodes.yaml"), "--kubelet-config", str(tmp_path / "s")]
    assert main(argv) == 1
    said = capsys.readouterr().out
    assert "CRITICAL kubelet-open" in said and "nodes: b" in said and "2 node(s) read, kubelet settings of 2" in said
    assert main(["--format", "json", *argv]) == 1
    assert json.loads(capsys.readouterr().out)["findings"][0]["nodes"] == ["b"]


def test_one_file_can_name_its_node(tmp_path: Path, capsys: Any) -> None:
    _write(tmp_path, saved=configz(readOnlyPort=10255))
    assert main(["posture", "nodes", "--kubelet-config", f"worker-1={tmp_path / 'saved.json'}"]) == 1
    assert "nodes: worker-1" in capsys.readouterr().out


def test_wrong_use_is_refused(tmp_path: Path, capsys: Any) -> None:
    (tmp_path / "s").mkdir()
    assert main(["posture", "nodes"]) == 2
    assert main(["posture", "nodes", "--kubelet-config", str(tmp_path / "s")]) == 2
    (tmp_path / "s" / "notes.txt").write_text("x")
    assert main(["posture", "nodes", "--kubelet-config", str(tmp_path / "s")]) == 2
    assert main(["posture", "nodes", "--kubelet-config", f"a={tmp_path / 's'}"]) == 2
    capsys.readouterr()


def test_hostile_names_stay_on_their_line(tmp_path: Path, capsys: Any) -> None:
    bad = node("a\nCRITICAL forged: x\x1b[31m", kubelet="v1.35.0", runtime="containerd://2.1.4\nok")
    (tmp_path / "n.json").write_text(json.dumps(bad))
    main(["posture", "nodes", "-f", str(tmp_path / "n.json")])
    said = capsys.readouterr().out
    assert "\x1b" not in said and not [x for x in said.splitlines() if x.startswith("CRITICAL forged")]
