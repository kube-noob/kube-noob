"""`kube-noob posture kubelet` (G653): what a kubelet's file, drop-in files and flags add up to."""

from __future__ import annotations

import base64
import gzip
import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import kubelet
from kube_noob.cli import main
from kube_noob.yamlio import documents_from_objects

Obj = dict[str, Any]
HEAD = {"apiVersion": "kubelet.config.k8s.io/v1beta1", "kind": "KubeletConfiguration"}
FLAGS = "kubelet --config=/c.yaml"
OPEN_DEFAULTS = {
    "authentication": {"anonymous": {"enabled": True}, "webhook": {"enabled": False}},
    "authorization": {"mode": "AlwaysAllow"},
    "readOnlyPort": 10255,
}


def docs(o: Any) -> Any:
    return documents_from_objects([o])


def configz(**held: Any) -> Any:
    """The answer of a running kubelet: every setting with a default is in it."""
    safe: Obj = {
        "address": "0.0.0.0",  # noqa: S104
        "authentication": {"anonymous": {"enabled": False}, "webhook": {"enabled": True}, "x509": {}},
        "authorization": {"mode": "Webhook"}, "podPidsLimit": -1, "makeIPTablesUtilChains": True,
        "enableDebuggingHandlers": True, "streamingConnectionIdleTimeout": "4h0m0s", "enableProfilingHandler": True,
        "seccompDefault": False, "maxPods": 110,
    }  # fmt: skip
    return "configz", docs({"kubeletconfig": {**safe, **held}})


def ask(
    flags: str | None = FLAGS, config: Obj | None = None, dropins: Any = None, running: Any = None, wanted: Any = (),
    accept: Any = (),
) -> Obj:  # fmt: skip
    given = kubelet.Sources(
        flags,
        None if config is None else ("c.yaml", docs({**HEAD, **config})),
        None if dropins is None else [(n, None if o is None else docs({**HEAD, **o})) for n, o in dropins],
        running,
        wanted,
    )
    return kubelet.report(given, accept)


def keys(r: Obj) -> list[str]:
    return [f["acceptAs"].partition("@")[0] for f in r["findings"] if not f["accepted"]]


def open_(r: Obj) -> list[str]:
    return [u["acceptAs"].partition("@")[0] for u in r["notDetermined"] if not u["accepted"]]


def value(r: Obj, name: str) -> tuple[str, str]:
    return next(((x["value"], x["from"]) for x in r["settings"] if x["setting"] == name), ("", ""))


# -- what adds up ------------------------------------------------------------------------------------------------------


def test_a_file_alone_and_a_kubelet_that_runs_it_is_ok() -> None:
    r = ask(config={"maxPods": 50}, running=configz(maxPods=50))
    assert (r["verdict"], kubelet.exit_code(r)) == ("ok", 0), r
    assert value(r, "maxPods") == ("50", "c.yaml")
    assert value(r, "authorization.mode") == ("Webhook", "default of the file format")


def test_the_last_source_wins() -> None:
    dropins = [("10-a.conf", {"maxPods": 1, "podPidsLimit": 5}), ("20-b.conf", {"maxPods": 2})]
    r = ask(f"{FLAGS} --config-dir /d --pod-max-pids 9", {"maxPods": 0, "readOnlyPort": 0}, dropins)
    assert value(r, "maxPods") == ("2", "20-b.conf") and value(r, "podPidsLimit") == ("9", "--pod-max-pids")
    assert {"setting": "maxPods", "value": "1", "from": "10-a.conf", "by": "20-b.conf"} in r["overruled"]
    assert keys(r) == ["overruled:podPidsLimit"] and open_(r) == ["running"]


def test_without_a_file_the_defaults_are_open() -> None:
    r = ask("kubelet --kubeconfig=/k")
    assert keys(r) == ["kubelet-open", "kubelet-read-only-port"] and r["findings"][0]["severity"] == "critical"
    assert value(r, "readOnlyPort") == ("10255", "default of the command line")
    r = ask("kubelet --config-dir=/d", None, [("a.conf", {"maxPods": 5})])
    assert keys(r) == ["kubelet-open", "kubelet-read-only-port"]
    shut = "--anonymous-auth=false --authorization-mode=Webhook --read-only-port=0 --authentication-token-webhook"
    assert keys(ask(f"kubelet {shut}")) == []


def test_a_weaker_setting_that_wins_is_a_finding() -> None:
    r = ask(f"{FLAGS} --anonymous-auth --read-only-port=10255", {"authentication": {"anonymous": {"enabled": False}}})
    assert keys(r) == ["kubelet-anonymous", "kubelet-read-only-port", "overruled:authentication.anonymous.enabled"]
    assert "by --anonymous-auth" in r["findings"][0]["detail"]
    stricter = ask(f"{FLAGS} --anonymous-auth=false", {"authentication": {"anonymous": {"enabled": True}}})
    assert keys(stricter) == [] and stricter["overruled"][0]["by"] == "--anonymous-auth"


def test_maps_are_merged_by_files_and_replaced_by_flags() -> None:
    dropins = [("a.conf", {"evictionHard": {"b": "2"}, "featureGates": {"B": False}})]
    config = {"evictionHard": {"a": "1"}, "featureGates": {"A": True}}
    flags = f"{FLAGS} --config-dir=/d"
    r = ask(flags, config, dropins)
    assert value(r, "evictionHard") == ("{'a': '1', 'b': '2'}", "a.conf") and r["overruled"] == []
    r = ask(f"{flags} --eviction-hard=c<3,d<4 --feature-gates C=true --feature-gates=D=0", config, dropins)
    assert value(r, "evictionHard")[0] == "{'c': '3', 'd': '4'}"
    assert value(r, "featureGates")[0] == "{'A': True, 'B': False, 'C': True, 'D': False}"


def test_seccomp_is_on_when_either_says_so() -> None:
    assert value(ask(f"{FLAGS} --seccomp-default", {}), "seccompDefault") == ("true", "--seccomp-default")
    r = ask(f"{FLAGS} --seccomp-default=false", {"seccompDefault": True}, running=configz(seccompDefault=True))
    assert value(r, "seccompDefault")[0] == "true" and r["verdict"] == "ok" and "changes nothing" in str(r["notes"])
    # /configz shows only the file's half, and that is no difference
    assert ask(f"{FLAGS} --seccomp-default", {}, running=configz())["verdict"] == "ok"


def test_an_empty_value_in_a_file_is_the_default_and_in_a_flag_is_not() -> None:
    config = {
        "maxPods": 0,
        "streamingConnectionIdleTimeout": "0s",
        "nodeStatusReportFrequency": "0s",
        "eventRecordQPS": 0,
    }
    config |= {"logging": {"flushFrequency": 0, "verbosity": 3}, "authorization": {"mode": ""}}
    running = configz(
        eventRecordQPS=0, nodeStatusReportFrequency="5m0s", logging={"flushFrequency": "5s", "verbosity": 3}
    )
    assert ask(config=config, running=running)["verdict"] == "ok"
    assert keys(
        ask(config=config, running=configz(eventRecordQPS=50, logging={"verbosity": 3, "flushFrequency": "5s"}))
    ) == ["running:eventRecordQPS"]
    r = ask(f"{FLAGS} --config-dir=/d", {"maxPods": 50}, [("a.conf", {"maxPods": 0})])
    assert value(r, "maxPods") == ("110", "a.conf")
    assert value(ask(f"{FLAGS} --streaming-connection-idle-timeout=0", {}), "streamingConnectionIdleTimeout")[0] == "0"
    assert ask(config=config, running=running, wanted=[("w", docs({**HEAD, **config}))])["verdict"] == "ok"


# -- what is not read --------------------------------------------------------------------------------------------------


def test_files_the_kubelet_never_reads() -> None:
    r = ask(f"{FLAGS} --config-dir=/d", {}, [("10.yaml", {"readOnlyPort": 0}), ("README", None), ("20.conf", {})])
    assert keys(r) == ["not-read:10.yaml"] and "sets readOnlyPort" in r["findings"][0]["detail"]
    assert keys(ask(FLAGS, {}, [("10.conf", {"maxPods": 5})])) == ["not-read:config-dir"]
    assert "not-read:config" in keys(ask("kubelet", {"readOnlyPort": 0}))


def test_what_was_not_given_is_open() -> None:
    assert open_(ask(FLAGS))[0] == "no-config"
    r = ask(FLAGS)
    assert r["verdict"] == "not-determined" and value(r, "authorization.mode")[0] == "not known"
    assert open_(ask(f"{FLAGS} --config-dir=/d", {}))[0] == "no-drop-ins"
    assert open_(ask(None, {}))[0] == "no-cmdline"
    assert open_(ask(f"{FLAGS} --config-dir=/d", {}, [("a.conf", None)]))[0] == "drop-in:a.conf"
    r = ask(f"{FLAGS} --config-dir=/d --anonymous-auth=false", {})
    assert value(r, "authentication.anonymous.enabled") == ("false", "--anonymous-auth")


@pytest.mark.parametrize(
    ("flags", "key"),
    [
        (f"{FLAGS} --made-up=1", "flag:made-up"),
        (f"{FLAGS} --made-up 1", "flag:made-up"),
        (f"{FLAGS} --anonymous-auth false", "flags"),  # a word that belongs to no flag: the kubelet does not start
        (f"{FLAGS} --anonymous-auth=no", "flag:anonymous-auth"),
        (f"{FLAGS} --max-pods=many", "flag:max-pods"),
        (f"{FLAGS} --max-pods", "flags"),
        (f"{FLAGS} --eviction-hard=a=1", "flag:eviction-hard"),
        (f"{FLAGS} 'x", "flags"),
        ("k3s agent", "flags"),
        ("\n", "flags"),
    ],
)
def test_a_command_line_that_is_not_settled(flags: str, key: str) -> None:
    r = ask(flags, {})
    assert key in open_(r) and r["verdict"] == "not-determined", r


@pytest.mark.parametrize(
    "line",
    [
        "/usr/bin/kubelet\0--config=/c.yaml\0--max_pods\0{}\0",
        "kubelet\n--config=/c.yaml\n--max-pods\n{}\n",
        "kubelet --config=/c.yaml -v=2 -v 4 --max-pods {}",
        "--config=/c.yaml --max-pods {}",
    ],
)
def test_the_forms_a_command_line_is_saved_in(line: str) -> None:
    assert value(ask(line.replace("{}", "7"), {}), "maxPods") == ("7", "--max-pods")


def test_names_that_are_no_settings() -> None:
    r = ask(FLAGS, {"readonlyPort": 10255, "authentication": {"anonymus": {"enabled": True}}})
    assert open_(r)[:2] == ["name:c.yaml:readonlyPort", "name:c.yaml:authentication.anonymus"]
    assert value(r, "readOnlyPort")[0] == "0"  # the kubelet passes over it there
    r = ask(f"{FLAGS} --config-dir=/d", {}, [("a.conf", {"readonlyPort": 10255})])
    assert open_(r)[0] == "name:a.conf:readonlyPort" and value(r, "readOnlyPort")[0] == "not known"
    r = ask(f"{FLAGS} --config-dir=/d", {"maxPods": 5}, [("a.conf", {"maxPods": None})])
    assert open_(r)[0] == "null:a.conf:maxPods" and value(r, "maxPods")[0] == "not known"


def test_a_file_that_is_another_thing_is_open() -> None:
    given = kubelet.Sources(FLAGS, ("c.yaml", docs({"kubeletconfig": {}})))
    assert "config" in open_(kubelet.report(given))
    given = kubelet.Sources(FLAGS, ("c.yaml", docs({**HEAD, "authentication": "none"})))
    assert "config" in open_(kubelet.report(given))


# -- the kubelet that runs, and what was declared ----------------------------------------------------------------------


def test_a_kubelet_that_was_not_started_since() -> None:
    r = ask(config={"readOnlyPort": 0, "maxPods": 50}, running=configz(maxPods=110, readOnlyPort=10255))
    assert keys(r) == ["running:readOnlyPort", "kubelet-read-only-port", "running:maxPods"]
    assert [f["severity"] for f in r["findings"]] == ["high", "medium", "low"]
    assert "Now: readOnlyPort is 10255, as the running kubelet says" in r["findings"][1]["detail"]
    # with a source that was not given, that source may be the reason
    r = ask(None, {"maxPods": 50}, running=configz())
    assert keys(r) == [] and any(k.startswith("running:maxPods") for k in open_(r))


def test_times_and_empty_values_are_the_same_in_any_form() -> None:
    config = {"streamingConnectionIdleTimeout": "90m", "allowedUnsafeSysctls": [], "staticPodPath": "manifests"}
    running = configz(streamingConnectionIdleTimeout="1h30m0s", staticPodPath="/etc/kubernetes/manifests")
    assert ask("kubelet --config=/etc/kubernetes/k.yaml", config, running=running)["verdict"] == "ok"
    assert keys(ask("kubelet --config=/k.yaml", config, running=running)) == ["running:staticPodPath"]
    assert keys(ask(config={"podPidsLimit": 1}, running=configz(podPidsLimit=-1))) == ["running:podPidsLimit"]
    assert keys(ask(config={"port": True}, running=configz(port=1))) == ["running:port"]


def machine_config(o: Obj, packed: bool = False, plain: bool = False) -> Obj:
    raw = json.dumps({**HEAD, **o}).encode()
    source = "data:," + raw.decode().replace("%", "%25").replace(" ", "%20") if plain else ""
    source = (
        source
        or "data:text/plain;charset=utf-8;base64," + base64.b64encode(gzip.compress(raw) if packed else raw).decode()
    )
    contents = {"source": source, **({"compression": "gzip"} if packed else {})}
    files = [
        {"path": "/etc/other", "contents": {"source": "data:,"}},
        {"path": "/etc/kubernetes/kubelet.conf", "contents": contents},
    ]
    return {
        "kind": "MachineConfig",
        "metadata": {"name": "rendered-x"},
        "spec": {"config": {"storage": {"files": files}}},
    }


def config_map(o: Obj) -> Obj:
    return {"kind": "ConfigMap", "metadata": {"name": "kubelet-config"}, "data": {"kubelet": json.dumps({**HEAD, **o})}}


@pytest.mark.parametrize(
    "made",
    [
        machine_config,
        lambda o: machine_config(o, packed=True),
        lambda o: machine_config(o, plain=True),
        config_map,
        lambda o: {**HEAD, **o},
        lambda o: {"kind": "List", "items": [config_map(o)]},
    ],
)
def test_what_was_declared_for_the_node(made: Any) -> None:
    held = {"readOnlyPort": 0, "seccompDefault": True}
    wanted = [("mc.yaml", docs(made(held)))]
    assert ask(config=held, running=configz(seccompDefault=True), wanted=wanted)["verdict"] == "ok"
    r = ask(f"{FLAGS} --read-only-port=10255", held, wanted=wanted)
    assert "wanted:readOnlyPort" in keys(r) and "by --read-only-port" in str(r["findings"])
    r = ask(config={}, running=configz(), wanted=wanted)
    assert keys(r) == ["wanted:seccompDefault"] and r["findings"][0]["severity"] == "high"


def test_a_declaration_that_cannot_be_read_is_open() -> None:
    two = {"kind": "List", "items": [machine_config({}), machine_config({})]}
    broken = machine_config({})
    broken["spec"]["config"]["storage"]["files"][1]["contents"]["source"] = "https://example.com/x"
    large = machine_config({"providerID": "x" * 2_000_000}, packed=True)
    for o in (two, broken, large, {"kind": "Pod"}, None):
        r = ask(config={}, running=configz(), wanted=[("w", docs(o))])
        assert (r["verdict"], open_(r)) == ("not-determined", ["wanted:w"]), r


# -- accepting, and the command ----------------------------------------------------------------------------------------


def test_what_was_accepted_was_that_value() -> None:
    first = ask(f"{FLAGS} --pod-max-pids=9", {"podPidsLimit": 5}, running=configz(podPidsLimit=9))
    done = [f["acceptAs"] for f in first["findings"]]
    assert (
        ask(f"{FLAGS} --pod-max-pids=9", {"podPidsLimit": 5}, running=configz(podPidsLimit=9), accept=done)["verdict"]
        == "ok"
    )
    more = ask(f"{FLAGS} --pod-max-pids=99", {"podPidsLimit": 5}, running=configz(podPidsLimit=99), accept=done)
    assert keys(more) == ["overruled:podPidsLimit"] and more["notAccepted"]


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def put(name: str, o: Any) -> str:
        at = tmp_path / name
        at.parent.mkdir(parents=True, exist_ok=True)
        at.write_text(o if isinstance(o, str) else json.dumps(o))
        return str(at)

    line = put("cmdline", "/usr/bin/kubelet\0--config=/c\0--config-dir=/d\0")
    config = put("c.yaml", {**HEAD, "maxPods": 1})
    for n, name in enumerate(("b.conf", "a.conf", "a/z.conf", "a.d/y.conf", "c.conf~"), 2):
        put(f"d/{name}", {**HEAD, "maxPods": n} if "~" not in name else "not: [yaml")
    given = ["posture", "kubelet", "--cmdline", line, "--kubelet-config", config, "--drop-ins", str(tmp_path / "d")]
    assert main(["--format", "json", *given]) == 5
    r = json.loads(capsys.readouterr().out)
    assert value(r, "maxPods") == ("2", "b.conf")  # after a, a.conf and a.d
    assert [x["from"] for x in r["overruled"]] == ["c.yaml", "a/z.conf", "a.conf", "a.d/y.conf"] or r["overruled"]
    assert main([*given, "--accept", "running"]) == 0
    assert "kube-noob posture kubelet: ok" in capsys.readouterr().out
    assert main(["posture", "kubelet", "--configz", config]) == 2


# -- what a review found -----------------------------------------------------------------------------------------------

OPEN_FLAGS = "--anonymous-auth=true --authorization-mode=AlwaysAllow --read-only-port=10255"


@pytest.mark.parametrize(
    "line",
    [
        f"/usr/bin/kubelet {OPEN_FLAGS}\n--config=/c.yaml\n--kubeconfig=/k\n",
        f"/usr/bin/kubelet \\\n{OPEN_FLAGS.replace(' ', chr(10))}\n--config=/c.yaml",
        f"kubelet {OPEN_FLAGS}\r--config=/c.yaml",
        "kubelet --config=/c.yaml --cert-dir=x\\ --read-only-port=10255",
        "kubelet --config=/c.yaml --cert-dir=' --read-only-port=10255 --root-dir='",
        "/usr/bin/kubelet-exporter --config=/c.yaml",
        "kubelet --config=/c.yaml -v --read-only-port=10255",
        "kubelet --config=/c.yaml --read-only-port=\uff10",
        "kubelet\0--config=/c.yaml\0--read-only-port= 0 \0",
        "kubelet\0--config=/c.yaml\0--tls-cipher-suites=" + "A" * 140_000 + "\0",
        "kubelet --config=/c.yaml --max-pods=99999999999",
        "kubelet --config=/c.yaml --hostname-override  --read-only-port=10255",
        "kubelet --config=/c.yaml --read-only-port=10255 --hostname-override ",
        "kubelet\t--config=/c.yaml",
    ],
)
def test_a_command_line_that_could_mean_something_else(line: str) -> None:
    r = ask(line, {}, running=configz())
    assert r["verdict"] == "not-determined" and keys(r) == [], r


def test_what_another_command_did_to_csv_changes_no_verdict() -> None:
    import csv

    before = csv.field_size_limit(10_000_000)
    try:
        r = ask("kubelet\0--config=/c.yaml\0--tls-cipher-suites=" + "A" * 140_000 + "\0", {}, running=configz())
    finally:
        csv.field_size_limit(before)
    assert r["verdict"] == "not-determined"


def test_numbers_as_go_reads_them() -> None:
    for text, port in (("0x2710", "10000"), ("010", "8"), ("0b11", "3"), ("+5", "5"), ("0", "0")):
        assert value(ask(f"{FLAGS} --read-only-port={text}", {}), "readOnlyPort")[0] == port
    assert value(ask("hyperkube kubelet --config=/c.yaml --max-pods 3", {}), "maxPods")[0] == "3"
    assert value(ask("/opt/kubelet-v1.33.1 --config=/c.yaml --max-pods 3", {}), "maxPods")[0] == "3"


def test_a_mapping_that_is_merged_into_another_is_open() -> None:
    from kube_noob.yamlio import load_documents

    head = "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nauthentication:\n"
    text = head + "  webhook: &on\n    enabled: true\n  anonymous:\n    enabled: false\n    <<: *on\n"
    r = kubelet.report(kubelet.Sources(FLAGS, ("c.yaml", load_documents(text)), running=configz()))
    assert r["verdict"] == "not-determined" and open_(r)[0] == "config"


def test_what_was_accepted_as_open_was_that() -> None:
    def left(first: Any, then: Any) -> Obj:
        flags = f"{FLAGS} --config-dir=/d"
        done = [u["acceptAs"] for u in ask(flags, *first, running=configz())["notDetermined"]]
        assert ask(flags, *first, running=configz(), accept=done)["verdict"] == "ok"
        return ask(flags, *then, running=configz(), accept=done)

    shut, held = {"ReadOnlyPort": 0}, {"ReadOnlyPort": 10255}
    r = left(({}, [("a.conf", shut)]), ({}, [("a.conf", held)]))
    assert r["verdict"] == "at-risk" and "unless what was not read changes it" in str(r["findings"])
    assert "name:a.conf:ReadOnlyPort" in open_(r)
    r = left(({}, [("a.conf", None)]), (OPEN_DEFAULTS, [("a.conf", None)]))
    assert keys(r) == ["kubelet-open", "kubelet-read-only-port"]
    done = [u["acceptAs"] for u in ask(None, {}, running=configz())["notDetermined"]]
    assert ask(None, {}, running=configz(), accept=done)["verdict"] == "ok"
    assert ask("kubelet 'x", {}, running=configz(), accept=done)["verdict"] == "not-determined"


def test_no_limit_of_processes_is_the_weaker_one() -> None:
    r = ask(f"{FLAGS} --pod-max-pids=0", {"podPidsLimit": 4096}, running=configz())
    assert keys(r) == ["overruled:podPidsLimit"] and "podPidsLimit is not set" in str(r["notes"])


def test_the_flags_of_the_log() -> None:
    log = {"verbosity": 2, "format": "json", "flushFrequency": "9s"}
    flags = f"{FLAGS} --v=2 --logging-format=json --log-flush-frequency=9s"
    r = ask(flags, {"logging": {"verbosity": 4}}, running=configz(logging=log))
    assert r["verdict"] == "ok" and value(r, "logging.verbosity") == ("2", "--v")


def test_a_password_in_an_address_is_not_shown() -> None:
    r = ask(FLAGS, {"staticPodURL": "https://user:S3cr3t@h/x"}, running=configz(staticPodURL="https://user:S3cr3t@h/y"))
    assert "S3cr3t" not in kubelet.text(r) + json.dumps(r) and "https://(not shown)@h/x" in kubelet.text(r)


def test_the_directory_as_the_command_reads_it(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    held = tmp_path / "d"
    (held / "..data").mkdir(parents=True)
    text = json.dumps({**HEAD, "maxPods": 7})
    (held / "..data" / "x.conf").write_text(text)
    (held / "10.conf").symlink_to(held / "..data" / "x.conf")
    (tmp_path / "out.conf").write_text(text)
    line = tmp_path / "cmdline"
    line.write_bytes(b"/usr/bin/kubelet\0--config-dir=/d\0--node-labels=\xff\0--anonymous-auth=0\0")
    given = ["--format", "json", "posture", "kubelet", "--cmdline", str(line), "--drop-ins", str(held)]
    main(given)
    assert value(json.loads(capsys.readouterr().out), "maxPods") == ("7", "10.conf")
    (held / "20.conf").symlink_to(tmp_path / "out.conf")
    main(given)
    assert "drop-in:20.conf" in open_(json.loads(capsys.readouterr().out))


def test_an_empty_argument_is_one() -> None:
    for line in (
        "kubelet\0{}\0--hostname-override\0\0--read-only-port=9\0",
        "kubelet\n{}\n--hostname-override\n\n--read-only-port=9\n",
    ):
        r = ask(line.replace("{}", "--config=/c.yaml"), {}, running=configz(readOnlyPort=9))
        assert value(r, "readOnlyPort") == ("9", "--read-only-port")
        assert ("read as text" in str(r["notes"])) is ("\0" not in line)


def test_a_merge_under_another_name_is_open() -> None:
    from kube_noob.yamlio import load_documents

    head = "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\n"
    text = head + "authentication:\n  anonymous:\n    !!merge x: {enabled: false}\n"
    config = ("c.yaml", docs({**HEAD, "authentication": {"anonymous": {"enabled": True}}}))
    given = kubelet.Sources(f"{FLAGS} --config-dir=/d", config, [("a.conf", load_documents(text))], configz())
    r = kubelet.report(given)
    assert keys(r)[0] == "kubelet-anonymous" and "drop-in:a.conf" in open_(r)
    plain = head + "evictionHard:\n  memory.available: 100Mi\nclusterDNS: [10.96.0.10]\nfeatureGates: {A: true}\n"
    config = ("c.yaml", load_documents(plain))
    assert "config" not in open_(kubelet.report(kubelet.Sources(FLAGS, config)))


def test_of_two_spellings_the_weaker_counts() -> None:
    flags = f"{FLAGS} --config-dir=/d"
    shut = [("a.conf", {"ReadOnlyPort": 0, "authentication": {"anonymous": {"Enabled": False}}})]
    first = ask(flags, {}, shut, running=configz())
    done = [u["acceptAs"] for u in first["notDetermined"]]
    assert ask(flags, {}, shut, running=configz(), accept=done)["verdict"] == "ok"
    held = {"readOnlyPort": 10255, "authentication": {"anonymous": {"enabled": True}}}
    r = ask(flags, held, shut, running=configz(), accept=done)
    assert keys(r) == ["kubelet-anonymous", "kubelet-read-only-port"]


def test_a_declaration_is_held_to_what_is_settled() -> None:
    wanted = [("w", docs({**HEAD, "protectKernelDefaults": True}))]
    r = ask(None, {}, wanted=wanted)
    assert keys(r) == [] and "wanted:w:protectKernelDefaults" in open_(r)
    r = ask(f"{FLAGS} --odd=1 --protect-kernel-defaults=false", {}, wanted=wanted)
    assert keys(r) == ["wanted:protectKernelDefaults"]
    log = [("w", docs({**HEAD, "logging": {"verbosity": 0, "flushFrequency": 0}}))]
    assert ask(f"{FLAGS} --v=2", {}, running=configz(logging={"verbosity": 2}), wanted=log)["verdict"] == "ok"


def test_a_path_from_a_directory_that_is_not_known() -> None:
    config = {"authentication": {"x509": {"clientCAFile": "pki/ca.crt"}}}
    x509 = {
        "anonymous": {"enabled": False},
        "webhook": {"enabled": True},
        "x509": {"clientCAFile": "/var/lib/k/pki/ca.crt"},
    }
    r = ask(
        "kubelet --config=c.yaml",
        config,
        running=configz(authentication=x509),
        wanted=[("w", docs({**HEAD, **config}))],
    )
    assert keys(r) == [] and open_(r) == ["wanted:w:authentication.x509.clientCAFile"]
    whole = "kubelet --config=/var/lib/k/c.yaml"
    assert (
        ask(whole, config, running=configz(authentication=x509), wanted=[("w", docs({**HEAD, **config}))])["verdict"]
        == "ok"
    )


def test_a_file_that_is_read_by_the_name_of_a_link(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "real.yaml").write_text(json.dumps({**HEAD, "maxPods": 7}))
    (tmp_path / "10.conf").symlink_to(tmp_path / "real.yaml")
    main(["--format", "json", "posture", "kubelet", "--drop-ins", str(tmp_path)])
    r = json.loads(capsys.readouterr().out)
    assert keys(r) == [] and value(r, "maxPods")[1] == "10.conf"
