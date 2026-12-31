"""`posture sensor` (G708). What needs a kernel and root is in scripts/sensor_node_test.py; this is the rest."""

from __future__ import annotations

import io
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

import pytest
import yaml

from kube_noob import lookout, sensor
from kube_noob.cli import main

ID = "ab" * 32
linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="it reads /proc and ends processes")


class Quiet:
    """A kernel that is asked and says nothing."""

    def __init__(self, ask: bool) -> None:
        self.ask, self.fd, self.marked = ask, -1, list[tuple[str, int]]()

    def mark(self, path: str, how: int) -> str:
        self.marked.append((path, how))
        return ""


def worker(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *refuse: str) -> tuple[sensor.Worker, io.StringIO]:
    monkeypatch.setattr(sensor, "Kernel", Quiet)
    out = io.StringIO()
    (tmp_path / f"web-0_shop_web-{ID}.log").touch()
    w = sensor.Worker(sensor.Node(logs=str(tmp_path)), out, lambda _: None, refuse)
    return w, out


@linux
def test_only_what_changed_after_the_container_began_is_refused_and_only_where_it_was_asked(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    w, _ = worker(monkeypatch, tmp_path, "shop")
    f = tmp_path / "x"
    f.write_text("x")
    os.utime(f, (1, 1))  # turned back by hand: the kernel's own time of the change is what counts
    fd = os.open(f, os.O_RDONLY)
    try:
        for ns, began, no in (
            ("shop", time.time() - 60, True),
            ("shop", time.time() + 60, False),
            ("other", 0.0, False),
        ):
            w.boxes[ID] = sensor.Box(ID, began, ns, "web-0", "web")
            assert w._is_late(fd, ID) is no
        assert w._is_late(fd, "of nobody") is False
    finally:
        os.close(fd)


@linux
def test_what_it_writes_is_read_by_lookout_as_tetragons_export(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    w, out = worker(monkeypatch, tmp_path)
    box = sensor.Box(ID, time.time() - 600, *w.node.called(ID))
    assert (box.namespace, box.pod, box.name) == ("shop", "web-0", "web")
    w._tell(time.time(), os.getpid(), "/tmp/x", "-a", box, "execve", {"writtenAfterStart": True}, (1, 2))
    w._tell(time.time(), os.getpid(), "/memfd:y (deleted)", "", box, "procFS", {}, (1, 3))
    told: list[dict[str, Any]] = []
    e = lookout.Engine(told.append)
    for line in out.getvalue().splitlines():
        e.process_line(line)
    e.end()
    assert e.processes == 2 and not e.unread
    kinds = {k for i in e.done for k, _ in i.signals}
    assert {"dropped", "writable", "fileless"} <= kinds


def test_loss_and_life_are_in_tetragons_words(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    w, out = worker(monkeypatch, tmp_path)
    w._line({"rate_limit_info": {"number_of_dropped_process_events": "3"}}, time.time())
    w._line({"test": {"arg0": "0"}}, time.time())
    e = lookout.Engine(lambda _: None)
    for line in out.getvalue().splitlines():
        e.process_line(line)
    assert e.lost and not e.unread


@linux
def test_the_nodes_own_file_system_is_never_asked_about(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    w, _ = worker(monkeypatch, tmp_path, "shop")
    box = sensor.Box(ID, 1.0, "shop", "web-0", "web")
    monkeypatch.setattr(
        w.node, "mounts", lambda _: [("/", "rw", "ext4"), ("/proc", "rw", "proc"), ("/x", "rw,noexec", "ext4")]
    )
    w._watch(box, os.getpid())  # this process has the root of the machine it is on
    assert "node's own file system" in box.unwatched[0]
    assert not w.strict.marked and not w.kernel.marked  # type: ignore[union-attr, attr-defined]


@linux
def test_one_that_gives_no_sign_is_ended() -> None:
    hear, beat = os.pipe()
    child = os.fork()
    if child == 0:
        time.sleep(60)
        os._exit(0)
    began = time.monotonic()
    code = sensor._watch(child, hear, [], strict=True)
    os.close(beat)
    os.close(hear)
    assert code == -1 and 1.5 < time.monotonic() - began < 10
    with pytest.raises(ProcessLookupError):
        os.kill(child, signal.SIGCONT)


def test_the_file_begins_anew_and_keeps_the_one_before(tmp_path: Path) -> None:
    f = sensor._File(tmp_path / "e", most=20)
    for _ in range(3):
        f.write("0123456789\n")
    f.flush()
    assert (tmp_path / "e").read_text() == "0123456789\n" and (tmp_path / "e.1").exists()


def test_what_it_would_put_on_a_node(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["posture", "sensor", "--manifest", "--refuse", "shop", "--image", "i@sha256:1"]) == 0
    _, net, ds = yaml.safe_load_all(capsys.readouterr().out)
    spec = ds["spec"]["template"]["spec"]
    first, second = spec["containers"]
    assert first["securityContext"]["capabilities"] == {
        "drop": ["ALL"],
        "add": ["SYS_ADMIN", "SYS_PTRACE", "DAC_READ_SEARCH"],
    }
    assert second["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    assert spec["automountServiceAccountToken"] is False and "hostNetwork" not in spec
    assert not any(c["securityContext"].get("privileged") for c in spec["containers"])
    assert net["spec"]["policyTypes"] == ["Ingress", "Egress"] and "egress" not in net["spec"]
    assert first["args"][-2:] == ["--refuse", "shop"]
    assert main(["posture", "sensor", "--manifest", "--refuse", "Not A Name"]) == 2
    assert main(["posture", "sensor", "--manifest", "--image", "i:latest"]) == 2
