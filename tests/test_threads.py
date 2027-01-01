# ruff: noqa: E501 -- packets, manifests and what a node prints are clearer on one line
"""`posture threads` (G706): code that came from no file, told apart from programs that make their own."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from kube_noob import threads as T
from kube_noob.cli import main

LIBC = "/usr/lib/libc.so.6"


def ident(n: int) -> str:
    return f"{n:064x}"


def process(pid: int, box: int, *maps: str, exe: str = "/app/server", name: str = "server", threads: list[str] | None = None, extra: str = "") -> str:  # fmt: skip
    rows = [
        f"process\t{pid}\t/kubepods/pod1/{ident(box)}",
        f"exe\t{exe}",
        f"status\tName\t{name}",
        "status\tState\tS (sleeping)",
    ]
    rows += [extra] if extra else []
    rows += [f"map\t1000-2000\tr-xp\t77\t0\t{exe}", *maps, "maps\t90"]
    rows += threads or [f"thread\t{pid}\t0\t0000000000000000\t2\t1\t0x7f0000000010\t{name}"]
    return "\n".join([*rows, "rings\t0", f"end\t{pid}"])


def node(*held: str, done: bool = True) -> str:
    return (
        "\n".join([T.FORMAT, "node\tkernel/hostname\tnode-a", *held, *([f"done\t{len(held)}"] if done else [])]) + "\n"
    )


def pods(*names: str) -> list[dict[str, Any]]:
    return [
        {
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": n, "namespace": "shop", "ownerReferences": [{"kind": "StatefulSet", "name": n.rpartition("-")[0], "controller": True}]},
            "spec": {"nodeName": "node-a", "containers": [{"name": "c", "image": "i"}]},
            "status": {"containerStatuses": [{"name": "c", "containerID": f"containerd://{ident(i)}", "state": {"running": {}}}]},
        }
        for i, n in enumerate(names, 1)
    ]  # fmt: skip


BARE = "map\t7f0000000000-7f0000001000\trwxp\t0\t4\t"
IN_IT = "thread\t9\t0\t0000000000000000\t2\t1\t0x7f0000000007\tx"


def one(text: str, objects: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return T.report([("n", text)], objects or [])


def test_a_quiet_program_says_nothing() -> None:
    r = one(node(process(5, 1)), pods("web-0"))
    assert not r["findings"] and T.exit_code(r) == 0 and r["looked"] == {"shop/web": 1}


def test_memory_without_a_file_is_told_and_is_worse_when_a_thread_calls_from_it() -> None:
    still = "thread\t5\t0\t0000000000000000\t2\t1\t0x1500\tserver"
    assert one(node(process(5, 1, BARE, threads=[still])))["findings"][0]["level"] == "medium"
    assert one(node(process(5, 1, BARE, threads=[still, IN_IT])))["findings"][0]["level"] == "high"


def test_java_makes_such_memory_and_is_not_called_clean() -> None:
    jvm = "map\t3000-4000\tr-xp\t88\t0\t/usr/lib/jvm/lib/server/libjvm.so"
    still = "thread\t5\t0\t0000000000000000\t2\t1\t0x3500\tjava"
    r = one(node(process(5, 1, jvm, BARE, exe="/usr/bin/java", threads=[still])))
    assert not r["findings"] and T.exit_code(r) == 0
    assert "Java makes such" in r["explainedNotLookedInto"][0] and "not looked into" in T.text(r)
    r = one(node(process(5, 1, jvm, BARE, exe="/usr/bin/java", threads=[still, IN_IT])))
    assert r["findings"][0]["level"] == "high" and "calls the kernel through its libraries" in r["findings"][0]["why"]


def test_the_one_copy_that_differs_is_told_first_and_what_all_have_is_only_to_look_at() -> None:
    bad = f"map\t5000-6000\tr-xp\t99\t4\t{LIBC}"
    good = f"map\t5000-6000\tr-xp\t99\t0\t{LIBC}"
    r = one(node(process(5, 1, good), process(6, 2, bad), process(7, 3, good)), pods("web-0", "web-1", "web-2"))
    assert [(x["level"], x["in"]) for x in r["findings"]] == [("high", ["shop/web-1/c"])]
    assert "1 of its 3 copies" in r["findings"][0]["copies"]
    r = one(node(process(5, 1, bad), process(6, 2, bad)), pods("web-0", "web-1"))
    assert [x["level"] for x in r["findings"]] == ["look"] and T.exit_code(r) == 0


def test_programs_without_a_file_a_borrowed_name_and_a_tracer() -> None:
    r = one(
        node(
            process(5, 1, exe="/memfd:x (deleted)"),
            process(6, 2, exe="/app/server (deleted)"),
            process(7, 3, name="kworker/0:1"),
            process(8, 4, extra="tracer\t99\t/usr/bin/gdb\t"),
        )
    )
    told = {x["what"]: x["level"] for x in r["findings"]}
    assert told["a program calls itself a part of the kernel"] == "high"
    assert told["a program runs from memory and from no file"] == "high"
    assert {"the file of a running program is gone", "another process holds this one and can change it"} <= set(told)


def test_a_thread_without_the_fence_of_the_others() -> None:
    fenced = "thread\t5\t0\t0000000000000000\t2\t1\t0x1500\tmain"
    loose = "thread\t6\t0\t0000000000000000\t0\t0\t0x1500\tworker"
    r = one(node(process(5, 1, threads=[fenced, loose])))
    assert "no seccomp filter" in r["findings"][0]["why"]
    main, other = loose.replace("\t6\t", "\t5\t"), fenced.replace("\t5\t", "\t6\t")
    assert not one(node(process(5, 1, threads=[main, other])))["findings"]  # stricter is no hole


def test_what_could_not_be_read_is_no_quiet_answer() -> None:
    blind = process(5, 1).replace("maps\t90", "maps\t0")
    assert T.exit_code(one(node(blind))) == 5
    assert T.exit_code(one(node(process(5, 1), done=False))) == 5
    assert T.exit_code(one(node())) == 5
    assert T.exit_code(one(node(process(5, 1)), pods("web-0", "web-1"))) == 5  # web-1 runs there and was not seen
    assert T.exit_code(one(node(process(5, 1), process(6, 7)), pods("web-0"))) == 5  # a container of no pod
    assert T.exit_code(one(node(process(5, 1) + "\nprocess\tx"))) == 5
    with pytest.raises(T.NotEvidence):
        one("hello")


def test_a_name_with_a_new_line_or_a_tab_forges_nothing() -> None:
    r = one(node(process(5, 1, "map\t5000-6000\tr-xp\t9\t0\t/tmp/a\tb\\ndone")))
    assert not r["notDetermined"] and r["processes"] == 1


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="it reads /proc")
def test_the_script_reads_a_proc_and_its_words_are_read_back(tmp_path: Path) -> None:
    d = tmp_path / "77"
    (d / "task" / "77").mkdir(parents=True)
    (d / "fd").mkdir()
    (d / "cgroup").write_text(f"0::/kubepods/pod1/{ident(1)}\n")
    (d / "exe").symlink_to("/app/a\nprocess\t1\tx")
    (d / "status").write_text("Name:\tserver\nState:\tS (sleeping)\nPPid:\t1\nTracerPid:\t0\nUid:\t0\t0\t0\t0\n")
    (d / "task/77/status").write_text(
        "Name:\tserver\nUid:\t0\t0\t0\t0\nCapEff:\t00000000a80425fb\nNoNewPrivs:\t1\nSeccomp:\t2\n"
    )
    (d / "task/77/syscall").write_text("34 0x0 0x0 0x0 0x0 0x0 0x0 0x7ffd 0x7f0000000007\n")
    (d / "smaps").write_text(
        "1000-2000 r-xp 00000000 08:01 77 /app/a b\nAnonymous: 0 kB\n3000-4000 rw-p 00000000 00:00 0 \nAnonymous: 8 kB\n"
        "7f0000000000-7f0000001000 rwxp 00000000 00:00 0 \nAnonymous: 4 kB\n"
    )
    script = tmp_path / "s.sh"
    script.write_text(T.script())
    out = subprocess.run(["sh", str(script), str(tmp_path)], capture_output=True, text=True, check=True).stdout  # noqa: S607
    n = T.read("n", out)
    p = n.processes[0]
    assert not n.gaps and len(n.processes) == 1 and p.whole and p.name == "server"
    assert [(m.may, m.path, m.own) for m in p.maps] == [("r-xp", "/app/a b", 0), ("rwxp", "", 4)]
    assert p.threads[0].at == 0x7F0000000007 and p.threads[0].seccomp == "2"
    assert one(out)["findings"][0]["level"] == "high"


def test_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["posture", "threads", "--script"]) == 0
    assert capsys.readouterr().out == T.script()
    assert main(["posture", "threads"]) == 2
    f = tmp_path / "n.txt"
    f.write_text(node(process(5, 1, exe="/memfd:x (deleted)")))
    g = tmp_path / "p.json"
    g.write_text(json.dumps(pods("web-0")[0]))
    assert main(["posture", "threads", str(f), "-f", str(g)]) == 1
    assert "shop/web-0/c" in capsys.readouterr().out


def test_code_that_can_be_written_while_it_runs_and_was_changed_is_told() -> None:
    r = one(node(process(7, 1, "map\t7f00-7f90\trwxp\t99\t64\t/usr/lib/libc.so.6")))
    assert [x["what"] for x in r["findings"]] == ["code in memory is not what the file says"]
    assert "still be written to" in r["findings"][0]["why"] and T.exit_code(r) == 1
    assert not one(node(process(7, 1, "map\t7f00-7f90\trwxp\t99\t0\t/usr/lib/libc.so.6")))["findings"]
