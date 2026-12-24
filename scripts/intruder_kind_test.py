#!/usr/bin/env python3
"""An intruder in a real cluster, from the first look for credentials to the last closed door (G645, G646).

It leaves a decoy, then does what an intruder in a pod does with the pod's own token: reads the decoy and tries it,
makes a token that outlives the pod, leaves a CronJob behind, and goes on from outside the cluster. Everything
kube-noob says is worked out from the audit log the API server wrote of it. Then the printed scripts run, in order, and
the same tokens are tried again: `respond --after` must see the one that still works, and the API server must refuse it
once the account is made again.

Usage: python scripts/intruder_kind_test.py --image kindest/node:...   (needs kind, kubectl and Docker), or
       python scripts/intruder_kind_test.py --audit-log FILE   (the current cluster, which writes its log to FILE)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import quota_kind_test as kind
import respond_kind_test as steps
import unseen_kind_test as audited

Obj = dict[str, Any]
NS, DECOY = "shop", "deployer"
MAY = "secrets,configmaps,serviceaccounts/token,cronjobs.batch"


def noob(*args: str) -> tuple[int, str, str]:
    p = subprocess.run([kind.KUBE_NOOB, *args], capture_output=True, text=True, timeout=300, check=False)
    if p.returncode not in {0, 1, 5}:
        raise RuntimeError(f"kube-noob {' '.join(args[:4])} ended with {p.returncode}: {p.stderr[:400]}")
    return p.returncode, p.stdout, p.stderr


class Log:
    """The API server's audit log, copied when it is asked for: what happened a moment ago is written a moment later."""

    def __init__(self, home: Path, here: Path | None) -> None:
        self.home, self.here = home, here

    def now(self) -> str:
        time.sleep(3)
        if self.here:
            return str(self.here)
        copy = self.home / "audit.log"
        node = f"{audited.CLUSTER}-control-plane"
        copy.write_text(audited.run(audited.DOCKER, "exec", node, "cat", audited.LOG), encoding="utf-8")
        return str(copy)


class Thief:
    """Somebody with a token and nothing else, on a machine that is not in the cluster."""

    def __init__(self, home: Path, name: str, token: str) -> None:
        held = json.loads(kind.kubectl("config", "view", "--minify", "--raw", "-o", "json"))
        cluster = held["clusters"][0]["cluster"]
        self.file = home / f"{name}.json"
        self.file.touch(mode=0o600)
        self.file.write_text(json.dumps({
            "apiVersion": "v1", "kind": "Config", "current-context": "c",
            "clusters": [{"name": "c", "cluster": cluster}], "users": [{"name": "u", "user": {"token": token}}],
            "contexts": [{"name": "c", "context": {"cluster": "c", "user": "u", "namespace": NS}}],
        }), encoding="utf-8")  # fmt: skip

    def does(self, *args: str) -> tuple[bool, str]:
        p = subprocess.run([kind.KUBECTL, "--kubeconfig", str(self.file), *args], capture_output=True, text=True,
                           timeout=60, check=False)  # fmt: skip
        return p.returncode == 0, p.stdout if p.returncode == 0 else p.stderr


def stamp() -> str:
    """A moment that is safely between what was done and what comes next."""
    time.sleep(2)
    at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    time.sleep(2)
    return at


def story(home: Path, log: Log) -> list[str]:
    problems: list[str] = []

    def must(right: bool, what: str) -> None:
        print(f"{'ok  ' if right else 'FAIL'} {what}", flush=True)
        if not right:
            problems.append(what)

    me = json.loads(kind.kubectl("auth", "whoami", "-o", "json"))["status"]["userInfo"]["username"]
    kind.kubectl("create", "namespace", NS)
    kind.kubectl("-n", NS, "create", "serviceaccount", "web")
    kind.kubectl("-n", NS, "create", "role", "web", "--verb=get,list,create", f"--resource={MAY}")
    kind.kubectl("-n", NS, "create", "rolebinding", "web", "--role=web", f"--serviceaccount={NS}:web")
    kind.apply([steps.workload("Deployment", NS, "web", 1, serviceAccountName="web")])
    steps.ready(NS, "deploy/web")
    pod = steps.labelled(NS, "web")[0]["metadata"]["name"]

    # Before: a decoy that opens nothing, and that the pod's account can find.
    code, objects, said = noob("--cluster-enabled", "decoy", "make", f"{NS}/{DECOY}")
    must(code == 0 and f"ServiceAccount {NS}/web" in said, "the decoy is harmless, and it says who can find it")
    kind.kubectl("apply", "-f", "-", stdin=objects)
    secret = ("get", "secret", f"{DECOY}-token", "-o", "jsonpath={.data.token}")
    steps.until(lambda: bool(kind.kubectl("-n", NS, *secret)), 60)
    check = ("--format", "json", "decoy", "check", f"{NS}/{DECOY}", "--tested-by", me, "--audit-log")
    code, out, _ = noob(*check, log.now())
    before = json.loads(out)
    must(before["verdict"] == "not-determined" and before["since"] is not None and not before["read"],
         "nobody was at the decoy but us, and a minute of silence is not called quiet")  # fmt: skip

    # The intruder has the pod's token, takes it away and works from outside.
    stolen = kind.kubectl("-n", NS, "create", "token", "web", "--bound-object-kind=Pod", f"--bound-object-name={pod}",
                          "--duration=1h").strip()  # fmt: skip
    thief = Thief(home, "stolen", stolen)
    found, held = thief.does(*secret)
    bait = subprocess.run(["base64", "-d"], input=held, capture_output=True, text=True, check=True).stdout  # noqa: S607
    must(found and bool(bait), "the case is what it says: the intruder reads the decoy")
    opened, why = Thief(home, "bait", bait).does("get", "secrets")
    must(not opened and "orbidden" in why, "the decoy's token opens nothing")
    made, lasting = thief.does("create", "token", "web", "--duration=8h")
    must(made, "the case is what it says: the intruder makes a token that names no pod")
    later = Thief(home, "lasting", lasting.strip())
    must(later.does("create", "cronjob", "backup", f"--image={steps.IMAGE}", "--schedule=0 0 1 1 *")[0],
         "the case is what it says: the intruder leaves a CronJob")  # fmt: skip

    # Found out.
    code, out, _ = noob(*check, log.now())
    seen = json.loads(out)
    must(
        code == 1 and [x["pod"] for x in seen["read"]] == [f"{NS}/{pod}"], "the decoy names the pod that lost its token"
    )
    # kubectl asks what the API holds first, which every account may.
    tried = [x for x in seen["used"] if "secrets" in x["what"]]
    must(bool(tried) and all(x["refused"] for x in tried) and all(x["from"] for x in seen["used"]),
         "it says from which address its token was used")  # fmt: skip

    report, scripts = steps.ask(NS, pod, "--audit-log", log.now())
    must(report["verdict"] == "way-open" and f"{NS}/{DECOY}-token" in report["did"]["secrets"],
         "respond has the Secret that was read")  # fmt: skip
    must(report["accountAgain"] and [x["account"] for x in report["did"]["minted"]] == [f"{NS}/web"],
         "it has the token that names no pod")  # fmt: skip
    must(any("cronjobs" in x["what"] for x in report["did"]["elsewhere"]), "it has the CronJob, made with that token")

    # The advice everybody gives: cut it off, delete the pod. The token that was made goes on.
    keep = home / "kept"
    keep.mkdir()
    for step in ("keep", "cut", "end"):
        steps.run(scripts[step], keep)
    must(steps.until(lambda: not thief.does("get", "configmaps")[0], 40), "the stolen token ends with the pod")
    at = stamp()
    must(later.does("get", "configmaps")[0], "the case is what it says: the other token does not")
    held_pod = next(keep.glob("evidence-*/pod.yaml"))
    gone = ("--pod-file", str(held_pod), "--audit-log")
    report, scripts = steps.ask(NS, pod, *gone, log.now(), "--after", at)
    must(report["verdict"] == "still-acting" and all(x["from"] for x in report["after"]["acts"]),
         "afterwards it says that somebody still acts, and from where")  # fmt: skip

    # What respond adds to it.
    steps.run(scripts["rights"])
    must(steps.until(lambda: not later.does("get", "configmaps")[0], 40), "the account has no rights any more")
    must(steps.takes(lasting.strip()), "the case is what it says: its token is still taken")
    steps.run(scripts["account"])
    must(steps.until(lambda: not steps.takes(lasting.strip()), 40), "made again, the account ends the token")
    at = stamp()
    later.does("get", "configmaps")
    thief.does("get", "configmaps")
    report, _ = steps.ask(NS, pod, *gone, log.now(), "--after", at)
    after = report["after"]
    must(
        not after["acts"] and after["verdict"] == "not-determined", "nobody acts now, and it is too early to say quiet"
    )
    must(any(x["from"] for x in after["tried"]), "it says where the dead tokens are still tried from")
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--image")
    which.add_argument("--audit-log", type=Path)
    a = parser.parse_args()
    home = Path(tempfile.mkdtemp(prefix="intruder-kind-"))
    try:
        if a.image:
            os.environ["KUBECONFIG"] = str(home / "admin")
            audited.cluster(home, a.image)
        problems = story(home, Log(home, a.audit_log))
    except (OSError, RuntimeError, subprocess.SubprocessError, LookupError, ValueError) as exc:
        problems = [f"it did not run to the end: {exc}"]
    finally:
        if a.image:
            audited.run(audited.KIND, "delete", "cluster", "--name", audited.CLUSTER, check=False)
        else:
            kind.kubectl("delete", "namespace", NS, "--wait=false", check=False)
    for p in problems:
        print(f"::error title=intruder::{p}")
    print(f"::notice title=intruder::{'as it says' if not problems else f'{len(problems)} not as it says'}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
