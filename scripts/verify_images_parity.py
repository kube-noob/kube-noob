#!/usr/bin/env python3
"""Hold `kube-noob policy verify-images` to Kyverno itself: made-up policies, images and signatures, both asked (G663).

Kyverno's command line runs the engine its webhooks run. This starts a small registry on 127.0.0.1 that serves the
bytes of a directory of evidence, asks ``kyverno apply --registry`` about each policy and each object, asks kube-noob
about the same policy, the same objects and the directory, and compares the answers. It also holds the admission
policy kube-noob writes to Kyverno's answer, by kube-noob's own reader of such policies.

Families that are made up from a seed:
- ``entries``: rules of one to three entries whose patterns name a tag, a digest or both, with mutateDigest,
  verifyDigest, required and failureAction in every mixture, on images signed by one key, another, both or none;
- ``conditions``: conditions on an attestation, with every kind of operator, variables the predicate lacks, values that
  hold a variable, messages, and names that Kyverno's context has beside the predicate;
- ``damage``: signatures, certificates, chains and log entries that are damaged in one place;
- ``excepted``: a rule with one or two PolicyExceptions beside it, which leave out objects by kind, name, namespace,
  label or a condition;
- ``match``: kinds with wildcards and the annotation for the controllers, on every kind that holds a pod;
- ``shape``: a policy with one field of another type, and two policies of one name in two namespaces;
- ``bundles`` (with ``--cosign3``): a sigstore bundle with up to two things changed in it, in its certificate, or in
  the trusted root it is held to.

What counts:
- **let through**: kube-noob says verified, skipped or nothing at all, or the written policy admits the object, and
  Kyverno refuses it. None is allowed.
- **refused too much**: kube-noob says "not verified" and Kyverno takes the object. None is allowed.
- **not determined** and rules that are not followed are counted beside Kyverno's answer, and never as agreement.

Kyverno's command line takes the trusted root for a sigstore bundle from the network, so bundles are asked of cosign 3
instead (``verify --local-image --trusted-root``). Its sigstore-go is not the one Kyverno 1.19.2 has (1.3.0): cosign
3.1.7 has 1.4.2, and cosign 3.0.6 has 1.1.4, which passes over a log entry it cannot read and an inclusion proof that
leads nowhere where 1.3.0 and later do not. Against 3.0.6 those two are reported as refused too much. Not made up is
what Kyverno and cosign are told otherwise by their own code: timestamps of an RFC 3161 authority, and a bundle signed
by a key whose log entry has no signed timestamp (Kyverno asks for one, cosign does not).

Usage:
  python scripts/verify_images_parity.py --kyverno <kyverno 1.19 binary> [--cosign3 <cosign 3 binary>]
      [--rounds N] [--seed N] [--family NAME]
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import verify_images_maker as made
import yaml

from kube_noob import cosign_verify as cv
from kube_noob import kyverno_images as ki
from kube_noob import vap, x509

Obj = dict[str, Any]
AUTOGEN = "pod-policies.kyverno.io/autogen-controllers"
A, B, LOG, OTHER_LOG = made.Key("a"), made.Key("b"), made.Key("log"), made.Key("other log")
#: Where Kyverno looks for a log entry that is not stored: nothing listens there, so it is refused at once.
NOWHERE = "http://127.0.0.1:9"


class Lab:
    """The evidence, the registry that serves it, and the two parties."""

    def __init__(self, kyverno: str, work: Path, cosign3: str = "") -> None:
        self.kyverno, self.work, self.cosign3 = kyverno, work, cosign3
        self.saved = made.Saved(work / "evidence")
        self.said = ""
        lab = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                self.answer(True)

            def do_HEAD(self) -> None:
                self.answer(False)

            def answer(self, whole: bool) -> None:
                parts = self.path.partition("?")[0].split("/")  # "", v2, the repository, manifests or blobs, the name
                found = len(parts) > 4 and parts[:2] == ["", "v2"] and parts[-2] in {"manifests", "blobs"}
                code, body, kind = 200, b"{}", "application/json"
                if found:
                    repository, what, name = "/".join(parts[2:-2]), parts[-2], parts[-1]
                    held = lab.saved
                    raw = held.blobs.get(name) if what == "blobs" else held.manifests.get((repository, name))
                    kind = "application/octet-stream" if what == "blobs" else made.MANIFEST
                    if raw is None:
                        code, raw = 404, b'{"errors":[{"code":"MANIFEST_UNKNOWN","message":"manifest unknown"}]}'
                    body = raw
                self.send_response(code)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                if found and code == 200:
                    self.send_header("Docker-Content-Digest", made.digest(body))
                self.end_headers()
                if whole:
                    self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.host = f"localhost:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def image(self, name: str = "", signatures: Any = None, attestations: Any = None) -> tuple[str, str]:
        """A new image, as its repository and its digest."""
        repository = f"{self.host}/org/{name or f'app{self.saved.count + 1}'}"
        return repository, self.saved.image(repository, signatures, attestations)

    def ask_kyverno(
        self, policies: list[Obj], objects: list[Obj], exceptions: list[Obj]
    ) -> dict[str, tuple[bool, str]]:
        """By the name of each object Kyverno has a result for: whether it takes the object, and what it says."""
        # As JSON: a text such as "n" is a truth value to one YAML reader and a text to another.
        for name, documents in (("policy.yaml", policies), ("objects.yaml", objects), ("exceptions.yaml", exceptions)):
            (self.work / name).write_text("\n---\n".join(json.dumps(d) for d in documents))
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
        done = subprocess.run(
            [self.kyverno, "apply", "policy.yaml", "--resource", "objects.yaml", "--registry", "--policy-report",
             "--output-format", "json", *(["--exception", "exceptions.yaml"] if exceptions else [])],
            capture_output=True, text=True, env=env, cwd=self.work, timeout=120, check=False,
        )  # fmt: skip
        at = done.stdout.find('{"kind"')
        self.said = done.stderr.strip()[-600:]  # why a policy was not loaded, where it was not
        out: dict[str, tuple[bool, str]] = {}
        reports = done.stdout[at:].splitlines() if at >= 0 else []
        for r in [r for line in reports if line.startswith("{") for r in json.loads(line).get("results") or []]:
            for o in r.get("resources") or []:
                key = f"{o.get('namespace', '')}/{o['name']}"
                good, said = out.get(key, (True, ""))
                bad = r["result"] in {"fail", "error", "warn"}
                out[key] = (good and not bad, said or (r.get("message") or "" if bad else ""))
        return out


def refused_by(objects: list[Obj], resource: Obj) -> str:
    """What the written policies make of an object: denied, admitted or undetermined."""
    bindings = [o for o in objects if o["kind"] == "ValidatingAdmissionPolicyBinding"]
    policies = [o for o in objects if o["kind"] == "ValidatingAdmissionPolicy"]
    params = [o for o in objects if o["kind"] == "ConfigMap"]
    got = {vap.decide(p, bindings, vap.Request(resource), params, complete=True).outcome for p in policies}
    return "undetermined" if "undetermined" in got else "denied" if got & {"denied", "audited"} else "admitted"


class Score:
    def __init__(self) -> None:
        self.pairs = Counter[str]()
        self.table = Counter[tuple[str, str]]()
        self.unread = Counter[str]()
        self.unloaded = Counter[str]()
        self.differ: list[str] = []

    def hold(
        self, family: str, lab: Lab, policies: list[Obj], objects: list[Obj], digests: dict[str, str],
        exceptions: list[Obj] | None = None,
    ) -> None:  # fmt: skip
        """Ask both about every object and compare."""
        theirs = lab.ask_kyverno(policies, objects, exceptions or [])
        rep = ki.report(
            copy.deepcopy(policies), copy.deepcopy(objects),
            ki.Context(cv.Evidence(lab.saved.root), None, int(time.time()), digests), None, True, stamp="now",
            exceptions=copy.deepcopy(exceptions or []),
        )  # fmt: skip
        for r in rep["rules"]:
            if "notCompiled" in r or "notWritten" in r:
                self.unread[re.sub(r"'.*?'|\"[^\"]*\"", "...", r.get("notCompiled") or r["notWritten"])[:90]] += 1
        left_out = any("notCompiled" in r for r in rep["rules"])
        whole = all("written" in r for r in rep["rules"])
        for o in objects:
            self.pairs[family] += 1
            meta = o["metadata"]
            about = (o["kind"], meta["name"], meta["namespace"])
            rows = [r for r in rep["images"] if (r["kind"], r["name"], r["namespace"]) == about]
            said = {r["status"] for r in rows}
            mine = next((s for s in (ki.FAILED, ki.UNDETERMINED, ki.VERIFIED, ki.SKIPPED) if s in said), "nothing")
            if left_out and mine != ki.FAILED:
                mine = "rule not followed"
            takes, why = theirs.get(f"{meta['namespace']}/{meta['name']}", (True, "nothing"))
            if why == "nothing" and lab.said.count("\n"):
                self.unloaded[lab.said.partition("\n")[2][:200]] += 1
            known = "nothing" if why == "nothing" else "takes it" if takes else "refuses it"
            self.table[mine, known] += 1
            detail = next((r.get("detail", "") for r in rows if r["status"] == mine), "")
            line = f"{family}: {meta['name']}: kube-noob {mine} ({detail[:140]}), Kyverno {known} ({why[:200]})"
            if mine in {ki.VERIFIED, ki.SKIPPED, "nothing"} and not takes:
                self.note("let through", line, policies, o)
            if mine == ki.VERIFIED and known == "nothing":
                self.note(
                    "let through", f"{line}: Kyverno has no result, as for a policy it does not load", policies, o
                )
            if mine == ki.FAILED and takes:
                self.note("refused too much", line, policies, o)
            if whole and rep["objects"]:
                done = refused_by(rep["objects"], o)
                if done != "denied" and not takes:
                    self.note("let through", f"{line}; the written policy: {done}", policies, o)
                named = all("@" in r["image"] for r in rows)
                if done != "admitted" and mine in {ki.VERIFIED, ki.SKIPPED} and named:
                    self.note("refused too much", f"{line}; the written policy: {done}", policies, o)

    def note(self, kind: str, about: str, policies: list[Obj], resource: Obj) -> None:
        self.differ.append(f"{kind}: {about}")
        if len(self.differ) <= 3:
            print(f"{kind}: {about}\n{yaml.safe_dump_all([*policies, resource])}")


# -- what is made up ---------------------------------------------------------------------------------------------------


def policy(
    entries: list[Obj], action: str = "Enforce", kinds: tuple[str, ...] = ("Pod",), autogen: str = "none"
) -> Obj:
    meta: Obj = {"name": "made-up", "annotations": {AUTOGEN: autogen}}
    rule = {"name": "r", "match": {"any": [{"resources": {"kinds": list(kinds)}}]}, "verifyImages": entries}
    return {
        "apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": meta,
        "spec": {"validationFailureAction": action, "background": False, "rules": [rule]},
    }  # fmt: skip


def attestor(key: made.Key, **rekor: Any) -> Obj:
    keys = {"publicKeys": key.pem, "rekor": {"url": NOWHERE, **(rekor or {"ignoreTlog": True})}}
    return {"entries": [{"keys": {**keys, "ctlog": {"ignoreSCT": True}}}]}


PLACES = {
    "Pod": ("v1", ()), "Deployment": ("apps/v1", ("template",)), "StatefulSet": ("apps/v1", ("template",)),
    "DaemonSet": ("apps/v1", ("template",)), "ReplicaSet": ("apps/v1", ("template",)),
    "ReplicationController": ("v1", ("template",)), "Job": ("batch/v1", ("template",)),
    "CronJob": ("batch/v1", ("jobTemplate", "spec", "template")),
}  # fmt: skip


def workload(kind: str, name: str, images: list[str], namespace: str = "default", where: str = "containers") -> Obj:
    version, path = PLACES[kind]
    spec: Obj = {where: [{"name": f"c{i}", "image": image} for i, image in enumerate(images)]}
    if where != "containers":
        spec["containers"] = [{"name": "main", "image": "busybox"}]
    for step in reversed(path):
        spec = {step: {"spec": spec} if step == "template" else spec} if step != "spec" else {"spec": spec}
    if kind == "CronJob":
        spec["schedule"] = "* * * * *"
    return {"apiVersion": version, "kind": kind, "metadata": {"name": name, "namespace": namespace}, "spec": spec}


def entries(rnd: random.Random, lab: Lab, score: Score) -> None:
    signers = {"a": [A], "b": [B], "ab": [A, B], "none": []}
    images = {
        name: lab.image(f"{name}{rnd.randrange(3)}", lambda d, keys=keys: [made.signature(k, d) for k in keys])
        for name, keys in signers.items()
    }
    wide = [f"{lab.host}/org/*", f"{lab.host}/org/*", f"{lab.host}/*:v1", f"{lab.host}/*@*", "*", "*@sha256:*"]
    narrow = []
    for repository, digest in images.values():
        ends = ("*", ":*", ":v1", "@*", f"@{digest}", f"@{digest[:9]}*", ":v?", "@sha256:?*")
        narrow += [repository + end for end in ends]
    listed = []
    for _ in range(rnd.choice((1, 1, 2, 3))):
        entry: Obj = {"imageReferences": rnd.sample(wide if rnd.random() < 0.75 else narrow, rnd.choice((1, 1, 2)))}
        if rnd.random() < 0.5:
            entry["skipImageReferences"] = rnd.sample(narrow if rnd.random() < 0.8 else wide, rnd.choice((1, 2)))
        if rnd.random() < 0.85:
            keys = rnd.sample([A, B], rnd.choice((1, 1, 2)))
            entry["attestors"] = [{"entries": [attestor(k)["entries"][0] for k in keys]}]
            if len(keys) == 2 and rnd.random() < 0.6:
                entry["attestors"][0]["count"] = 1
        for name in ("mutateDigest", "verifyDigest", "required"):
            if rnd.random() < 0.6:
                entry[name] = rnd.random() < 0.4
        if rnd.random() < 0.3:
            entry["failureAction"] = rnd.choice(("Audit", "Enforce"))
        listed.append(entry)
    action = rnd.choice(("Enforce", "Enforce", "Audit"))
    if rnd.random() < 0.9 and (action == "Audit" or any(e.get("failureAction") == "Audit" for e in listed)):
        for entry in listed:  # Kyverno takes no rule that audits and writes digests in
            entry["mutateDigest"] = False
    objects, digests = [], {}
    for name, (repository, digest) in images.items():
        digests[f"{repository}:v1"] = digest
        objects += [workload("Pod", f"{name}-by-tag", [f"{repository}:v1"]),
                    workload("Pod", f"{name}-by-digest", [f"{repository}@{digest}"]),
                    workload("Pod", f"{name}-by-both", [f"{repository}:v1@{digest}"])]  # fmt: skip
    score.hold("entries", lab, [policy(listed, action)], objects, digests)


PREDICATES: list[Obj] = [
    {"a": 1, "b": "x", "n": {"c": "3", "d": "{{ a }}"}, "list": [1, 2], "scan": {"high": 0}},
    {"a": "{{ b }}", "b": "x", "n": {"c": 3}, "list": [], "request": {"namespace": "mine"}},
    {"a": 0, "image": {"registry": "z"}, "n": {"d": "{{ gone }}"}, "list": ["{{ a }}"], "b": "{{ n.d }}"},
    {"a": None, "b": "{{ a }}{{ a }}", "n": {}, "list": [{"c": 1}], "scan": "x"},
    {"a": 10, "b": "1h", "n": {"c": "1Gi"}, "list": ["x", "y"], "images": {"containers": "none"}},
    # The id of a build is a number Go prints as 1.2345678901e+10, and an operator of sets holds it to that text.
    {"a": 12345678901, "b": "1-5", "n": {"c": 1000000, "d": "3"}, "list": [1000620000, "1-5"], "scan": {"high": 2}},
]
KEYS = [
    "{{ a }}", "{{ b }}", "{{ n.c }}", "{{ n.d }}", "{{ n.c || `7` }}", "{{ list }}", "{{ list[0] }}",
    "{{ length(list) }}",
    "{{ gone }}", "{{ gone || 'none' }}", "v-{{ a }}", "{{ a }}{{ b }}", "x", "{{ scan }}", "{{ scan || 'none' }}",
    "{{ scan.high || `0` }}", "{{ image.registry || 'none' }}", "{{ request.namespace || 'none' }}", "{{ @.a }}",
    "{{ list[?c == `1`] | length(@) }}", "{{ to_string(a) }}", "{{ n }}", "{{ images.containers || 'none' }}",
]  # fmt: skip
VALUES = [
    1,
    0,
    "x",
    "none",
    "1",
    "v-1",
    3,
    "3",
    [],
    [1, 2],
    "{{ b }}",
    "{{ a }}",
    "{{ gone }}",
    None,
    True,
    "2h",
    "2Gi",
    "*",
    ["12345678901", "x"],
    ["1.2345678901e+10"],
    ["1e+06", "1000620000"],
    "1-5",
    1000000,
]
MESSAGES = [None, None, None, "plain", "found {{ a }}", "found {{ gone }}", "{{ a }}", "{{ b }}"]
OPERATORS = (
    ["Equals"] * 4 + ["NotEquals"] * 4 + ["GreaterThan", "LessThan", "GreaterThanOrEquals", "LessThanOrEquals"]
    + ["In", "AnyIn", "AllIn", "NotIn", "AnyNotIn", "AllNotIn", "DurationGreaterThan", "DurationLessThanOrEquals"]
)  # fmt: skip


def conditions(rnd: random.Random, lab: Lab, score: Score) -> None:
    def condition() -> Obj:
        one = {"key": rnd.choice(KEYS), "operator": rnd.choice(OPERATORS), "value": rnd.choice(VALUES)}
        if rnd.random() < 0.5:  # one that holds as a rule, or few images would come through
            one = {"key": rnd.choice(KEYS[:7] + KEYS[9:13]), "operator": "NotEquals", "value": rnd.choice(("no", 77))}
        message = rnd.choice(MESSAGES)
        return one if message is None else {**one, "message": message}

    objects = []
    for i, predicate in enumerate(PREDICATES):
        others = [p for p in PREDICATES if rnd.random() < 0.15]
        repository, digest = lab.image(
            attestations=lambda d, all_=(predicate, *others): [made.attestation(A, made.statement(d, p)) for p in all_]
        )
        objects.append(workload("Pod", f"predicate{i}", [f"{repository}@{digest}"]))
    blocks = []
    for _ in range(rnd.choice((1, 1, 1, 2))):
        block: Obj = {}
        for name in rnd.choice((("any",), ("all",), ("any", "all"))):
            block[name] = [condition() for _ in range(rnd.choice((1, 1, 2, 2, 3)))]
        blocks.append(block)
    asked: Obj = {"type": made.SCAN, "attestors": [attestor(A)], "conditions": blocks}
    if rnd.random() < 0.3:
        asked["name"] = rnd.choice(("scan", "n", "report"))
    score.hold("conditions", lab, [policy([{"imageReferences": ["*"], "attestations": [asked]}])], objects, {})


NOW = int(time.time())
ROOT = made.certificate("root", made.Key("root"), authority=True)
MID = made.certificate("mid", made.Key("mid"), ROOT, authority=True)
STRANGER = made.certificate("root", made.Key("another root"), authority=True)
WHO, ISSUER = "https://ci.example/build", "https://issuer.example"


def _leaf(rnd: random.Random) -> made.Cert:
    uri, mail, robot = (made.URI, WHO.encode()), (made.MAIL, b"dev@ci.example"), made.other_name(WHO)
    names = rnd.choice([
        [uri], [uri], [uri], [mail, uri], [robot], [robot, robot], [made.other_name("x", "1.2.3"), robot], [], [mail],
        [(made.DNS, b"ci.example"), uri], [uri, robot, robot],
    ])  # fmt: skip
    more = rnd.choice([
        [], [], [], [made.extension("2.5.29.14", b"\x04\x02id")], [made.extension("2.5.29.14", b"\x04\x02id", True)],
        [made.extension("2.5.29.35", b"\x30\x00", True)], [made.extension("2.5.29.35", b"\x04\x00")],
        [made.extension("1.3.6.1.5.5.7.1.1", b"\x30\x00", True)], [made.extension("2.5.29.32", b"\x30\x00", True)],
        [made.extension("1.2.3.4", b"\x05\x00", True)], [made.extension("1.2.3.4", b"\x05\x00")],
        [made.extension("2.5.29.31", b"\x30\x02\x04\x00")],
    ])  # fmt: skip
    start, end = rnd.choice([(NOW - 3600, NOW + 3600)] * 3 + [(NOW - 7200, NOW - 3600), (NOW + 3600, NOW + 7200)])
    issuer = rnd.choice([MID, MID, MID, MID, ROOT, STRANGER])
    return made.certificate("leaf", A, issuer, start, end, names, more, issuer_text=rnd.choice([ISSUER] * 4 + ["x"]))


def _bent(rnd: random.Random, text: str) -> str:
    """A PEM text or a JSON text with one thing done to it that a reader may or may not mind."""
    return rnd.choice([
        text, text, text + "\n\n", text + "text after it", "text before it\n" + text, " " + text,
        text.replace("\n", "\r\n"),
        text.rstrip("\n"), text.replace("-----END", " -----END", 1), text.replace("=", "", 1), text + text, text[:-9],
        text.replace("CERTIFICATE", "PUBLIC KEY"), "", "{}", text.replace('"logIndex"', '"LOGINDEX"'),
        text.replace('"logIndex": 7', '"logIndex": "7"'), text.replace("\n-----END", "-----END", 1),
    ])  # fmt: skip


def damage(rnd: random.Random, lab: Lab, score: Score) -> None:
    objects = []
    keyed, logged = rnd.random() < 0.4, rnd.random() < 0.6
    for i in range(8):

        def layers(d: str) -> list[made.Layer]:
            out = []
            for _ in range(rnd.choice((1, 1, 1, 2))):
                cert = _leaf(rnd)
                body = made.payload(rnd.choice([d, d, d, d, d, made.digest(b"another")]))
                signer = rnd.choice([A] * 6 + [B])
                raw = rnd.random() < 0.2
                text = made.b64(signer.sign(body, rnd.choice(["sha256"] * 5 + ["sha512"]), raw))
                notes = {made.SIGNATURE: rnd.choice([text] * 8 + [text[:-4], text + "\n", "", " " + text])}
                if rnd.random() < 0.05:
                    notes.pop(made.SIGNATURE)
                by = A.pem if keyed else cert.pem
                if not keyed or rnd.random() < 0.2:
                    notes[made.CERTIFICATE] = _bent(rnd, cert.pem) if rnd.random() < 0.3 else cert.pem
                    chain = MID.pem + ROOT.pem
                    notes[made.CHAIN] = _bent(rnd, chain) if rnd.random() < 0.3 else chain
                    by = cert.pem
                if logged or rnd.random() < 0.2:
                    log = rnd.choice([LOG] * 7 + [OTHER_LOG])
                    by = _bent(rnd, by) if rnd.random() < 0.2 else by
                    at = rnd.choice([NOW - 60] * 6 + [NOW - 5400, NOW + 5400])
                    signed = (body, {made.SIGNATURE: notes.get(made.SIGNATURE, text)})
                    entry = made.log_entry(log, signed, by, at)
                    notes[made.LOG] = _bent(rnd, entry) if rnd.random() < 0.2 else entry
                if rnd.random() < 0.1:
                    notes[made.TIMESTAMP] = rnd.choice(["{}", "x", "[]", '{"SignedRFC3161Timestamp": "%"}'])
                out.append((body, notes))
            return out

        repository, digest = lab.image(signatures=layers)
        objects.append(workload("Pod", f"image{i}", [f"{repository}@{digest}"]))
    logs = {"url": NOWHERE, **({"pubkey": LOG.pem} if logged else {"ignoreTlog": True})}
    if keyed:
        text = rnd.choice([A.pem] * 4 + [A.pem + "text after it", A.pem + B.pem, "\n" + A.pem])
        by_key = {"publicKeys": text, "rekor": logs, "ctlog": {"ignoreSCT": True}}
        if rnd.random() < 0.2:
            by_key["signatureAlgorithm"] = rnd.choice(("sha256", "sha512"))
        one: Obj = {"keys": by_key}
    elif rnd.random() < 0.25:
        named: Obj = {"cert": rnd.choice([MID.pem, _leaf(rnd).pem]), "rekor": logs, "ctlog": {"ignoreSCT": True}}
        if rnd.random() < 0.5:
            named["certChain"] = MID.pem + ROOT.pem
        one = {"certificates": named}
    else:
        who = rnd.choice([
            {"subject": WHO}, {"subject": WHO, "issuer": ISSUER}, {"subject": "https://ci.example/*", "issuer": "*"},
            {"subjectRegExp": "^https://ci"}, {"subject": WHO, "subjectRegExp": "("}, {"issuer": ISSUER},
            {"subject": "dev@ci.example"}, {"additionalExtensions": {"oidcIssuer": ISSUER}}, {},
        ])  # fmt: skip
        one = {"keyless": {"roots": ROOT.pem, "rekor": logs, "ctlog": {"ignoreSCT": True}, **who}}
    rule = policy([{"imageReferences": ["*"], "attestors": [{"entries": [one]}]}])
    score.hold("damage", lab, [rule], objects, {})


KINDS = [
    ("Pod",), ("Po*",), ("Po?",), ("*",), ("v1/Pod",), ("*/Pod",), ("Pod", "Deployment"), ("apps/v1/Deploy*",),
    ("CronJob",),
    ("Deployment", "Po*"), ("Pod/*",), ("Pod/ephemeralcontainers",), ("*/*",), ("Job", "StatefulSet"), ("v1/*",),
    ("apps/*/*",), ("Deployment/scale",), ("batch/v1/CronJob",),
]  # fmt: skip


def match(rnd: random.Random, lab: Lab, score: Score) -> None:
    repository, digest = lab.image(signatures=lambda d: [made.signature(A, d)])
    names = ["none", "Deployment", "CronJob", "Job", "StatefulSet", " CronJob", " Deployment", "DaemonSet",
             "ReplicaSet", "ReplicationController", "Rollout", ""]  # fmt: skip
    said = ",".join(rnd.sample(names, rnd.choice((1, 1, 2, 3))))
    kinds = rnd.choice(KINDS) if rnd.random() < 0.6 else ("Pod",)
    entry = {"imageReferences": ["*"], "attestors": [attestor(rnd.choice((A, B)))]}
    rule = policy([entry], kinds=kinds, autogen=said)
    if rnd.random() < 0.4:
        rule["metadata"].pop("annotations")
    if rnd.random() < 0.2:
        rule["spec"]["rules"][0]["exclude"] = {"any": [{"resources": {"kinds": [rnd.choice(("Pod", "Job", "D*"))]}}]}
    if rnd.random() < 0.15:
        rule["spec"]["rules"][0]["imageExtractors"] = {
            rnd.choice(("Pod", "Deployment")): [
                {"path": rnd.choice(("/spec/containers/*/image", "/spec/none/*/image"))}
            ]
        }
    where = rnd.choice(("containers", "containers", "initContainers"))
    objects = [workload(kind, kind.lower(), [f"{repository}@{digest}"], where=where) for kind in PLACES]
    score.hold("match", lab, [rule], objects, {})


def excepted(rnd: random.Random, lab: Lab, score: Score) -> None:
    """One or two PolicyExceptions beside a rule that one of two images meets."""
    good, bad = (lab.image(signatures=lambda d, key=key: [made.signature(key, d)]) for key in (A, B))
    entry = {"imageReferences": ["*"], "attestors": [attestor(A)]}
    rule = policy([entry], kinds=rnd.choice((("Pod",), ("Pod",), ("Deployment", "Pod"))))
    if rnd.random() < 0.6:
        rule["metadata"].pop("annotations")
    objects = []
    for i, kind in enumerate(rnd.choices(list(PLACES), k=6)):
        repository, digest = rnd.choice((good, bad, bad))
        one = workload(kind, f"{rnd.choice(('legacy', 'web'))}-{i}", [f"{repository}@{digest}"],
                       rnd.choice(("default", "legacy", "kube-system")))  # fmt: skip
        if rnd.random() < 0.5:
            one["metadata"]["labels"] = {"team": rnd.choice(("a", "b"))}
        objects.append(one)
    exceptions = []
    for i in range(rnd.choice((1, 1, 2))):
        about: Obj = {"kinds": rnd.choice((["Pod"], ["Pod"], ["Deployment"], ["*"], ["Pod", "CronJob"]))}
        if rnd.random() < 0.5:
            about["names"] = rnd.choice((["legacy*"], ["web-?"], ["*-1", "*-2"]))
        if rnd.random() < 0.4:
            about["namespaces"] = rnd.choice((["legacy"], ["kube-*"], ["default"]))
        if rnd.random() < 0.3:
            about["selector"] = {"matchLabels": {"team": rnd.choice(("a", "*"))}}
        names = rnd.choice((["r"], ["r"], ["autogen-r"], ["r", "autogen-r"], ["*"], ["autogen-*"], ["r*"], ["x"]))
        spec: Obj = {
            "match": {rnd.choice(("any", "all")): [{"resources": about}]},
            "exceptions": [{"policyName": rnd.choice(("made-up", "made-up", "made-up", "other")), "ruleNames": names}],
        }
        if rnd.random() < 0.35:
            key = rnd.choice(("{{ request.object.metadata.labels.team || 'none' }}", "{{ request.object.kind }}",
                              "{{ images.containers.c0.tag }}", "{{ request.object.metadata.name }}"))  # fmt: skip
            spec["conditions"] = {rnd.choice(("any", "all")): [
                {"key": key, "operator": rnd.choice(("Equals", "NotEquals", "AnyIn")),
                 "value": rnd.choice(("a", "Pod", "legacy-*", ["a", "Pod"]))},
            ]}  # fmt: skip
        exceptions.append({
            "apiVersion": "kyverno.io/v2", "kind": "PolicyException",
            "metadata": {"name": f"e{i}", "namespace": "kyverno"}, "spec": spec,
        })  # fmt: skip
    score.hold("excepted", lab, [rule], objects, {}, exceptions)


SHAPES: list[Any] = [None, "x", "*", "", 5, True, [], {}, [None], ["x"], [5], ["*"], {"a": None}, [[]], [{}]]


def shape(rnd: random.Random, lab: Lab, score: Score) -> None:
    repository, digest = lab.image(signatures=lambda d: [made.signature(A, d)])
    other, second = lab.image(signatures=lambda d: [made.signature(B, d)])
    images = (f"{repository}@{digest}", f"{other}@{second}")
    if rnd.random() < 0.25:
        pair = []
        for space, key in (("team-a", A), ("team-b", B)):
            one = policy([{"imageReferences": ["*"], "attestors": [attestor(key)]}])
            one["kind"], one["metadata"]["namespace"] = "Policy", space
            pair.append(one)
        spaces = ("team-a", "team-b", "default")
        objects = [workload("Pod", f"pod{i}", [im], space) for space in spaces for i, im in enumerate(images)]
        score.hold("shape", lab, pair, objects, {})
        return
    rule = policy([{"imageReferences": ["*"], "attestors": [attestor(A)], "mutateDigest": True, "annotations": {}}])
    spots: list[tuple[Obj, str]] = []

    def walk(value: Any) -> None:
        for key, inside in value.items() if isinstance(value, dict) else enumerate(value):
            if key not in {"apiVersion", "kind", "publicKeys", "url"}:
                spots.append((value, key))
            if isinstance(inside, (dict, list)):
                walk(inside)

    walk(rule)
    if rnd.random() < 0.3:
        entry = rule["spec"]["rules"][0]["verifyImages"][0]
        spots = [(entry, name) for name in ("skipImageReferences", "attestations", "additionalExtensions", "required")]
    holder, key = rnd.choice(spots)
    holder[key] = copy.deepcopy(rnd.choice(SHAPES))
    score.hold("shape", lab, [rule], [workload("Pod", f"pod{i}", [image]) for i, image in enumerate(images)], {})


def _changed_bundle(rnd: random.Random, whole: Obj, keyed: bool) -> None:
    """One thing changed in a bundle, or nothing."""
    material = whole["verificationMaterial"]
    logged, signed = material["tlogEntries"], whole["dsseEnvelope"]["signatures"]
    entry = rnd.choice(logged) if logged else {}
    stranger = {**copy.deepcopy(entry), "logId": {"keyId": made.b64(b"x" * 32)}, "logIndex": "5"}
    proof, body = entry.get("inclusionProof") or {}, entry.get("canonicalizedBody", "")
    changes: list[Callable[[], Any]] = [
        lambda: None,
        lambda: logged.append(stranger),
        lambda: logged.append({**stranger, "canonicalizedBody": made.b64(b"{}")}),
        lambda: logged.append(copy.deepcopy(entry)),
        logged.clear,
        lambda: proof.update(checkpoint={}),
        lambda: proof.update(treeSize="2"),
        lambda: proof.update(rootHash=made.b64(b"y" * 32)),
        lambda: entry.pop("inclusionProof", None),
        lambda: None if keyed else entry.pop("inclusionPromise", None),
        lambda: entry.update(logIndex=rnd.choice([0, "1", "0_0", " 0", -1, "x", 0.5, None])),
        lambda: entry.update(integratedTime=rnd.choice(["0", 0, "1", None, str(NOW + 9)])),
        lambda: entry.pop("kindVersion", None),
        lambda: material.update(publicKey={"hint": "x"}),
        lambda: material.pop("certificate", None),
        lambda: whole.update(messageSignature={"signature": "AAAA"}),
        lambda: whole.update(extra=1),
        lambda: whole.update(mediaType="application/vnd.dev.sigstore.bundle.v0.4+json"),
        lambda: whole["dsseEnvelope"].update(payloadType="text/plain"),
        lambda: signed.extend(signed[:1]),
        signed.clear,
        lambda: entry.update(canonicalizedBody=body.rstrip("=").translate({43: "-", 47: "_"})),
    ]  # fmt: skip
    rnd.choice(changes)()


def bundles(rnd: random.Random, lab: Lab, score: Score) -> None:
    if not lab.cosign3:
        return
    start = {"start": "2020-01-01T00:00:00Z"}
    keyed = rnd.random() < 0.3
    cert = None if keyed else _leaf(rnd) if rnd.random() < 0.3 else made.certificate(
        "leaf", A, MID, NOW - 3600, NOW + 3600, [(made.URI, WHO.encode())])  # fmt: skip
    subject = rnd.choice([{}] * 8 + [{"subject": [{"name": "x", "digest": {"sha256": "0" * 64}}]}, {"subject": []}])
    more = rnd.choice([
        {}, {}, {}, {}, {}, {}, {}, {"key_id": "SHA256:other"}, {"key_id": cv._ssh_fingerprint(x509.public_key(A.der))},
        {"origin": "rekor.example"}, {"witness": "\u2014 witness.example AAAAAAAA\n"},
    ])  # fmt: skip
    whole: Obj = {}

    def attached(d: str) -> list[Obj]:
        said = made.statement(d, {"a": 1}, "https://sigstore.dev/cosign/sign/v1", **subject)
        log = rnd.choice([LOG] * 15 + [OTHER_LOG])
        whole.update(made.bundle(rnd.choice([A] * 15 + [B]), said, log, NOW - 60, cert, **more))
        for _ in range(rnd.choice((0, 0, 1, 1, 2))):
            _changed_bundle(rnd, whole, keyed)
        return [whole]

    repository = f"{lab.host}/org/app"
    digest = lab.saved.image(repository, bundles=attached)
    root = made.trusted_root(
        LOG,
        rnd.choice([[[MID, ROOT]]] * 9 + [[[STRANGER], [MID, ROOT]], [[MID, STRANGER], [ROOT]], [[ROOT]], [[MID]]]),
        rnd.choice([start] * 12 + [{**start, "end": "2023-01-01T00:00:00Z"}, {"start": "2099-01-01T00:00:00Z"}, {},
                                  {**start, "end": "2099-01-01T00:00:00Z"}]))  # fmt: skip
    trusted, key = lab.work / "root.json", lab.work / "key.pub"
    trusted.write_text(json.dumps(root))
    key.write_text(A.pem)
    who = ["--key", str(key)] if keyed else ["--certificate-identity", WHO, "--certificate-oidc-issuer", ISSUER]
    layout = next((lab.saved.root / repository).iterdir())
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")}
    done = subprocess.run(
        [lab.cosign3, "verify", "--local-image", *who, "--trusted-root", str(trusted), "--insecure-ignore-sct=true",
         str(layout)], capture_output=True, text=True, timeout=120, check=False,
        env={**env, "HOME": str(lab.work), "TUF_ROOT": str(lab.work / "tuf")})  # fmt: skip
    takes = done.returncode == 0
    said = (done.stderr.strip().splitlines() or [""])[-1][:200]
    try:
        trust = cv.load_trusted_root(trusted.read_text())
    except cv.Unreadable as exc:
        mine, why = "trusted root not read", str(exc)
    else:
        asked: Obj = {"key": A.pem} if keyed else {"subject": WHO, "issuer": ISSUER}
        found = cv.Evidence(lab.saved.root).get(repository, digest)
        got = cv.verify_signatures(found, digest, cv.Options(bundle=True, trust=trust, now=NOW, **asked))
        mine, why = got.status, got.detail
    score.pairs["bundles"] += 1
    score.table[mine, "cosign 3 takes it" if takes else "cosign 3 refuses it"] += 1
    line = f"bundles: kube-noob {mine} ({why[:140]}), cosign {'takes it' if takes else f'refuses it ({said})'}"
    if mine == cv.VERIFIED and not takes:
        score.note("let through", line, [root, whole], {"key": keyed})
    if mine in {cv.FAILED, "trusted root not read"} and takes:
        score.note("refused too much", line, [root, whole], {"key": keyed})


FAMILIES: dict[str, Callable[[random.Random, Lab, Score], None]] = {
    "entries": entries, "conditions": conditions, "damage": damage, "match": match, "excepted": excepted,
    "shape": shape,
    "bundles": bundles,
}  # fmt: skip


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n", maxsplit=1)[0])
    parser.add_argument("--kyverno", required=True, help="the kyverno 1.19 command line")
    parser.add_argument("--cosign3", default="", help="a cosign 3 binary, to ask about sigstore bundles")
    parser.add_argument("--rounds", type=int, default=60, help="policies of each family (default 60)")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--family", choices=sorted(FAMILIES), action="append")
    parser.add_argument("--min", type=int, default=100, help="fewer pairs that both decided is a failure")
    args = parser.parse_args()
    score = Score()
    with tempfile.TemporaryDirectory() as work:
        lab = Lab(args.kyverno, Path(work), args.cosign3)
        for name in args.family or FAMILIES:
            rnd = random.Random(f"{args.seed}/{name}")  # noqa: S311 -- made-up policies, not keys
            for _ in range(args.rounds):
                lab.saved.clear()
                FAMILIES[name](rnd, lab, score)
    for (mine, known), n in sorted(score.table.items()):
        print(f"{n:6} kube-noob: {mine}; {known if known.startswith('cosign') else f'Kyverno {known}'}")
    for why, n in score.unread.most_common(12):
        print(f"{n:6} rules: {why}")
    for why, n in score.unloaded.most_common(12):
        print(f"{n:6} objects without a result of Kyverno's: {why}")
    for line in score.differ[:40]:
        print("DIFFERS:", line)
    decided = sum(n for (mine, _), n in score.table.items() if mine in {ki.VERIFIED, ki.FAILED, ki.SKIPPED, "nothing"})
    print(f"{sum(score.pairs.values())} pairs asked of both ({dict(score.pairs)}); {decided} "
          f"decided by kube-noob; {len(score.differ)} differ")  # fmt: skip
    if decided < args.min:
        print("too little was decided")
        return 1
    return 1 if score.differ else 0


if __name__ == "__main__":
    sys.exit(main())
