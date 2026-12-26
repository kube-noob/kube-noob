#!/usr/bin/env python3
"""Hold the admission policies `policy verify-images -o` writes to a real API server (G663).

kube-noob says three things about one object and one written policy, and they must be one answer: what the rule
makes of the object's images (`kyverno_images.check_resource`), what kube-noob's own reading of the written policy
decides (`vap.decide`), and what the API server does when the object is sent to it with ``--dry-run=server``. This
writes policies for a few Kyverno rules with a list of "verified" digests of its own choosing, applies them, sends
pods and every pod controller with images named in each way an image can be named, and fails on a difference, when
nothing was sent, and when fewer than ``--min`` objects were decided.

Everything it creates is named ``vimg-*`` and is deleted at the end, also when it fails. The rules match the
namespaces ``vimg-*`` alone, so nothing else on a shared API server is refused meanwhile.

    KUBECONFIG=... python scripts/verify_images_apiserver.py [--kubectl kubectl] [--min 150]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from typing import Any

import yaml

from kube_noob import cosign_verify as cv
from kube_noob import kyverno_images as ki
from kube_noob import vap

A, B, C = "sha256:" + "a" * 64, "sha256:" + "b" * 64, "sha256:" + "c" * 64
NS, OTHER, PARAMS, ALONE = "vimg-ns", "vimg-other", "vimg-params", "vimg-qns"
KEY = "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0DAQcDQgAE8nXRh950IZbRj8Ra/N9sbqOPZrfM5/KAQN0/KjHcorm/J5yctVd7iEcnessRQjU917hmKO6JWVGHpDguIyakZA==\n-----END PUBLIC KEY-----"  # noqa: E501


def policy(name: str, entries: list[dict[str, Any]], where: str = "vimg-n*") -> Any:
    return {
        "apiVersion": "kyverno.io/v1", "kind": "ClusterPolicy", "metadata": {"name": name},
        "spec": {"validationFailureAction": "Enforce", "background": False, "rules": [{
            "name": "images", "match": {"any": [{"resources": {"kinds": ["Pod"], "namespaces": [where]}}]},
            "verifyImages": entries}]},
    }  # fmt: skip


def attestor() -> list[dict[str, Any]]:
    return [{"entries": [{"keys": {"publicKeys": KEY, "rekor": {"ignoreTlog": True}}}]}]


POLICIES = [
    policy("vimg-hub", [{"imageReferences": ["docker.io/vimg*", "index.docker.io/vimg*"], "mutateDigest": False,
                         "attestors": attestor()}]),
    policy("vimg-reg", [{"imageReferences": ["vimg.test/app*", "vimg.test:5000/*", "localhost/vimg*"],
                         "skipImageReferences": ["vimg.test/app-skipped*"], "mutateDigest": False,
                         "attestors": attestor()}]),
    policy("vimg-loose", [{"imageReferences": ["vimg.test/loose/*"], "mutateDigest": False, "verifyDigest": False,
                           "skipImageReferences": ["vimg.test/loose/free*"], "attestors": attestor()}]),
    policy("vimg-digest", [{"imageReferences": ["vimg.test/pinned/*"], "mutateDigest": False, "required": False}]),
    policy("vimg-two", [{"imageReferences": ["vimg.test/two/*"], "mutateDigest": False, "attestors": attestor()},
                        {"imageReferences": ["vimg.test/two/b*"], "mutateDigest": False, "attestors": attestor()}]),
    policy("vimg-map", [{"imageReferences": ["vimg.test/map/*"], "mutateDigest": False, "attestors": attestor()}]),
    # In a namespace of its own: a policy whose ConfigMap is missing refuses every object its rule looks at.
    policy("vimg-nomap", [{"imageReferences": ["vimg.test/nomap/*"], "mutateDigest": False, "attestors": attestor()}],
           "vimg-q*"),
]  # fmt: skip
#: By policy and entry: the images taken as verified, with the repository as cosign names it.
VERIFIED = {
    "vimg-hub": {0: {f"index.docker.io/library/vimgone@{A}", f"index.docker.io/vimgorg/app@{B}"}},
    "vimg-reg": {0: {f"vimg.test/app@{A}", f"vimg.test:5000/deep/er/app@{B}", f"localhost/vimgapp@{C}"}},
    "vimg-loose": {0: {f"vimg.test/loose/app@{A}"}},
    "vimg-digest": {},
    "vimg-two": {0: {f"vimg.test/two/a@{A}", f"vimg.test/two/b@{A}"}, 1: {f"vimg.test/two/b@{B}"}},
    "vimg-map": {0: {f"vimg.test/map/app@{A}", f"vimg.test/map/app@{B}", f"vimg.test/map/other@{A}"}},
    "vimg-nomap": {0: {f"vimg.test/nomap/app@{A}"}},
}  # fmt: skip
#: An image as written, and whether a pod with that one image is admitted.
IMAGES: list[tuple[str, bool]] = [
    # Docker Hub, named in every way: the rule's patterns are held to Kyverno's own spelling of the name.
    (f"vimgone@{A}", True), (f"docker.io/vimgone@{A}", True), (f"docker.io/library/vimgone@{A}", True),
    (f"index.docker.io/vimgone@{A}", True), (f"index.docker.io/library/vimgone@{A}", True),
    (f"library/vimgone@{A}", True), (f"vimgone:1.2@{A}", True), (f"vimgone@{B}", False), ("vimgone", False),
    ("vimgone:latest", False), ("vimgone:1.2", False), ("docker.io/vimgone:1.2", False),
    (f"vimgorg/app@{B}", True), (f"docker.io/vimgorg/app:v1@{B}", True), (f"vimgorg/app@{A}", False),
    (f"vimgorg/other@{B}", False), ("vimgorg/app", False), (f"registry-1.docker.io/vimgone@{A}", True),
    # Another registry, with a port, with a path, and localhost.
    (f"vimg.test/app@{A}", True), (f"vimg.test/app:v1@{A}", True), (f"vimg.test/app@{B}", False),
    ("vimg.test/app:v1", False), ("vimg.test/app", False), (f"vimg.test/app2@{A}", False),
    (f"vimg.test:5000/deep/er/app@{B}", True), (f"vimg.test:5000/deep/er/app@{A}", False),
    ("vimg.test:5000/deep/er/app:tag", False), (f"localhost/vimgapp@{C}", True), ("localhost/vimgapp", False),
    (f"vimg.test/app-skipped@{C}", True), ("vimg.test/app-skipped:any", False), (f"vimg.test/elsewhere@{C}", True),
    ("vimg.test/elsewhere", True), ("busybox", True), (f"VIMG.test/app@{A}", True),
    # A digest that is not sha256, not lower case, or not a digest; a reference that is none.
    ("vimg.test/app@sha512:" + "a" * 128, False), ("vimg.test/app@sha256:" + "A" * 64, False),
    ("vimg.test/app@sha256:" + "a" * 63, False), ("vimg.test/app@sha256:", False), ("vimg.test/app:", False),
    ("vimg.test/App", False), ("vimg.test//app", False), (" vimg.test/app", False), ("busybox:", False),
    ("busy box", False), (f"busybox@{A}@{A}", False), ("UPPER", False), ("elsewhere.test/x@sha256:abc", False),
    # A rule that does not ask for a digest still gets none past the written policy, and says so.
    (f"vimg.test/loose/app@{A}", True), ("vimg.test/loose/app:v1", False), (f"vimg.test/loose/app@{B}", False),
    ("vimg.test/loose/free:any", True), (f"vimg.test/loose/free@{C}", True),
    # A rule with no attestor: a digest is asked for and nothing else.
    (f"vimg.test/pinned/x@{C}", True), ("vimg.test/pinned/x:v1", False), ("vimg.test/pinned/x", False),
    # Two entries: an image both cover must be verified for both.
    (f"vimg.test/two/a@{A}", True), (f"vimg.test/two/b@{A}", False), (f"vimg.test/two/b@{B}", False),
    (f"vimg.test/two/a@{B}", False),
    # The digests in a ConfigMap.
    (f"vimg.test/map/app@{A}", True), (f"vimg.test/map/app@{B}", True), (f"vimg.test/map/app@{C}", False),
    (f"vimg.test/map/other@{A}", True), (f"vimg.test/map/other@{B}", False), ("vimg.test/map/app:v1", False),
]  # fmt: skip
#: Under the policy whose ConfigMap is never created: refused, on the list or not.
WITHOUT_ITS_MAP = [f"vimg.test/nomap/app@{A}", f"vimg.test/nomap/app@{B}", "vimg.test/nomap/app:v1", "busybox"]


def kubectl(args: argparse.Namespace, *argv: str, text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run([args.kubectl, *argv], input=text, capture_output=True, text=True, timeout=120, check=False)


def pod_spec(images: list[str], init: list[str] | None = None) -> dict[str, Any]:
    spec: dict[str, Any] = {"containers": [{"name": f"c{i}", "image": image} for i, image in enumerate(images)]}
    if init:
        spec["initContainers"] = [{"name": f"i{i}", "image": image} for i, image in enumerate(init)]
    return spec


def workload(kind: str, name: str, namespace: str, spec: dict[str, Any]) -> dict[str, Any]:
    meta = {"name": name, "namespace": namespace}
    labels = {"app": name}
    template = {"metadata": {"labels": labels}, "spec": spec}
    if kind == "Pod":
        return {"apiVersion": "v1", "kind": "Pod", "metadata": meta, "spec": spec}
    if kind == "CronJob":
        job = {"template": {"metadata": {"labels": labels}, "spec": {**spec, "restartPolicy": "Never"}}}
        return {"apiVersion": "batch/v1", "kind": "CronJob", "metadata": meta,
                "spec": {"schedule": "0 0 * * *", "jobTemplate": {"spec": job}}}  # fmt: skip
    if kind == "Job":
        template["spec"] = {**spec, "restartPolicy": "Never"}
        return {"apiVersion": "batch/v1", "kind": "Job", "metadata": meta, "spec": {"template": template}}
    if kind == "ReplicationController":
        return {"apiVersion": "v1", "kind": kind, "metadata": meta, "spec": {"selector": labels, "template": template}}
    body: dict[str, Any] = {"selector": {"matchLabels": labels}, "template": template}
    if kind == "StatefulSet":
        body["serviceName"] = name
    return {"apiVersion": "apps/v1", "kind": kind, "metadata": meta, "spec": body}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--kubectl", default="kubectl")
    parser.add_argument("--min", type=int, default=150)
    args = parser.parse_args()
    stamp = "2026-12-01T00:00:00Z"
    objects: list[dict[str, Any]] = []
    rules: list[ki.Rule] = []
    for p in POLICIES:
        name = p["metadata"]["name"]
        for rule in ki.rules_of(p):
            if rule.refused:
                raise SystemExit(f"{name} / {rule.name} is not compiled: {rule.refused}")
            in_map = "always" if name in {"vimg-map", "vimg-nomap"} else "never"
            made, _ = ki.admission(rule, VERIFIED[name], stamp, in_map, PARAMS)
            if name == "vimg-nomap":
                made = [o for o in made if o["kind"] != "ConfigMap"]
            objects += made
            rules.append(rule)
    if any(not str(o["metadata"]["name"]).startswith("vimg-") for o in objects):
        raise SystemExit("an object would be created that is not named vimg-*")
    policies = [o for o in objects if o["kind"] == "ValidatingAdmissionPolicy"]
    bindings = [o for o in objects if o["kind"] == "ValidatingAdmissionPolicyBinding"]
    params = [o for o in objects if o["kind"] == "ConfigMap"]
    namespaces = [
        {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n}} for n in (NS, OTHER, PARAMS, ALONE)
    ]
    asked: list[tuple[str, dict[str, Any], bool]] = []
    for i, (image, admitted) in enumerate(IMAGES):
        asked.append((f"a pod with {image!r}", workload("Pod", f"vimg-p{i}", NS, pod_spec([image])), admitted))
    good, bad, free = f"vimg.test/app@{A}", f"vimg.test/app@{B}", "busybox"
    kinds = ("Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "ReplicationController", "Job", "CronJob")
    for kind in kinds:
        for label, spec, admitted in (
            ("a verified image", pod_spec([good]), True),
            ("an image that is not verified", pod_spec([bad]), False),
            ("a verified image and one that is not", pod_spec([good, bad]), False),
            ("an init container that is not verified", pod_spec([good], [bad]), False),
            ("a verified init container", pod_spec([free], [good]), True),
            ("an image no rule covers", pod_spec([free]), True),
            ("a tag", pod_spec(["vimg.test/app:v1"]), False),
        ):
            name = f"vimg-{kind.lower()}-{len(asked)}"
            asked.append((f"{kind} with {label}", workload(kind, name, NS, spec), admitted))
        asked.append((f"{kind} in a namespace the rule does not match",
                      workload(kind, f"vimg-{kind.lower()}-o", OTHER, pod_spec([bad])), True))  # fmt: skip
    differ: list[str] = []
    decided = denied = 0
    try:
        for o in [*namespaces, *params, *policies, *bindings]:
            done = kubectl(args, "apply", "-f", "-", text=yaml.safe_dump(o))
            if done.returncode:
                raise SystemExit(
                    f"the API server did not take {o['kind']} {o['metadata']['name']}: {done.stderr[-800:]}"
                )
        # A policy is not in force the moment it is stored: wait until each one refuses what it must.
        canaries = {"vimg-hub": f"vimgone@{B}", "vimg-reg": bad, "vimg-loose": f"vimg.test/loose/app@{B}",
                    "vimg-digest": "vimg.test/pinned/x", "vimg-two": f"vimg.test/two/a@{B}",
                    "vimg-map": f"vimg.test/map/app@{C}", "vimg-nomap": f"vimg.test/nomap/app@{A}"}  # fmt: skip
        for name, image in canaries.items():
            for _ in range(90):
                probe = workload("Pod", "vimg-canary", ALONE if name == "vimg-nomap" else NS, pod_spec([image]))
                done = kubectl(args, "create", "--dry-run=server", "-f", "-", text=yaml.safe_dump(probe))
                if done.returncode and name in done.stderr:
                    break
                time.sleep(1)
            else:
                raise SystemExit(f"{name} never came into force: {done.stderr[-400:]}")
        # The API server reads a parameter through a watch of its own; wait until it has read this one.
        listed = workload("Pod", "vimg-canary", NS, pod_spec([f"vimg.test/map/app@{A}"]))
        for _ in range(180):
            done = kubectl(args, "create", "--dry-run=server", "-f", "-", text=yaml.safe_dump(listed))
            if not done.returncode:
                break
            time.sleep(1)
        else:
            differ.append(f"the API server never read the ConfigMap of vimg-map in 180 s: {done.stderr[-200:]}")
        for o in policies:
            got = kubectl(args, "get", "validatingadmissionpolicy", o["metadata"]["name"], "-o", "json")
            warnings = (json.loads(got.stdout).get("status") or {}).get("typeChecking") or {}
            if warnings.get("expressionWarnings"):
                differ.append(f"{o['metadata']['name']}: the API server warns about an expression: "
                              f"{str(warnings['expressionWarnings'])[:300]}")  # fmt: skip
        context = ki.Context(None)
        for label, o, admitted in asked:
            done = kubectl(args, "create", "--dry-run=server", "-f", "-", text=yaml.safe_dump(o))
            refused = done.returncode != 0 and "ValidatingAdmissionPolicy" in done.stderr
            if done.returncode and not refused:
                # Not about a policy: the API server's own check of the object. Kyverno never sees such an object.
                mine = "refused by the API server itself"
                if admitted:
                    differ.append(f"{label}: the API server refused it for another reason: {done.stderr[-200:]}")
                continue
            decided += 1
            denied += refused
            if refused == admitted:
                differ.append(f"{label}: expected {'admitted' if admitted else 'refused'}, the API server "
                              f"{'refused' if refused else 'admitted'} it ({done.stderr[-300:]})")  # fmt: skip
            space = {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {
                    "name": o["metadata"]["namespace"],
                    "labels": {"kubernetes.io/metadata.name": o["metadata"]["namespace"]},
                },
            }
            outcomes = [vap.decide(p, bindings, vap.Request(o, namespace=space), params).outcome for p in policies]
            mine = "undetermined" if "undetermined" in outcomes else "denied" if "denied" in outcomes else "admitted"
            if mine != ("denied" if refused else "admitted"):
                differ.append(f"{label}: kube-noob's reading of the policy says {mine}, the API server "
                              f"{'refused' if refused else 'admitted'} it")  # fmt: skip
            # The rule itself, without the written policy: an image it covers is on the list or it is not.
            rows = [
                r for rule in rules for r in ki.check_resource(rule, o, context, {space["metadata"]["name"]: space})
            ]
            wanted = False
            for r in rows:
                if r["status"] == ki.SKIPPED and r.get("reason") == "skipImageReferences":
                    continue
                if not r["image"]:  # the rule ends in an error on an image it cannot read
                    wanted = True
                    continue
                image = ki.parse_image(r["image"])
                try:
                    key = f"{cv.canonical_repository(image.repository)}@{image.digest}"
                except ValueError:
                    key = ""
                entry = next(x for x in rules if x.policy_name == r["policy"] and x.name == r["rule"]).entries[
                    r["entry"]
                ]
                source = next(x for x in rules if x.policy_name == r["policy"] and x.name == r["rule"]).policy_name
                listed = key in VERIFIED[source].get(r["entry"], set())
                if not image.digest or (entry.verifies and not listed):
                    wanted = True
            try:
                unreadable = False
                ki.images_of(o)
            except ki.ExtractError:
                unreadable = True
            in_scope = o["metadata"]["namespace"] == NS
            if in_scope and (wanted or unreadable) != refused:
                differ.append(f"{label}: by the rule it is {'refused' if wanted or unreadable else 'admitted'}, the "
                              f"API server {'refused' if refused else 'admitted'} it")  # fmt: skip
        # An ephemeral container is added to a pod that exists, through a subresource of its own.
        base = workload("Pod", "vimg-live", NS, pod_spec([good]))
        made = kubectl(args, "apply", "-f", "-", text=yaml.safe_dump(base))
        if made.returncode:
            differ.append(f"a pod with a verified image was not created: {made.stderr[-300:]}")
        for image, admitted in ((good, True), (bad, False), ("vimg.test/app:v1", False), (free, True)):
            patch = {"spec": {"ephemeralContainers": [{"name": "debug", "image": image, "stdin": True, "tty": True}]}}
            done = kubectl(args, "patch", "pod", "vimg-live", "-n", NS, "--subresource=ephemeralcontainers",
                           "--type=strategic", "--dry-run=server", "-p", json.dumps(patch))  # fmt: skip
            refused = done.returncode != 0 and "ValidatingAdmissionPolicy" in done.stderr
            if done.returncode and not refused:
                differ.append(f"an ephemeral container with {image}: {done.stderr[-300:]}")
                continue
            decided += 1
            denied += refused
            if refused == admitted:
                differ.append(f"an ephemeral container with {image}: expected "
                              f"{'admitted' if admitted else 'refused'}")  # fmt: skip
        # A policy whose ConfigMap is not there refuses what its list would admit.
        for image in WITHOUT_ITS_MAP:
            gone = workload("Pod", "vimg-noparam", ALONE, pod_spec([image]))
            done = kubectl(args, "create", "--dry-run=server", "-f", "-", text=yaml.safe_dump(gone))
            decided += 1
            denied += done.returncode != 0
            if not done.returncode or "no params found" not in done.stderr:
                differ.append(f"without its ConfigMap, the policy does not refuse {image}: {done.stderr[-200:]}")
    finally:
        kubectl(args, "delete", "pod", "vimg-live", "-n", NS, "--ignore-not-found", "--wait=false", "--grace-period=0",
                "--force")  # fmt: skip
        for o in [*bindings, *policies]:
            kubectl(args, "delete", o["kind"].lower(), o["metadata"]["name"], "--ignore-not-found")
        for o in namespaces:
            kubectl(args, "delete", "namespace", o["metadata"]["name"], "--ignore-not-found", "--wait=false")
    for line in differ:
        print("DIFFERS:", line)
    print(
        f"{decided} objects decided by the API server ({denied} refused, {decided - denied} admitted) under "
        f"{len(policies)} written policies; {len(differ)} differ from the rule or from kube-noob's reading"
    )
    if decided < args.min or denied < 20 or decided - denied < 20:
        print("too little was decided")
        return 1
    return 1 if differ else 0


if __name__ == "__main__":
    sys.exit(main())
