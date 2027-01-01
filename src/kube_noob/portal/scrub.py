"""What a saved cluster keeps and what it must not, and whether an export can be all there is (G721)."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any

from kube_noob import sanitize

Obj = dict[str, Any]
REMOVED = "[removed]"
_TELLING = r"pass(?:word|wd|phrase)?|secret|token|api[-_]?key|access[-_]?key|credential|private[-_]?key"
TELLING = re.compile(rf"(?i)(?:{_TELLING})")
_LOGIN = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@]+@")
_GIVEN = re.compile(
    rf"(?i)(?P<address>[a-z][a-z0-9+.-]*://[^\s\"'?]+)|(?P<name>[\w.-]*(?:{_TELLING})[\w.-]*[\"']?\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s\"',;&]+)"
)
_FLAG = re.compile(rf"(?i)-{{1,2}}[\w.-]*(?:{_TELLING})[\w.-]*\Z|-p\Z")
#: An address of a Service says what depends on what, and plan has to see it: it stays, without a login in it.
_ADDRESS = re.compile(r"(?i)[a-z][a-z0-9+.-]*://[^\s/?]+(/[^\s?]*)?\Z|[a-z0-9-]+(\.[a-z0-9-]+)*:\d{2,5}\Z")
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]{8,}")
_LAST = "kubectl.kubernetes.io/last-applied-configuration"
#: Annotations that kube-noob reads something from. Of any other only the name stays.
_READ = ("kubernetes.io", "k8s.io", "openshift.io", "cert-manager.io", "argoproj.io", "fluxcd.io", "helm.sh")


def _bare(value: str) -> str:
    """Without a login in an address."""
    return _LOGIN.sub(r"\1removed@", value)


def text(value: str) -> str:
    """The same text without a login in an address, and without what follows `password=` and the like."""
    return _GIVEN.sub(
        lambda m: m[0] if m["address"] else f"{m['name']}{REMOVED}", _BEARER.sub(rf"\1 {REMOVED}", _bare(value))
    )


def _words(value: list[Any]) -> list[Any]:
    """Arguments: `--password` and its value are two of them."""
    out: list[Any] = []
    for v in value:
        after = bool(out) and isinstance(out[-1], str) and _FLAG.match(out[-1])
        out.append(REMOVED if after and not str(v).startswith("-") else text(v) if isinstance(v, str) else v)
    return out


def _notes(notes: Obj, secret: bool) -> Obj:
    out: Obj = {}
    for k, v in notes.items():
        if k == _LAST:
            held = None
            if not secret:
                try:
                    held = sanitize.loads_bounded(v, sanitize.MAX_JSON_DEPTH_FILE)
                except (ValueError, TypeError, RecursionError):
                    held = None
            if isinstance(held, dict):
                scrub(held)
                out[k] = json.dumps(held)
        elif str(k).partition("/")[0].endswith(_READ) and isinstance(v, str):
            out[k] = text(v)
        else:
            out[k] = ""
    return out


def scrub(o: Obj) -> None:
    """Takes out of one object what is no business of a picture: the values of Secrets and ConfigMaps, of settings and
    arguments whose name tells, logins in addresses, and annotations that nothing here reads."""
    secret = o.get("kind") in ("Secret", "ConfigMap")
    if secret:
        for part in ("data", "stringData", "binaryData"):
            if isinstance(o.get(part), dict):
                o[part] = dict.fromkeys(o[part], "")
    stack: list[Any] = [o]
    while stack:
        at = stack.pop()
        if isinstance(at, list):
            stack += at
            continue
        if not isinstance(at, dict):
            continue
        name = at.get("name")
        if "value" in at and isinstance(name, str):
            bare = _bare(at["value"]) if isinstance(at["value"], str) else ""
            if _ADDRESS.match(bare):
                at["value"] = bare
            elif TELLING.search(name):
                at["value"] = REMOVED
            elif isinstance(at["value"], str):
                at["value"] = text(at["value"])
        for k in ("args", "command"):
            if isinstance(at.get(k), list):
                at[k] = _words(at[k])
        if isinstance(at.get("annotations"), dict):
            at["annotations"] = _notes(at["annotations"], secret)
        stack += [v for k, v in at.items() if k not in ("annotations", "managedFields")]


_OWNERS = ("Deployment", "StatefulSet", "ReplicaSet", "DaemonSet")


def partial(docs: Sequence[Any]) -> str:
    """Why this export cannot be everything that is there, whatever the person who gives it thinks, or ""."""
    objects = [d for d in docs if isinstance(d, dict)]

    def meta(o: Obj, key: str) -> Any:
        m = o.get("metadata")
        return m.get(key) if isinstance(m, dict) else None

    spaces = {str(meta(o, "name")) for o in objects if o.get("kind") == "Namespace"}
    if not spaces:
        return "it holds no Namespace, and a cluster has some"
    pods: dict[str, list[Obj]] = {}
    for o in objects:
        ns = meta(o, "namespace")
        if ns and str(ns) not in spaces:
            return f"it holds objects of the namespace {ns} and not that namespace"
        if o.get("kind") == "Pod":
            labels = meta(o, "labels")
            pods.setdefault(str(ns), []).append(labels if isinstance(labels, dict) else {})
    for o in objects:
        if o.get("kind") not in _OWNERS:
            continue
        spec, status = o.get("spec"), o.get("status")
        want = status.get("replicas", status.get("currentNumberScheduled")) if isinstance(status, dict) else None
        selector = spec.get("selector") if isinstance(spec, dict) else None
        labels = selector.get("matchLabels") if isinstance(selector, dict) else None
        if not isinstance(want, int) or want <= 0 or not isinstance(labels, dict) or not labels:
            continue
        ns = str(meta(o, "namespace"))
        have = sum(all(p.get(k) == v for k, v in labels.items()) for p in pods.get(ns, []))
        if have < want:
            return f"{o['kind']} {ns}/{meta(o, 'name')} has {want} pods, and {have} of them are in it"
    return ""
