"""A change to what the evidence comes from, read back from the audit log (G544).

The sensors and the audit log are the review's eyes, and blinding them is an attacker's first move: delete the Falco
or Tetragon DaemonSet, patch the ConfigMap that holds its rules, delete a TracingPolicy, lower OpenShift's audit
profile. Each is an API request, so the audit log holds it. `posture tripwires --tamper-guard` writes the admission
policy that refuses them; this module reads what got through.

A write is a tamper when it was not refused and not a dry run, at any time the log covers (a sensor deleted before
the input was collected was not watching then either), and its object is one of:

- a DaemonSet the input identifies as Falco or Tetragon by its image (``guardrails._sensor_of``), or any DaemonSet
  named ``falco`` or ``tetragon``, or one in a namespace of that name -- a sensor need not be in the export to be
  deleted;
- a ConfigMap such a DaemonSet mounts, or any ConfigMap in a namespace named ``falco`` or ``tetragon``;
- a sensor's pod (named after its DaemonSet), deleted: the sensor on that node restarted, and what it saw meanwhile
  is in no file;
- a sensor's namespace, deleted;
- any TracingPolicy or TracingPolicyNamespaced (``cilium.io``): what Tetragon watches;
- OpenShift's ``apiservers.config.openshift.io/cluster``: it holds the audit profile, so the log may have stopped
  writing what it wrote before.

A write to a subresource (a controller's status update) is not a change to what the sensor runs; a read is not a
write. Every tamper is evidence that a source may have lost what it would otherwise show: it is never a path out of
a workload, so it takes no objective away, and it leaves the report undetermined (exit 5) with its own reason.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from kube_noob import attack_paths as ap
from kube_noob.containment import guardrails

#: What a write is called in a reason, by verb.
_DONE = {"update": "updated", "patch": "patched", "delete": "deleted", "deletecollection": "deleted (collection)"}
#: Names a sensor DaemonSet or namespace goes by when the input does not hold it.
_SENSOR_NAMES = {"falco": "falco", "tetragon": "tetragon"}
_TRACING = frozenset({"tracingpolicies", "tracingpoliciesnamespaced"})
MAX_LISTED = 50


@dataclass(frozen=True)
class Tamper:
    #: "falco", "tetragon" or "audit-log": the source that may have lost what it would otherwise show.
    sensor: str
    what: str
    by: str
    at: str

    def as_dict(self) -> dict[str, str]:
        return {"sensor": self.sensor, "what": self.what, "by": self.by, "at": self.at}

    @property
    def reason(self) -> str:
        return (
            f"tamper: {self.what} by {self.by} at {self.at or '(no time)'}; what {self.sensor} would have shown "
            "since is not shown to be in the evidence"
        )


@dataclass
class _Sensors:
    daemonsets: dict[tuple[str, str], str]
    configmaps: dict[tuple[str, str], str]
    #: Namespaces that hold a sensor DaemonSet, and the ones named after a sensor.
    namespaces: dict[str, str]
    #: Namespaces named after a sensor: everything in them is the sensor's. Not kube-system, where Tetragon may run.
    dedicated: dict[str, str]


def _protected(docs: Iterable[Any]) -> _Sensors:
    """The sensors the input identifies by image, with the ConfigMaps they mount and their namespaces."""
    found = _Sensors({}, {}, {}, dict(_SENSOR_NAMES))
    for ds in docs:
        if not isinstance(ds, dict) or ds.get("kind") != "DaemonSet":
            continue
        sensor = guardrails._sensor_of(ds)
        if sensor is None:
            continue
        ns, name = ap._ns(ds), ap._name(ds)
        found.daemonsets[(ns, name)] = sensor
        found.namespaces.setdefault(ns, sensor)
        for cm in guardrails._config_maps(ds):
            found.configmaps[(ns, cm)] = sensor
    for name, sensor in _SENSOR_NAMES.items():
        found.namespaces.setdefault(name, sensor)
    return found


def _sensor_pod(ns: str, pod: str, known: _Sensors) -> str | None:
    """The sensor a pod belongs to by its name: a DaemonSet's pods are named after it."""
    for (where, name), sensor in known.daemonsets.items():
        if where == ns and pod.startswith(f"{name}-"):
            return sensor
    if ns in known.dedicated:
        return known.dedicated[ns]
    return next((sensor for name, sensor in _SENSOR_NAMES.items() if pod.startswith(f"{name}-")), None)


def _who(e: Any) -> str:
    return str(e.user if e.authenticated in {"", e.user} else f"{e.authenticated} (as {e.user})")


def _of(e: Any, known: _Sensors) -> tuple[str, str] | None:
    """(source, what was changed) when the event changes what a source runs from; None otherwise."""
    done = _DONE.get(e.verb)
    if done is None or e.sub:
        return None
    if e.group == "apps" and e.resource == "daemonsets":
        sensor = known.daemonsets.get((e.ns, e.name)) or _SENSOR_NAMES.get(e.name) or known.dedicated.get(e.ns)
        return (sensor, f"the {sensor} DaemonSet {e.ns}/{e.name or '(all)'} {done}") if sensor else None
    if not e.group and e.resource == "configmaps":
        sensor = known.configmaps.get((e.ns, e.name)) or known.dedicated.get(e.ns)
        return (sensor, f"the {sensor} ConfigMap {e.ns}/{e.name or '(all)'} {done}") if sensor else None
    if not e.group and e.resource == "pods" and e.verb in {"delete", "deletecollection"}:
        sensor = _sensor_pod(e.ns, e.name, known) if e.name else known.dedicated.get(e.ns)
        return (sensor, f"a {sensor} pod {e.ns}/{e.name or '(all)'} {done}: the sensor restarted") if sensor else None
    if not e.group and e.resource == "namespaces" and e.verb == "delete":
        sensor = known.namespaces.get(e.name)
        return (sensor, f"the {sensor} namespace {e.name} {done}") if sensor else None
    if e.group == "cilium.io" and e.resource in _TRACING:
        where = f"{e.ns}/" if e.ns else ""
        return "tetragon", f"the Tetragon {e.resource} {where}{e.name or '(all)'} {done}"
    if e.group == "config.openshift.io" and e.resource == "apiservers" and e.name == "cluster":
        return "audit-log", f"OpenShift's audit profile (apiservers.config.openshift.io/cluster) {done}"
    return None


def read(events: Iterable[Any], docs: Iterable[Any]) -> list[Tamper]:
    """Every tamper in the log, in its order, one per (source, what, who, when)."""
    known = _protected(docs)
    out: list[Tamper] = []
    seen: set[Tamper] = set()
    for e in events:
        if e.refused or e.dry_run:
            continue
        hit = _of(e, known)
        if hit is None:
            continue
        found = Tamper(hit[0], hit[1], _who(e), e.at)
        if found not in seen:
            seen.add(found)
            out.append(found)
    return out


def by_source(found: list[Tamper]) -> dict[str, list[str]]:
    """Source -> the reasons that make it incomplete, for ``evidenceCompleteness``."""
    out: dict[str, list[str]] = {}
    for t in found:
        out.setdefault(t.sensor, []).append(t.reason)
    return out
