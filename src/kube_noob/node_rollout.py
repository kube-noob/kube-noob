"""Whether a node runs the configuration its cluster wants, or waits in a paused or stuck rollout (G639).

On OpenShift a node's operating system, kubelet settings and fixes arrive as one MachineConfig. Three places say where
a node is, and each alone misleads (openshift/machine-config-operator, release-4.21, read 2026-12-24):

- the node's ``currentConfig`` and ``desiredConfig`` annotations. The operator sets the second only when it is that
  node's turn, and never in a paused pool. Nodes that wait look up to date by themselves;
- the pool's ``spec.configuration.name``: the newest configuration made for the pool, paused or not. This is what a
  node is held to here. It is itself old while the pool reports ``RenderDegraded``;
- with images built in the cluster, the image the pool's MachineOSConfig reached last.

A node is in one pool: master before a custom pool before worker, and none at all with two custom ones.

Flatcar's update operator writes its own annotations; a node that has them waits for a reboot, or is kept from it.

One export is one moment, and nothing in it says when this rollout began: ``Updating`` has been true since any node was
last not ready or cordoned. So an update that is under way is not determined, however long, and the report says since
when the pool calls itself updating. With images built in the cluster a new build leaves no trace on the nodes at all;
there only the pool's own ``Updated`` settles that its nodes are done. That a pool builds images shows in the nodes'
image annotations, in its MachineOSConfig, or, during its first build, in what its conditions say.
"""

from __future__ import annotations

import shlex
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from kube_noob.audit.podspec import selector_matches
from kube_noob.yamlio import Document

Obj = dict[str, Any]

_MCO = "machineconfiguration.openshift.io/"
_FLATCAR = "flatcar-linux-update.v1.flatcar-linux.net/"
_POOL_DOC = "https://github.com/openshift/machine-config-operator/blob/release-4.21/docs/MachineConfigController.md"
_FLATCAR_DOC = "https://github.com/flatcar/flatcar-linux-update-operator"
_FAILED = ("Degraded", "Unreconcilable")


@dataclass(frozen=True)
class Said:
    """One thing to report. ``severity`` is empty for what is not settled, and "note" for what is not counted."""

    severity: str
    title: str
    key: str = ""
    detail: str = ""
    fix: str = ""
    source: str = ""
    id: str = ""


@dataclass
class _Pool:
    name: str
    target: str
    paused: bool
    selector: Obj
    conditions: dict[str, Obj]
    nodes: list[str] = field(default_factory=list)


@dataclass
class Rollout:
    #: What is said -> the nodes it is said of; "-" stands for none in particular
    said: dict[Said, list[str]] = field(default_factory=lambda: defaultdict(list))

    def add(self, what: Said, node: str) -> None:
        self.said[what].append(node)


def _text(v: object) -> str:
    return v if isinstance(v, str) else ""


def _dict(v: object) -> Obj:
    return v if isinstance(v, dict) else {}


def _when(v: object) -> datetime | None:
    try:
        at = datetime.fromisoformat(v.replace("Z", "+00:00")) if isinstance(v, str) else v
    except ValueError:
        return None
    return at if isinstance(at, datetime) and at.tzinfo else None


def _conditions(o: Obj) -> dict[str, Obj]:
    held = _dict(o.get("status")).get("conditions")
    return {_text(c.get("type")): c for c in held if isinstance(c, dict)} if isinstance(held, list) else {}


def _true(pool: _Pool, *types: str) -> str:
    return next((t for t in types if _text(_dict(pool.conditions.get(t)).get("status")) == "True"), "")


def _selector(o: Obj) -> Obj | None:
    """The pool's node selector, None when it is not one the API takes."""
    s = _dict(o.get("spec")).get("nodeSelector")
    if s is None:
        return {}
    if not isinstance(s, dict):
        return None
    exprs = s.get("matchExpressions") or []
    if not isinstance(s.get("matchLabels") or {}, dict) or not isinstance(exprs, list):
        return None
    return s if all(_expression(e) for e in exprs) else None


def _expression(e: object) -> bool:
    """One term as the operator's parser takes it: values with In and NotIn, and none with the other two."""
    if not isinstance(e, dict) or not _text(e.get("key")):
        return False
    values = e.get("values") or []
    if not isinstance(values, list) or not all(isinstance(x, str) for x in values):
        return False
    return e.get("operator") in (("In", "NotIn") if values else ("Exists", "DoesNotExist"))


def _pools(files: Iterable[tuple[str, Sequence[Document]]], out: Rollout) -> tuple[dict[str, _Pool], dict[str, str]]:
    """(the pools by name, the image each pool's MachineOSConfig reached last: "" when it says none)."""
    pools: dict[str, _Pool] = {}
    images: dict[str, str] = {}
    for path, docs in files:
        for doc in docs:
            o = doc.data
            if not isinstance(o, dict) or not _text(o.get("apiVersion")).startswith(_MCO):
                continue
            if o.get("kind") == "MachineOSConfig":
                _image(o, doc, f"{path}:{doc.start_line}", images, out)
            elif o.get("kind") == "MachineConfigPool":
                _pool(o, doc, f"{path}:{doc.start_line}", pools, out)
    return pools, images


def _image(o: Obj, doc: Document, where: str, images: dict[str, str], out: Rollout) -> None:
    pool = _text(_dict(_dict(o.get("spec")).get("machineConfigPool")).get("name"))
    if not pool or doc.duplicate_keys or pool in images:
        images[pool] = ""
        why = "two MachineOSConfigs name one pool" if pool and not doc.duplicate_keys else "it cannot be read"
        out.add(Said("", f"the MachineOSConfig at {where}: {why}, so the image its nodes should run is not known"), "-")
        return
    status = _dict(o.get("status"))
    # Up to OpenShift 4.18 the field was spelled with a small s.
    images[pool] = _text(status.get("currentImagePullSpec")) or _text(status.get("currentImagePullspec"))


def _pool(o: Obj, doc: Document, where: str, pools: dict[str, _Pool], out: Rollout) -> None:
    spec, name = _dict(o.get("spec")), _text(_dict(o.get("metadata")).get("name"))
    selector, paused = _selector(o), spec.get("paused")
    target = _text(_dict(spec.get("configuration")).get("name"))
    if not name or doc.duplicate_keys or selector is None or not target or paused not in (None, True, False):
        what = f"MachineConfigPool {name}" if name else f"a MachineConfigPool at {where}"
        out.add(Said("", f"{what} cannot be read, so where its nodes are is not known"), "-")
    elif name in pools:
        out.add(Said("", f"MachineConfigPool {name} is in the files twice: give one export"), "-")
    else:
        pools[name] = _Pool(name, target, paused is True, selector, _conditions(o))


def _pool_of(labels: dict[str, str], pools: dict[str, _Pool]) -> _Pool | list[str] | None:
    """The one pool of a node, as `GetPoolsForNode` chooses it; the names when it is in two custom ones."""
    held = [
        p
        for p in pools.values()
        if (p.selector.get("matchLabels") or p.selector.get("matchExpressions"))
        and selector_matches(p.selector, labels)
    ]
    by = {p.name: p for p in held}
    custom = [p for p in held if p.name not in ("master", "worker")]
    if len(custom) > 1:
        return sorted(p.name for p in custom)
    if "master" in by:
        return by["master"]
    return custom[0] if custom else by.get("worker")


def _taken(files: Iterable[tuple[str, Sequence[Document]]], now: datetime) -> datetime | None:
    """The earliest moment the export can have been made: the newest heartbeat in it."""
    beats = [
        at
        for _, docs in files
        for d in docs
        if isinstance(d.data, dict) and d.data.get("kind") == "Node"
        for c in _conditions(d.data).values()
        if (at := _when(c.get("lastHeartbeatTime"))) and at <= now
    ]
    return max(beats, default=None)


def read(
    files: Sequence[tuple[str, Sequence[Document]]],
    nodes: Iterable[tuple[str, Obj, bool]],
    now: datetime | None = None,
) -> Rollout:
    """``nodes`` is (name, the Node, whether it runs OpenShift's own system)."""
    now = now or datetime.now(UTC)
    out = Rollout()
    pools, images = _pools(files, out)
    waiting: dict[str, list[str]] = defaultdict(list)
    held = list(nodes)
    for name, o, _ in held:
        meta = _dict(o.get("metadata"))
        if isinstance(p := _pool_of({str(k): str(v) for k, v in _dict(meta.get("labels")).items()}, pools), _Pool):
            p.nodes.append(name)
    for name, o, openshift in held:
        meta = _dict(o.get("metadata"))
        notes = {str(k): v for k, v in _dict(meta.get("annotations")).items() if isinstance(v, str)}
        _flatcar(name, notes, out)
        labels = {str(k): str(v) for k, v in _dict(meta.get("labels")).items()}
        if _dict(_dict(o.get("status")).get("nodeInfo")).get("operatingSystem") == "windows":
            continue  # the operator leaves Windows nodes alone
        managed = any(k in notes for k in (_MCO + "currentConfig", _MCO + "desiredConfig", _MCO + "state"))
        pool = _pool_of(labels, pools)
        if not managed and not openshift and pool is None:
            continue
        _openshift(name, notes, pool, bool(pools), images, waiting, out)
    taken = _taken(files, now)
    for name, late in waiting.items():
        _judge_pool(pools[name], late, taken, out)
    for p in pools.values():
        _whole_pool(p, p.name in waiting, out)
    return out


def _openshift(
    name: str,
    notes: dict[str, str],
    pool: _Pool | list[str] | None,
    any_pools: bool,
    images: dict[str, str],
    waiting: dict[str, list[str]],
    out: Rollout,
) -> None:
    current, desired, state = (notes.get(_MCO + k, "") for k in ("currentConfig", "desiredConfig", "state"))
    has, wants = notes.get(_MCO + "currentImage"), notes.get(_MCO + "desiredImage")
    if state in _FAILED:
        why = notes.get(_MCO + "reason", "")
        said = Said(
            "medium",
            f"the node could not take its configuration ({state})",
            f"node-config-failed={name}@{desired}",
            "A node in this state gets no further configuration, fixes among them. The node says: "
            + (f"{why[:300]}{'...' if len(why) > 300 else ''}" if why else "nothing about why."),
            f"See `oc -n openshift-machine-config-operator logs ds/machine-config-daemon -c machine-config-daemon` for "
            f"{name}, and solve what it names.",
            _POOL_DOC,
            "node-config-failed",
        )
        out.add(said, name)
        return
    if isinstance(pool, list):
        said = Said(
            "medium",
            f"the node is in more than one custom pool ({', '.join(pool)}), so it gets no new configuration",
            f"node-in-two-pools={name}@{'+'.join(pool)}",
            "The operator refuses to choose and leaves the node as it is, without the fixes that come later.",
            "Remove the label of all but one of the pools from the node.",
            _POOL_DOC,
            "node-in-two-pools",
        )
        out.add(said, name)
        return
    if not current or not desired:
        why = "the Node does not say which configuration it has, as with hosted control planes"
        out.add(Said("", f"whether the node waits for a newer configuration: {why}", "rollout=not-said"), name)
        return
    if pool is None:
        why = (
            "none of the MachineConfigPools given takes this node"
            if any_pools
            else "a node that waits for its turn, or whose pool is paused, looks up to date by itself. Add the pools: "
            "oc get machineconfigpools -o yaml"
        )
        out.add(Said("", f"whether the node waits for a newer configuration: {why}", "rollout=no-pool"), name)
        return
    built = has is not None or wants is not None  # an empty one is an image that is still to come
    if current != pool.target or current != desired or (built and (not has or has != wants)):
        waiting[pool.name].append(name)
        return
    if _true(pool, "ImageBuildDegraded"):  # the operator clears it when no image is built for the pool
        waiting[pool.name].append(name)
        return
    updating = _text(_dict(pool.conditions.get("Updating")).get("message"))
    if built or pool.name in images or "OS image build" in updating:
        if not images.get(pool.name):
            why = (
                "the node's system is an image built in the cluster, and no MachineOSConfig in the files says which is "
            )
            why += "the newest. Add oc get machineosconfigs -o yaml"
            out.add(Said("", f"whether the node waits for a newer image: {why}", "rollout=no-image"), name)
            return
        if has != images[pool.name]:
            waiting[pool.name].append(name)
            return
        if not _true(pool, "Updated"):
            since = _text(_dict(pool.conditions.get("Updated")).get("lastTransitionTime"))
            why = f"pool {pool.name} does not say that all its nodes are updated. An image can be under way, or a node "
            why += "of the pool is cordoned or not ready"
            key = f"rollout=image@{pool.name}@{pool.target}@{since}"
            out.add(Said("", f"whether the node waits for a newer image: {why}", key), name)
            return
    if state != "Done":
        what = f"the node has its configuration and has not reported that it is done ({state or 'it says no state'})"
        out.add(Said("", what, f"rollout={name}:{state}"), name)


def _judge_pool(p: _Pool, late: list[str], taken: datetime | None, out: Rollout) -> None:
    """What to say of the nodes of one pool that do not run what the pool wants."""
    if p.paused:
        said = Said(
            "medium",
            f"pool {p.name} is paused, and a newer configuration waits for these nodes",
            f"pool-paused={p.name}@{p.target}",
            f"The pool wants {p.target}, and nothing reaches its nodes until it is resumed. Their own annotations can "
            "say they are up to date. A fix in the node's system or kubelet comes this way.",
            f"oc patch machineconfigpool {shlex.quote(p.name)} --type merge "
            f'-p \'{{"spec":{{"paused":false}}}}\' once the nodes may restart.',
            _POOL_DOC,
            "pool-paused",
        )
    elif bad := _true(p, "NodeDegraded", "ImageBuildDegraded", "Degraded"):
        said = Said(
            "medium",
            f"pool {p.name} reports {bad}, and these nodes wait for its configuration",
            f"pool-stuck={p.name}@{p.target}",
            f"The pool wants {p.target}. A failed node takes the place of one that could be updated, and after a "
            "failed build there is nothing to update to, so the rest can wait for good.",
            f"oc describe machineconfigpool {shlex.quote(p.name)} says what failed.",
            _POOL_DOC,
            "pool-stuck",
        )
    else:
        since = _when(_dict(p.conditions.get("Updating")).get("lastTransitionTime")) if _true(p, "Updating") else None
        long = ""
        if since:
            days = (taken - since).days if taken and taken > since else 0
            long = f". The pool has said so since {since.astimezone(UTC):%Y-%m-%d %H:%M} UTC"
            long += f", {days} day(s) before the export: look for a node that stays SchedulingDisabled" if days else ""
        said = Said(
            "",
            f"pool {p.name} is being updated, or waits to be{long}. Ask again when it is done",
            f"rollout-running={p.name}@{p.target}",
        )
    for name in late:
        out.add(said, name)


def _whole_pool(p: _Pool, waits: bool, out: Rollout) -> None:
    if _true(p, "RenderDegraded"):
        said = Said(
            "medium",
            f"pool {p.name} cannot make its newest configuration, so what its nodes run is an old one",
            f"pool-cannot-render={p.name}@{p.target}",
            f"The pool reports RenderDegraded and stays at {p.target}. Its nodes look up to date and are not.",
            f"oc describe machineconfigpool {shlex.quote(p.name)} says which MachineConfig is at fault.",
            _POOL_DOC,
            "pool-cannot-render",
        )
        for name in p.nodes or ["-"]:
            out.add(said, name)
    if p.paused and not waits:
        for name in p.nodes or ["-"]:
            out.add(Said("note", f"pool {p.name} is paused: nothing waits now, and later fixes will not arrive"), name)


def _flatcar(name: str, notes: dict[str, str], out: Rollout) -> None:
    if notes.get(_FLATCAR + "reboot-needed") != "true":
        if notes.get(_FLATCAR + "reboot-paused") == "true":
            out.add(Said("note", "reboots are paused on this Flatcar node: later updates will not take effect"), name)
        return
    to = notes.get(_FLATCAR + "new-version", "")
    if notes.get(_FLATCAR + "reboot-paused") != "true":
        what = f"an update is installed{f' ({to})' if to else ''} and takes effect after a reboot that is still to come"
        out.add(Said("", what, f"reboot-needed={name}@{to}"), name)
        return
    said = Said(
        "medium",
        "an update is installed, and the reboot that would start it is paused",
        f"reboot-paused={name}@{to}",
        f"The node runs its old system until it restarts. The new one is {to or 'not named'}.",
        f"Remove the annotation {_FLATCAR}reboot-paused from the node once it may restart.",
        _FLATCAR_DOC,
        "reboot-paused",
    )
    out.add(said, name)
