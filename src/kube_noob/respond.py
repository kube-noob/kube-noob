"""What to do about a pod that somebody else may be in, for ``kube-noob respond`` (G645).

The usual advice is a NetworkPolicy that denies everything and then ``kubectl delete pod``. Four facts make that fail
without a word, and each was tried on an API server (scripts/respond_kind_test.py):

- NetworkPolicies add up. A policy that denies everything closes nothing that another policy allows, so what still
  selects the pod is worked out, after its labels are taken off, and changed so that it no longer does.
- A token that was made with TokenRequest and names no pod outlives the pod. It ends when its account is made again.
- A pod of a StatefulSet that is taken out of its labels keeps its name, so no other is made in its place.
- Whoever has the node is not held by anything that is done to the pod.

The steps are written as scripts that a person reads and runs, in an order that keeps the evidence: cut off, take the
rights away, keep what goes with the pod, end it. Nothing is run by kube-noob. The names of Secrets are given and no
value is read. What the audit log says is told apart from what could have happened, and an hour later the same command
reads a newer log (``--after``) and says whether anybody still acts with what was taken away.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import shlex
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import quote

from kube_noob import attack_paths, blast_radius, impact, rights
from kube_noob.audit.rules import takes_over_node
from kube_noob.containment import runtime
from kube_noob.debug import netpol
from kube_noob.errors import KubeNoobError
from kube_noob.grants import RBAC_GROUP
from kube_noob.impact import _name, _ns, _strings, _sub
from kube_noob.sanitize import loads_bounded

Obj = dict[str, Any]
MARK = "kube-noob.com/quarantine"
BEFORE = "kube-noob.com/labels-before"
POLICY = "kube-noob-quarantine"
_LEFT_OUT = {"key": MARK, "operator": "DoesNotExist"}
STEPS = ("cut", "rights", "keep", "end", "account", "restore")
#: Policies of other kinds that decide before a NetworkPolicy, and may allow what it denies.
_FIRST = ("adminnetworkpolicies", "clusternetworkpolicies", "ciliumclusterwidenetworkpolicies", "globalnetworkpolicies")
#: Names in a DaemonSet of the plugins that enforce a NetworkPolicy, and of one that never does.
_ENFORCES = ("calico-node", "cilium", "ovnkube-node", "kindnet", "antrea-agent", "kube-router", "weave-net", "anetd",
             "azure-npm", "canal")  # fmt: skip
_IGNORES = ("kube-flannel",)
_CLOUD = {
    "eks.amazonaws.com/role-arn": "AWS role",
    "iam.gke.io/gcp-service-account": "Google service account",
    "azure.workload.identity/client-id": "Azure identity",
}
#: Questions that are asked with a create, and leave nothing.
_ASKS = frozenset({"selfsubjectaccessreviews", "selfsubjectrulesreviews", "selfsubjectreviews", "subjectaccessreviews",
                   "localsubjectaccessreviews", "tokenreviews"})  # fmt: skip
#: What of an account is made again with it.
_KEPT = ("labels", "annotations")
_READS = frozenset({"get", "list", "watch"})
_WRITES = frozenset({"create", "update", "patch", "delete", "deletecollection"})
#: What goes on by itself after the pod is gone, or gives somebody rights, by resource.
_CHAINS = frozenset({"secrets"})  # a Secret can be one that holds a token which never ends
#: What an application writes all day, and leaves nothing behind with.
_DAILY = frozenset({"events", "leases"})
_LASTS = frozenset(
    {"pods", "deployments", "statefulsets", "daemonsets", "replicasets", "replicationcontrollers", "jobs", "cronjobs",
     "serviceaccounts", "roles", "rolebindings", "clusterroles", "clusterrolebindings",
     "validatingwebhookconfigurations", "mutatingwebhookconfigurations", "apiservices"}
)  # fmt: skip
_ROOT_WEIGHT = 8  # attack_paths' weight of what takes the node over, and not only touches it
_LEAST = 600  # seconds a log has to go on for its silence to say something
_DNS_NAME = re.compile(r"[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?\Z")
MOST = 40  # rows of one list in the text


class RespondError(KubeNoobError):
    """The pod cannot be read, so there is nothing to say about it."""


@dataclass
class _Found:
    """What is worked out, before it is written down."""

    ways: list[str] = field(default_factory=list)  # that stay open whatever these steps do
    unknown: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    breaks: list[str] = field(default_factory=list)  # what the steps take from others


class _Case:
    def __init__(
        self, world: impact.World, ns: str, name: str, saved: Obj | None = None, context: str | None = None
    ) -> None:
        self.w, self.ns, self.name, self.out, self.context = world, ns, name, _Found(), context
        held = world.items("pods", ns)
        if held is None:
            raise RespondError(f"the pods of {ns} could not be read: {self._why('pods', ns)}")
        self.pods = held
        pod = next((p for p in held if _name(p) == name), None)
        self.ended = False
        if saved is not None:
            if (_ns(saved), _name(saved)) != (ns, name) or not impact._meta(saved).get("uid"):
                raise RespondError(f"the saved pod is not {ns}/{name} with its uid")
            if pod is None or impact._meta(pod).get("uid") != impact._meta(saved)["uid"]:
                pod, self.ended = saved, True  # another of that name may run now, and is not this one
        if pod is None:
            raise RespondError(f"there is no pod {name} in {ns}. If it was ended, give what was kept of it with "
                               "--pod-file")  # fmt: skip
        self.pod: Obj = pod
        spec = pod.get("spec")
        self.spec: Obj = spec if isinstance(spec, dict) else {}
        meta = impact._meta(pod)
        self.uid, self.node = str(meta.get("uid") or ""), str(self.spec.get("nodeName") or "")
        self.labels = _strings(meta.get("labels"))
        # Cut off before, by the script of this command: then the mark is its only label. With another beside it, a
        # policy or a Service can still select it.
        self.already = set(self.labels) == {MARK}
        self.static = "kubernetes.io/config.mirror" in _strings(meta.get("annotations")) or any(
            o.get("kind") == "Node" for o in impact._owners(pod))  # fmt: skip
        self.mark = {MARK: self.labels.get(MARK) or (self.uid or name)[:8].rstrip("-._") or "pod"}
        self.account = rights.account_of(self.spec, ns)
        if not self.uid:
            self.out.unknown.append("the pod has no uid here, so the scripts cannot tell it from another of that name")

    def _why(self, resource: str, ns: str | None = None) -> str:
        return self.w.unread.get(f"{resource} in {ns}" if ns else resource, "it was not said why")

    def read(self, resource: str, what: str, ns: str | None = None) -> list[Obj]:
        found = self.w.items(resource, ns)
        if found is None:
            where = f"{resource} in {ns}" if ns else resource
            self.out.unknown.append(f"{what}: {where} could not be read ({self._why(resource, ns)})")
            return []
        return found

    # -- the network

    def cut(self) -> Obj:
        policies = self.read("networkpolicies", "what still reaches the pod is not known", self.ns)
        still, changes = [], []
        self.ours: Obj | None = None
        self.excepted: list[Obj] = []  # policies that leave quarantined pods out already
        for p in sorted(policies, key=_name):
            if str(p.get("apiVersion") or "networking.k8s.io/v1").partition("/")[0] != "networking.k8s.io":
                self.out.unknown.append(f"{p.get('apiVersion')} NetworkPolicy {_name(p)} may allow what the quarantine "
                                        "denies: that kind is not read here")  # fmt: skip
                continue
            if _name(p) == POLICY:  # it may be another's, or changed since: the script sets it to what it has to be
                self.ours = p
                continue
            if why := netpol.policy_problem(p):
                self.out.unknown.append(f"whether NetworkPolicy {self.ns}/{_name(p)} still allows something: {why}")
                continue
            spec = p["spec"]
            selector = spec.get("podSelector") or {}
            allows = [w for w in ("ingress", "egress") if spec.get(w) and w.capitalize() in netpol.policy_types(spec)]
            held = selector.get("matchExpressions") or []
            if _LEFT_OUT in held:
                rest = [x for x in held if x != _LEFT_OUT]  # more than one, where two scripts were printed at once
                was = {k: v for k, v in selector.items() if k != "matchExpressions"} | (
                    {"matchExpressions": rest} if rest else {})  # fmt: skip
                self.excepted.append({"policy": _name(p), "patch": [
                    {"op": "test", "path": "/spec/podSelector", "value": selector},
                    {"op": "replace", "path": "/spec/podSelector", "value": was}]})  # fmt: skip
            if not allows or not netpol.selector_matches(selector, self.mark):
                continue
            still.append({"policy": _name(p), "allows": allows, "selects": netpol.describe_selector(selector)})
            then = {**selector, "matchExpressions": [*held, _LEFT_OUT]}
            # The whole selector is asked for first: a rule somebody adds in between must not be lost.
            ops: list[Obj] = [{"op": "test", "path": "/spec/podSelector", "value": spec.get("podSelector") or {}},
                              {"op": "replace", "path": "/spec/podSelector", "value": then}]  # fmt: skip
            changes.append({"policy": _name(p), "patch": ops})
            if by := impact.managed_by(p):
                self.out.unknown.append(f"NetworkPolicy {self.ns}/{_name(p)} is managed by {by}, which may put it back "
                                        "and with it the way it leaves open: pause that first")  # fmt: skip
        for resource in _FIRST:
            if found := self.read(resource, "what decides before a NetworkPolicy is not known"):
                kind = impact._KIND_OF[resource]
                self.out.unknown.append(
                    f"{kind} {', '.join(_name(o) for o in found[:3])} may allow what the quarantine denies: it is "
                    "asked first, and is not read here"
                )
        if self.ended:
            return {"labels": self.mark, "policy": self._policy(), "stillAllowed": [], "changes": []}
        if self.static:
            self.out.ways.append(
                f"it is a static pod: the kubelet of {self.node or 'its node'} runs it from a file there and makes it "
                "again whatever is done here. Take that file away on the node"
            )
        if self.spec.get("hostNetwork") is True:
            self.out.ways.append("the pod uses the node's own network, which no NetworkPolicy touches: only ending the "
                                 "pod, or taking the node out, cuts it off")  # fmt: skip
        self._plugin()
        self._released()
        return {"labels": self.mark, "policy": self._policy(), "stillAllowed": still, "changes": changes}

    def _policy(self) -> Obj:
        # One for every pod that is cut off in this namespace: with this pod's own mark, the next would let it go.
        any_ = {"matchExpressions": [{"key": MARK, "operator": "Exists"}]}
        spec = {"podSelector": any_, "policyTypes": ["Ingress", "Egress"]}
        meta = {"name": POLICY, "namespace": self.ns}
        return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": meta, "spec": spec}

    def _plugin(self) -> None:
        sets = self.w.items("daemonsets")
        if sets is None:
            self.read("daemonsets", "whether anything enforces a NetworkPolicy is not known")
            return
        names = {_name(d) for d in sets}
        if any(n.startswith(x) for n in names for x in _ENFORCES):
            for plugin, kind in (("cilium", "ciliumnetworkpolicies"), ("anetd", "ciliumnetworkpolicies"),
                                 ("calico-node", "networkpolicies.crd.projectcalico.org"),
                                 ("canal", "networkpolicies.crd.projectcalico.org")):  # fmt: skip
                if any(n.startswith(plugin) for n in names):
                    self.out.unknown.append(
                        "whether a policy of the network plugin's own kind allows what the quarantine denies: look "
                        f"with kubectl -n {self.ns} get {kind}"
                    )
            return
        if eks := next((d for d in sets if _name(d) == "aws-node"), None):
            boxes = _sub(eks, "spec", "template", "spec", "containers") or []
            args = [a for b in boxes if isinstance(b, dict) for a in b.get("args") or []]
            if any("--enable-network-policy=true" in str(a) for a in args):
                return
            self.out.ways.append("the Amazon VPC plugin enforces NetworkPolicies only when that is switched on, and it "
                                 "is not: the quarantine does nothing")  # fmt: skip
        elif any(n.startswith(x) for n in names for x in _IGNORES):
            self.out.ways.append("Flannel does not enforce NetworkPolicies, and nothing beside it was found that does: "
                                 "the quarantine does nothing")  # fmt: skip
        else:
            self.out.unknown.append("whether anything enforces a NetworkPolicy: no network plugin known here was found "
                                    "among the DaemonSets")  # fmt: skip

    def _released(self) -> None:
        """What the pod's owner does when the labels are gone, tried on an API server of 1.35."""
        ref = impact._controller(self.pod)
        if ref is None:
            self.out.breaks.append("nothing makes this pod again: once it is ended, it is gone")
            return
        kind, owner = str(ref.get("kind")), str(ref.get("name"))
        if kind == "StatefulSet":
            self.out.breaks.append(f"StatefulSet {self.ns}/{owner} runs one pod less until this one is deleted: it "
                                   f"keeps the name {self.name}, so no other can be made")  # fmt: skip
        elif kind == "DaemonSet":
            self.out.notes.append(
                f"DaemonSet {self.ns}/{owner} starts another pod on {self.node or 'the node'} at once"
            )
        elif kind in {"ReplicaSet", "ReplicationController"}:
            self.out.notes.append(f"{kind} {self.ns}/{owner} starts another pod at once, from the same image and with "
                                  "the same settings: whoever came in through those can come in again")  # fmt: skip
        elif kind == "Job":
            self.out.notes.append(f"Job {self.ns}/{owner} no longer counts this pod, and may start another")

    # -- the node

    def onto_node(self) -> Obj:
        found = attack_paths._node_capabilities(self.pod, self.spec)
        takes = [f"{c.name} ({c.evidence})" for c in found
                 if c.weight >= _ROOT_WEIGHT or c.name.startswith("near-root")]  # fmt: skip
        for path, at in self._node_paths():
            if takes_over_node(path):
                takes.append(f"host path {path}: node takeover ({at})")
            else:
                self.out.unknown.append(f"whether it got onto the node: it may write {path} there ({at}), and what "
                                        "runs from that path is not known")  # fmt: skip
        takes = list(dict.fromkeys(takes))
        if not takes:
            return {"taken": False, "how": [], "pods": [], "mounted": []}
        how = takes
        if not self.node:
            self.out.unknown.append("the pod can take its node over, and which node that is is not in its spec")
            return {"taken": True, "how": how, "pods": [], "mounted": []}
        first = takes[0].partition(" (")[0]
        self.out.ways.append(
            f"the pod can take over the node {self.node} ({first}): treat the node as theirs. Nothing done to the pod "
            "holds somebody who has the node"
        )
        beside = [p for p in self.read("pods", f"what else runs on {self.node} is not known")
                  if impact._active(p) and _sub(p, "spec", "nodeName") == self.node and p is not self.pod
                  and (_ns(p), _name(p)) != (self.ns, self.name)]  # fmt: skip
        mounted = {(_ns(p), s) for p in beside for s, _ in blast_radius._mounted_names(p.get("spec") or {})}
        return {
            "taken": True, "how": how, "node": self.node,
            "pods": sorted(f"{_ns(p)}/{_name(p)}" for p in beside),
            "accounts": sorted(
                {str(rights.account_of(p.get("spec"), _ns(p))) for p in beside if rights.holds_token(p)}
            ),
            "mounted": sorted(f"{ns}/{s}" for ns, s in mounted),
        }  # fmt: skip

    def _node_paths(self) -> list[tuple[str, str]]:
        """Directories of the node that it may write: a hostPath, or a claim whose volume is one."""
        written = {
            str(m.get("name")) for key in ("containers", "initContainers", "ephemeralContainers")
            for c in _dicts(self.spec.get(key)) for m in _dicts(c.get("volumeMounts")) if m.get("readOnly") is not True
        }  # fmt: skip
        out: list[tuple[str, str]] = []
        volumes: list[Obj] | None = None
        claims = {_name(c): _sub(c, "spec", "volumeName") for c in self.w.items("persistentvolumeclaims") or []
                  if _ns(c) == self.ns}  # fmt: skip
        for v in _dicts(self.spec.get("volumes")):
            if str(v.get("name")) not in written:
                continue
            if isinstance(path := _sub(v, "hostPath", "path"), str):
                out.append((path, f"volume {v.get('name')}"))
            if isinstance(claim := _sub(v, "persistentVolumeClaim", "claimName"), str):
                if volumes is None:
                    volumes = self.read("persistentvolumes", "whether a volume of it is a directory of the node")
                for pv in volumes:
                    ref = _sub(pv, "spec", "claimRef") or {}
                    path = _sub(pv, "spec", "hostPath", "path")
                    its = isinstance(ref, dict) and (ref.get("namespace"), ref.get("name")) == (self.ns, claim)
                    if (its or claims.get(claim) == _name(pv)) and isinstance(path, str):
                        out.append((path, f"PersistentVolume {_name(pv)}"))
        return out

    # -- the account

    def may(self) -> Obj:
        a = self.account
        out: Obj = {"account": str(a), "may": "", "powers": [], "bindings": [], "commands": [], "others": []}
        why = f"what {a} may do is not known"
        kinds = ("clusterroles", "clusterrolebindings", "roles", "rolebindings")
        held = {k: self.read(k, why) for k in kinds}
        side = rights._Side(
            {(_ns(r), _name(r)): r for r in held["roles"]}, {_name(r): r for r in held["clusterroles"]},
            {("ClusterRoleBinding", "", _name(b)): b for b in held["clusterrolebindings"]}
            | {("RoleBinding", _ns(b), _name(b)): b for b in held["rolebindings"]},
        )  # fmt: skip
        atoms: set[rights.Atom] = set()
        self.reads: list[rights.Rule] = []
        for key, b in sorted(side.bindings.items()):
            try:
                subjects = rights._subjects(b, key[1])
                if not rights.applies(b, key[1], a):
                    continue
                rules = side.rules_by(key)
            except rights._Malformed:
                self.out.unknown.append(f"{why}: {key[0]} {'/'.join(x for x in key[1:] if x)} cannot be read")
                continue
            mine = {x for r in rules for x in r.atoms()}
            self.reads += [r for r in rules if _opens_them(r)]
            if a not in subjects:  # by a group that every account is in, or every one of its namespace
                if rights.power(mine) or any(_opens_them(r) for r in rules):
                    atoms |= mine
                    out["bindings"].append({"binding": _label(key), "through": "a group it is in"})
                    self.out.ways.append(f"{_label(key)} gives {a} its rights through a group, so they cannot be taken "
                                         "from it alone: end its tokens, or change that binding for all")  # fmt: skip
                continue
            atoms |= mine
            out["bindings"].append({"binding": _label(key), "through": "its name"})
            out["commands"].append(_unbind(key, b, a))
            if by := impact.managed_by(b):
                self.out.unknown.append(f"{_label(key)} is managed by {by}, which may give the rights back: pause that "
                                        "first")  # fmt: skip
        if side.absent:
            self.out.unknown.append(f"{why}: a role that a binding names is not there or was not read")
        out["may"], out["powers"] = rights.phrase(atoms), [{"what": w, "namespace": s} for w, s in rights.power(atoms)]
        others = [p for p in self.pods if impact._active(p) and p is not self.pod
                  and rights.account_of(p.get("spec"), self.ns) == a]  # fmt: skip
        out["others"] = sorted(dict.fromkeys("/".join(x for x in _top(p) if x) for p in others))
        if out["commands"] and others:
            self.out.breaks.append(f"{impact._count(len(others), 'other pod')} of {a} will lose the "
                                   f"same rights: {_some(out['others'])}")  # fmt: skip
        if later := self._runs_as(a):
            self.out.breaks.append(f"{_some(later)} make{'s' if len(later) == 1 else ''} pods that run as {a}, which "
                                   "will lack what is taken from it")  # fmt: skip
        accounts = self.read("serviceaccounts", "whether its account has a role in a cloud is not known", self.ns)
        sa = next((o for o in accounts if _name(o) == a.name), None)
        notes = _strings(_sub(sa or {}, "metadata", "annotations"))
        out["cloud"] = [f"{what} {notes[k]}" for k, what in _CLOUD.items() if notes.get(k)]
        for c in out["cloud"]:
            self.out.ways.append(f"it is {c} in the cloud, and nothing done here ends a session there: do that with "
                                 "the cloud's own tools")  # fmt: skip
        old = [str(_sub(v, "secret", "secretName")) for v in _dicts(self.spec.get("volumes"))
               if "-token-" in str(_sub(v, "secret", "secretName") or "")]  # fmt: skip
        old += [str(x.get("name")) for x in _dicts((sa or {}).get("secrets")) if "-token-" in str(x.get("name"))]
        self.kept_token = sorted(set(old))
        self.sa = sa
        return out

    def _runs_as(self, a: rights.Account) -> list[str]:
        """What makes pods with this account, whether or not one runs now."""
        out = []
        for resource in ("deployments", "statefulsets", "daemonsets", "cronjobs"):
            for o in self.read(resource, f"what else makes pods with {a} is not known", self.ns):
                if rights.account_of(_sub(impact.template_of(o), "spec"), self.ns) == a:
                    out.append(f"{impact._KIND_OF[resource]} {_name(o)}")
        return out

    # -- what is on record

    def did(self, log: runtime.Log | None) -> Obj:
        out: Obj = {"read": log is not None, "window": None, "wrote": [], "entered": [], "opened": [], "minted": [],
                    "refused": 0, "elsewhere": []}  # fmt: skip
        self.theirs: set[str] = set()  # accounts it made tokens for
        self.minted_at: list[dt.datetime | None] = []
        self.lasting = bool(self.kept_token)  # a token of this account that names no pod is known of
        if log is None:
            self.out.unknown.append("what was done with the pod's token: give the audit log with --audit-log")
            return out
        if log.first and log.last:
            out["window"] = [_at(log.first), _at(log.last)]
        self.out.unknown += log.reasons
        began = runtime._time(_sub(self.pod, "status", "startTime"))
        if log.first is None:
            self.out.unknown.append("what was done with the pod's token: the audit log holds no event with a time")
        elif began is None or log.first > began:
            self.out.unknown.append("what the pod's token did before the audit log begins, at " + _at(log.first))
        mine = [e for e in log.events if self._mine(e)]
        out["refused"] = sum(e.refused for e in mine)
        # An exec, a kubelet call and a token are real whatever `dryRun` says, which none of them looks at.
        done = [e for e in mine if not e.refused and not (e.dry_run and runtime._entering(e) is None
                and runtime._reached(e) is None and not runtime._minted(e))]  # fmt: skip
        minted: dict[str, runtime.Event] = {}
        for e in done:
            if e.resource == "secrets" and not e.sub and e.verb in _READS:
                out["opened"].append(e.what.removeprefix("secrets ") if e.name else f"every Secret of {e.ns or 'all'}")
            elif e.resource == "serviceaccounts" and e.sub == "token" and e.verb == "create":
                minted.setdefault(f"{e.ns}/{e.name}", e)
            elif (inside := runtime._entering(e)) is not None:
                out["entered"].append({"pod": "/".join(inside), "how": runtime._how(e), "at": e.at})
            elif (node := runtime._reached(e)) is not None:
                where = "a node" if node[0] == "*" else f"the node {node[0]}"
                out["wrote"].append({"what": node[1], "at": e.at})
                self._way(f"it {node[1]} on {where}, and may have that node: treat it as theirs")
            elif e.verb in _WRITES and e.resource not in _ASKS:
                row = {"what": f"{e.verb} {e.what}", "at": e.at}
                out["wrote"].append(row)
                self._left_behind(e)
        out["opened"] = sorted(set(out["opened"]))
        if out["opened"]:
            self._way(f"it read {_some(out['opened'])}: what that opens stays open until it is changed there")
        self.minted_at = [e.when for e in minted.values()]
        self.theirs = {f"system:serviceaccount:{k.replace('/', ':')}" for k in minted}
        out["minted"] = [{"account": k, "at": e.at} for k, e in sorted(minted.items())]
        self.out.unknown += self._unseen()
        since = min((e.when for e in minted.values() if e.when), default=None)
        for e in log.events:
            if not e.refused and (how := self._elsewhere(e, since)):
                out["elsewhere"].append({"account": e.authenticated, "what": f"{e.verb} {e.what}", "from": e.source,
                                         "at": e.at, "why": how})  # fmt: skip
        for x in out["entered"]:
            self.out.ways.append(f"it went into the pod {x['pod']} ({x['how']}): run respond for that pod too")
        for k in sorted(minted):
            if f"system:serviceaccount:{k.replace('/', ':')}" != self.account.user:
                space, _, name = k.partition("/")
                self.out.ways.append(f"it made a token for the account {k}, which outlives everything done here: make "
                                     f"that account again (kubectl -n {space} delete serviceaccount {name}, then "
                                     "create it)")  # fmt: skip
        own = [x for x in out["elsewhere"] if x["account"] == self.account.user]
        self.lasting = bool(self.kept_token or own) or self.account.user in self.theirs
        return out

    def _way(self, text: str) -> None:
        if text not in self.out.ways:
            self.out.ways.append(text)

    def _elsewhere(self, e: runtime.Event, since: dt.datetime | None) -> str:
        """Why a request may be somebody with a token that this pod does not hold, or "" where nothing says so."""
        users = {self.account.user, *self.theirs}
        if e.unbound:
            return "the token names no pod" if e.unbound in users else ""
        account, pod, _ = e.token
        if since is None or account not in users or self._mine(e) or (e.when and e.when < since):
            return ""
        # It made a token, and one can be bound to any pod. The address tells whether that pod is the one that asks.
        ns = account.split(":")[2]
        where = next((p for p in self.w.items("pods") or self.pods if (_ns(p), _name(p)) == (ns, pod)), None)
        if where is not None and e.source in _addresses(where):
            return ""
        return f"the token names the pod {ns}/{pod}, and does not come from its address"

    def _left_behind(self, e: runtime.Event) -> None:
        """Something it made or changed that goes on without it, and what it took away."""
        if e.resource == "certificatesigningrequests":
            self._way("it asked for a client certificate, which nobody can take back once it is signed: look at "
                      f"CertificateSigningRequest {e.name or '(in the audit log)'}")  # fmt: skip
            return
        if e.resource in _DAILY or e.sub == "status":
            return
        makes = e.verb in {"create", "update", "patch"} and not e.sub
        if makes and e.resource in _CHAINS:
            self._way(f"it wrote {e.what}: a Secret can hold a token for any account there, and that never ends. Look "
                      "at it")  # fmt: skip
            return
        if not makes or e.resource not in _LASTS:
            self.out.unknown.append(f"whether {e.verb} {e.what} was meant to be: its token did that, and no step here "
                                    "undoes it")  # fmt: skip
            return
        if e.name and e.resource in impact._KIND_OF:
            held = self.w.items(e.resource, e.ns or None)
            if held is not None and not any(_name(o) == e.name for o in held):
                self.out.unknown.append(f"what {e.what} did while it was there: it made that, and it is gone again")
                return
        done = "made" if e.verb == "create" else "changed"
        self._way(
            f"it {done} {e.what}, which goes on without the pod: look at it, and delete it if nobody of yours did"
        )

    def _unseen(self) -> list[str]:
        """Requests that the reader of the log leaves out, since the cluster's controllers make them all day."""
        users = sorted(u for u in {self.account.user, *self.theirs} if u.startswith(runtime._CONTROL_PLANE))
        return [f"what a token of {u.removeprefix('system:serviceaccount:').replace(':', '/')} that names no pod did: "
                "the controllers of the cluster ask with such tokens all the time, so they are not told apart"
                for u in users]  # fmt: skip

    def _mine(self, e: runtime.Event) -> bool:
        """Made with the token of this pod: by its uid where the log has one, for a name is used again."""
        account, pod, uid = e.token
        return account == self.account.user and pod == self.name and (not uid or not self.uid or uid == self.uid)

    def rotate(self, did: Obj, node: Obj) -> list[Obj]:
        """Which Secrets to change, by how it is known: names, and never a value."""
        rows: dict[str, str] = {}
        for s in did["opened"]:
            rows.setdefault(s, "read with the pod's token, by the audit log")
        for s, at in blast_radius._mounted_names(self.spec):
            rows.setdefault(f"{self.ns}/{s}", f"in the pod itself ({at})")
        for s in node["mounted"]:
            rows.setdefault(s, f"in another pod of the node {self.node}")
        for r in self.reads:
            where = r.space or "all namespaces"
            names = [f"{r.space}/{n}" for n in sorted(r.names)] if r.names and r.space else [f"every Secret of {where}"]
            for n in names:
                rows.setdefault(n, "its account may read it, and no read is on record" if did["read"] else
                                "its account may read it")  # fmt: skip
        return [{"name": k, "why": v} for k, v in rows.items()]


def _dicts(v: Any) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _addresses(pod: Obj) -> set[str]:
    held = [_sub(pod, "status", "podIP"), *(x.get("ip") for x in _dicts(_sub(pod, "status", "podIPs")))]
    return {runtime._address(x) for x in held if isinstance(x, str) and x}


def _opens_them(r: rights.Rule) -> bool:
    return bool(r.verbs & {*_READS, "*"} and r.groups & {"", "*"} and r.resources & {"secrets", "*"})


def _label(key: tuple[str, str, str]) -> str:
    return f"{key[0]} {'/'.join(x for x in key[1:] if x)}"


def _top(pod: Obj) -> tuple[str, str]:
    ref = impact._controller(pod)
    return (str(ref.get("kind")), str(ref.get("name"))) if ref else ("Pod", _name(pod))


def _times(n: int) -> str:
    return "once" if n == 1 else f"{n} times"


def _at(when: dt.datetime) -> str:
    return when.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _some(names: Sequence[str], most: int = 4) -> str:
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def _unbind(key: tuple[str, str, str], binding: Obj, a: rights.Account) -> Obj:
    """Takes the account out of a binding, or the binding away where it is for nobody else."""
    left = [s for s in binding.get("subjects") or [] if a not in rights._subjects({"subjects": [s]}, key[1])]
    ops = [{"op": "test", "path": "/metadata/uid", "value": str(impact._meta(binding).get("uid") or "")},
           {"op": "test", "path": "/subjects", "value": binding.get("subjects") or []},
           {"op": "replace", "path": "/subjects", "value": left}]  # fmt: skip
    return {"resource": f"{key[0].lower()}s.{RBAC_GROUP}", "namespace": key[1], "name": key[2], "patch": ops,
            "nobodyLeft": not left}  # fmt: skip


# -- afterwards ----------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Knock:
    """A request with a credential the API server does not take: it has no name in the log, and an address."""

    when: dt.datetime
    source: str
    what: str


def knocks(lines: Iterable[str]) -> list[Knock]:
    """The requests that were answered 401, which the reader of the audit log leaves out since nobody made them."""
    out = []
    for line in lines:
        if "401" not in line or (start := line.find("{")) < 0:
            continue
        try:
            body = loads_bounded(line[start:])
        except (ValueError, RecursionError):
            continue
        for item in runtime._unwrapped(body):
            if not isinstance(item, dict) or _sub(item, "responseStatus", "code") != 401:
                continue
            e = runtime._event(item)
            if e.when is not None and not e.user:
                out.append(Knock(e.when, e.source, f"{e.verb} {e.what or e.uri}".strip()))
    return out


def _tried(case: _Case, found: Iterable[Knock], since: dt.datetime) -> list[Obj]:
    """Who still tries a token that is not taken any more, by address. A pod of the account does until it is started
    again, so an address that is known here is said to be that."""
    known: dict[str, str] = {}
    for p in case.w.items("pods") or case.pods:
        if _sub(p, "spec", "hostNetwork") is not True:
            known |= dict.fromkeys(_addresses(p), f"pod {_ns(p)}/{_name(p)}")
    for n in case.w.items("nodes") or []:
        for x in _dicts(_sub(n, "status", "addresses")):
            if isinstance(x.get("address"), str):
                known[x["address"]] = f"node {_name(n)}, or a pod behind it"
    rows: dict[str, Obj] = {}
    for k in found:
        if k.when <= since:
            continue
        row = rows.setdefault(k.source, {"from": k.source, "who": known.get(k.source, ""), "times": 0, "last": ""})
        row["times"] += 1
        row["last"] = max(row["last"], f"{_at(k.when)} {k.what}")
    return sorted(rows.values(), key=lambda r: (bool(r["who"]), -r["times"], r["from"]))


def _after(case: _Case, log: runtime.Log | None, since: dt.datetime | None, found: Iterable[Knock]) -> Obj | None:
    """Whether anybody still acts with what was taken away. A silence counts only where the log would have spoken."""
    if since is None:
        return None
    out: Obj = {"since": _at(since), "until": None, "verdict": "not-determined", "acts": [], "refused": 0,
                "tried": _tried(case, found, since)}  # fmt: skip
    if log is None or log.last is None:
        case.out.unknown.append("whether it is over: --after needs an audit log that goes on after that time")
        return out
    out["until"] = _at(log.last)
    minted = min((t for t in case.minted_at if t), default=None)
    for e in log.events:
        if e.when is None or e.when <= since:
            continue
        # Other pods of the same account go on working, each from its own address.
        if not (case._mine(e) or case._elsewhere(e, minted)):
            continue
        if e.refused:
            out["refused"] += 1
        else:
            out["acts"].append({"account": e.authenticated, "what": f"{e.verb} {e.what}", "from": e.source, "at": e.at})
    if out["acts"]:
        out["verdict"] = "still-acting"
        return out
    why = replace(log, since=since).reasons  # gaps after that time, files that are missing, lines that were not read
    if (log.last - since).total_seconds() < _LEAST:
        why.append(f"the audit log goes on until {_at(log.last)}, which is less than {_LEAST // 60} minutes after "
                   "that time")  # fmt: skip
    why += case._unseen()
    if any(sp.window and sp.window[1] >= since.timestamp() and not sp.threshold for sp in log.spans):
        why.append("a file of the audit log holds too few events to tell a silence from a gap")
    if why:
        case.out.unknown += [f"whether it is over: {w}" for w in why]
    else:
        out["verdict"] = "quiet"
    return out


# -- the answer ----------------------------------------------------------------------------------------------------

_LIMITS = [
    "It says what can be done and what is on record. Whether somebody is in the pod, it cannot say: posture contain "
    "reads the evidence for that.",
    "A connection that is open when a policy is made can stay open with some network plugins. Ending the pod ends it.",
    "Rights and tokens taken away end within seconds for this cluster's API. A session in a cloud, a password that was "
    "read and a client certificate that was signed go on until they are changed there.",
]


def respond(
    world: impact.World, ns: str, name: str, log: runtime.Log | None = None, after: dt.datetime | None = None,
    refused: Iterable[Knock] = (), saved: Obj | None = None, context: str | None = None,
) -> Obj:  # fmt: skip
    case = _Case(world, ns, name, saved, context)
    cut, node, may = case.cut(), case.onto_node(), case.may()
    did = case.did(log)
    rotate = case.rotate(did, node)
    if case.lasting:
        which = f"in the Secret {_some(case.kept_token)}" if case.kept_token else "out"
        case.out.breaks.append(
            f"the account has to be made again, since a token of it is {which} and does not end with the pod: other "
            f"pods of {case.account} are refused until they are restarted"
        )
    else:
        case.out.notes.append("a token of the account that is kept in a Secret outlives the pod as well. This lists "
                              f"them by name: kubectl -n {ns} get secrets --field-selector "
                              "type=kubernetes.io/service-account-token -o name")  # fmt: skip
    later = _after(case, log, after, refused)
    acting = later is not None and later["verdict"] == "still-acting"
    verdict = "still-acting" if acting else "way-open" if case.out.ways else "not-determined" if case.out.unknown else (
        "covered")  # fmt: skip
    out: Obj = {
        "schema": "kube-noob.respond/1", "verdict": verdict, "pod": f"{ns}/{name}", "uid": case.uid, "node": case.node,
        "source": world.source, "context": context, "waysOpen": case.out.ways, "cut": cut, "onNode": node,
        "rights": may, "did": did,
        "rotate": rotate, "after": later, "accountAgain": case.lasting, "breaks": case.out.breaks,
        "notes": case.out.notes,
        "notDetermined": list(dict.fromkeys(case.out.unknown)), "limits": _LIMITS,
    }  # fmt: skip
    out["alreadyCutOff"], out["ended"] = case.already, case.ended
    write = _Writer(case, out)
    if write.closes and not case.ended:
        case.out.breaks.append(f"the node {case.node} takes no new pods from then on: the script cordons it")
    out["scripts"] = {s: write.step(s) for s in STEPS}
    out["notDetermined"] = list(dict.fromkeys(case.out.unknown))
    return out


def exit_code(r: Obj) -> int:
    return {"covered": 0, "not-determined": 5}.get(r["verdict"], 1)


# -- the scripts ---------------------------------------------------------------------------------------------------


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


class _Writer:
    """The commands of each step, for the cluster that was read: a script run against another would change that one.

    Every object is named with its type in one word, since a name may begin with a dash and be read as an option. A
    change of the pod or of its account asks for the uid first, so that another of that name is not hit.
    """

    def __init__(self, case: _Case, r: Obj) -> None:
        self.case, self.r = case, r
        self.kubectl = ["kubectl", *(["--context", case.context] if case.context else [])]
        self.same = [{"op": "test", "path": "/metadata/uid", "value": case.uid}] if case.uid else []
        node = next((n for n in case.w.items("nodes") or [] if _name(n) == case.node), None) if case.node else None
        closed = _sub(node or {}, "spec", "unschedulable") is True
        # Only what is closed here is opened again: somebody may have closed the node before.
        self.closes = bool(r["onNode"]["taken"] and _DNS_NAME.match(case.node) and not closed)

    def step(self, name: str) -> list[str]:
        if self.case.ended and name in {"cut", "keep", "end", "restore"}:
            return []
        lines: list[str] = getattr(self, name)()
        return lines

    def run(self, *words: str) -> str:
        return shlex.join([*self.kubectl, *words])

    def piped(self, body: Any, *words: str) -> str:
        return f"printf '%s\\n' {shlex.quote(_json(body))} | {self.run(*words)}"

    def patch(self, what: str, ops: Sequence[Obj], ns: str | None = None) -> str:
        ns = self.case.ns if ns is None else ns
        return self.run(*(["-n", ns] if ns else []), "patch", what, "--type=json", "-p", _json(ops))

    def gone(self, resource: str, name: str, uid: str) -> str:
        path = f"/api/v1/namespaces/{quote(self.case.ns, safe='')}/{resource}/{quote(name, safe='')}"
        body = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": uid}}
        return self.piped(body, "delete", "--raw", path, "-f", "-")

    def cut(self) -> list[str]:
        case, policy = self.case, self.r["cut"]["policy"]
        if case.ours is None:
            lines = [self.piped(policy, "create", "-f", "-")]
        elif case.ours.get("spec") == policy["spec"]:
            lines = []
        else:
            lines = [
                self.patch(f"networkpolicy/{POLICY}", [{"op": "replace", "path": "/spec", "value": policy["spec"]}])
            ]
        if not case.already:
            kept = _json({"labels": {k: v for k, v in case.labels.items() if k != MARK}, "cordoned": self.closes})
            notes = impact._meta(case.pod).get("annotations")
            note = (
                {"op": "add", "path": f"/metadata/annotations/{BEFORE.replace('/', '~1')}", "value": kept}
                if isinstance(notes, dict) and notes
                else {"op": "add", "path": "/metadata/annotations", "value": {BEFORE: kept}}
            )
            labels = {"op": "add", "path": "/metadata/labels", "value": case.mark}
            lines.append(self.patch(f"pod/{case.name}", [*self.same, note, labels]))
        if self.closes:
            lines.append(self.run("cordon", case.node))
        # Last, since one that changed in the meantime is refused, and must not keep the pod from being cut off.
        return [*lines, *(self.patch(f"networkpolicy/{c['policy']}", c["patch"]) for c in self.r["cut"]["changes"])]

    def rights(self) -> list[str]:
        return [self.patch(f"{c['resource']}/{c['name']}", c["patch"], c["namespace"])
                for c in self.r["rights"]["commands"]]  # fmt: skip

    def keep(self) -> list[str]:
        """What goes with the pod, into a folder of its own, with a checksum of each file. It only reads."""
        case, ns, pod = self.case, self.case.ns, self.case.name
        folder = shlex.quote(f"evidence-{ns}-{pod}-{case.mark[MARK]}")
        lines = ["umask 077", f"mkdir {folder}", f"cd {folder}"]

        def save(to: str, *words: str, may_fail: bool = False) -> None:
            lines.append(f"{self.run('-n', ns, *words)} > {shlex.quote(to)}{' || :' if may_fail else ''}")

        lines.append("date -u > collected-at.txt")
        save("pod.yaml", "get", f"pod/{pod}", "-o", "yaml")
        save("events.yaml", "get", "events", f"--field-selector=involvedObject.name={pod}", "-o", "yaml", may_fail=True)
        for key in ("initContainers", "containers", "ephemeralContainers"):
            for c in _dicts(case.spec.get(key)):
                if n := str(c.get("name") or "").replace("/", "_"):
                    logs = ("logs", f"pod/{pod}", f"--container={c['name']}", "--timestamps")
                    save(f"log-{n}.txt", *logs, may_fail=True)
                    save(f"log-{n}-previous.txt", *logs, "--previous", may_fail=True)
        lines.append("if command -v sha256sum >/dev/null; then sha256sum ./* > ../SHA256SUMS; else shasum -a 256 ./* "
                     "> ../SHA256SUMS; fi")  # fmt: skip
        return [*lines, "mv ../SHA256SUMS SHA256SUMS"]

    def end(self) -> list[str]:
        case = self.case
        return [self.gone("pods", case.name, case.uid)] if case.uid and not case.static else []

    def account(self) -> list[str]:
        """The account made again under its name: a token names the uid of the account it was made for."""
        case, sa = self.case, self.case.sa or {}
        meta = impact._meta(sa)
        if not meta.get("uid"):
            return []
        body: Obj = {"apiVersion": "v1", "kind": "ServiceAccount",
                     "metadata": {"name": case.account.name, "namespace": case.ns,
                                  **{k: meta[k] for k in _KEPT if meta.get(k)}}}  # fmt: skip
        body |= {k: sa[k] for k in ("imagePullSecrets", "automountServiceAccountToken") if k in sa}
        # The controller makes `default` again by itself, and may be first.
        verb = "apply" if case.account.name == "default" else "create"
        return [self.gone("serviceaccounts", case.account.name, str(meta["uid"])), self.piped(body, verb, "-f", "-")]

    def restore(self) -> list[str]:
        """Works from what is there: what the pod had is in its own annotation, and another may still be cut off."""
        case = self.case
        if not case.already:
            return []
        try:
            was = loads_bounded(_strings(_sub(case.pod, "metadata", "annotations")).get(BEFORE, ""))
        except (ValueError, RecursionError):
            was = None
        labels = was.get("labels") if isinstance(was, dict) else None
        if not isinstance(labels, dict) or not all(isinstance(v, str) for v in labels.values()):
            case.out.notes.append(f"restore cannot be made: which labels the pod had is in its annotation {BEFORE}, "
                                  "and that is not there or not as it was written")  # fmt: skip
            return []
        ops: list[Obj] = [*self.same, {"op": "replace", "path": "/metadata/labels", "value": labels},
               {"op": "remove", "path": f"/metadata/annotations/{BEFORE.replace('/', '~1')}"}]  # fmt: skip
        out = [self.patch(f"pod/{case.name}", ops)]
        others = [p for p in case.w.items("pods") or case.pods if (_ns(p), _name(p)) != (case.ns, case.name)]
        cut = [p for p in others if MARK in _strings(impact._meta(p).get("labels"))]
        if not any(_ns(p) == case.ns for p in cut):
            out += [self.patch(f"networkpolicy/{c['policy']}", c["patch"]) for c in case.excepted]
            out.append(self.run("-n", case.ns, "delete", f"networkpolicy/{POLICY}", "--ignore-not-found"))
        closed = isinstance(was, dict) and was.get("cordoned") is True and _DNS_NAME.match(case.node)
        if closed and not any(_sub(p, "spec", "nodeName") == case.node for p in cut):
            out.append(self.run("uncordon", case.node))
        return out


_WHAT = {
    "cut": "Cuts the pod off from the network and keeps it running, so that its memory and files stay.",
    "rights": "Takes the pod's account out of the bindings that give it rights.",
    "keep": "Saves what goes with the pod: its object, events and logs. It only reads the cluster.",
    "end": "Ends the pod and with it its token. Run it after the evidence is kept.",
    "account": "Makes the account again under its name, which ends every token ever made for it.",
    "restore": "After cut, for a false alarm: puts the labels and policies back. Rights come from your own files.",
}


def script(r: Obj, step: str) -> str:
    """One step as a script for any POSIX shell. It stops at the first command that fails."""
    lines = r["scripts"][step]
    where = "for the context it was made with" if r["context"] else (
        "for whatever cluster kubectl points at: it was made from files")  # fmt: skip
    head = ["#!/bin/sh", f"# Made by kube-noob respond, step: {step}. Read it, then run it.", f"# {_WHAT[step]}",
            f"# It is {where}.", "set -eu"]  # fmt: skip
    return "\n".join([*head, *(lines or ["# There is nothing to do in this step."]), ""])


# -- in words ------------------------------------------------------------------------------------------------------

_SAYS = {
    "covered": "these steps close every way out that is known here",
    "way-open": "these steps are needed and are not enough",
    "still-acting": "somebody still acts with what was taken away",
    "not-determined": "these steps are needed, and whether they are enough is not known",
}


def text(r: Obj) -> str:
    already = ", ended" if r["ended"] else ", cut off already" if r["alreadyCutOff"] else ""
    lines = [f"kube-noob respond: {r['verdict']}: {_SAYS[r['verdict']]}",
             f"  pod: {r['pod']} on {r['node'] or 'no node'}{already}", f"  read from: {r['source']}"]  # fmt: skip

    def part(title: str, rows: Iterable[str]) -> None:
        rows = list(rows)
        if rows:
            lines.append(f"{title}:")
            lines.extend(f"  - {x}" for x in rows[:MOST])
            if len(rows) > MOST:
                lines.append(f"  - and {len(rows) - MOST} more (--format json has them all)")

    part("a way stays open", r["waysOpen"])
    if a := r["after"]:
        says: dict[str, str] = {"quiet": "nobody acted with its tokens", "still-acting": "somebody did"}
        lines.append(f"since {a['since']}, until {a['until'] or 'the log ends'}: {says.get(a['verdict'], 'not known')}")
        lines.extend(f"  - {x['at']} {x['account']}: {x['what']} from {x['from'] or 'an address not in the log'}"
                     for x in a["acts"][:MOST])  # fmt: skip
        if a["refused"]:
            lines.append(f"  - {a['refused']} requests with its tokens were refused: somebody still tries")
        for x in a["tried"][:MOST]:
            who = f"{x['who']}: a pod that was not started again does that" if x["who"] else (
                "no pod or node here has that address: whoever has a stolen token may be there")  # fmt: skip
            lines.append(f"  - {_times(x['times'])} a credential that is not taken any more came from "
                         f"{x['from'] or 'an address not in the log'} ({who}), last {x['last']}")  # fmt: skip
    cut, did, may = r["cut"], r["did"], r["rights"]
    part("policies that a quarantine alone would leave open", (
        f"NetworkPolicy {x['policy']} selects {x['selects']} and allows {' and '.join(x['allows'])}: the script makes "
        "it leave this pod out" for x in cut["stillAllowed"]))  # fmt: skip
    node = r["onNode"]
    if node["taken"]:
        part("the node counts as theirs", [
            *(f"by {h}" for h in node["how"]),
            *([f"beside it run {_some(node['pods'], 6)}"] if node["pods"] else []),
            *([f"their tokens too: {_some(node['accounts'], 6)}"] if node.get("accounts") else []),
            "after the evidence is kept, replace the node and do not clean it",
        ])  # fmt: skip
    part(f"what the pod may do as {may['account']}", [
        *([may["may"]] if may["may"] else ["nothing that a binding gives it"]),
        *(f"that is enough to {p['what']}{' in ' + p['namespace'] if p['namespace'] else ' in the whole cluster'}"
          for p in may["powers"]),
        *(f"it is {c} as well: end its sessions there" for c in may["cloud"]),
    ])  # fmt: skip
    part("what its token did, by the audit log", [
        *(f"{x['at']} {x['what']}" for x in did["wrote"]),
        *(f"{x['at']} {x['pod']}: {x['how']}. Look at that pod next" for x in did["entered"]),
        *(f"{x['at']} made a token for {x['account']}, which may outlive this pod" for x in did["minted"]),
        *(f"{x['at']} a token of {x['account']} that names no pod: {x['what']} from {x['from'] or 'somewhere'}"
          for x in did["elsewhere"]),
        *([f"{did['refused']} requests were refused"] if did["refused"] else []),
        *(["nothing but reads"] if did["read"] and not any(
            did[k] for k in ("wrote", "entered", "minted", "elsewhere", "refused")) else []),
    ])  # fmt: skip
    part("Secrets to change, the surest first", (f"{x['name']}: {x['why']}" for x in r["rotate"]))
    part("what the steps take from others", r["breaks"])
    part("worth knowing", r["notes"])
    part("not determined", r["notDetermined"])
    lines.append("next, in this order (each prints a script: read it, then run it):")
    for s in STEPS[:-1]:
        more = "" if r["scripts"][s] else " Nothing to do."
        if s == "account" and not r["accountAgain"]:
            more += " Only where a token of it may be out."
        lines.append(f"  --script {s:<7} {_WHAT[s]}{more}")
    lines.append(f"  --script restore {_WHAT['restore']}")
    lines.append("  an hour later: --audit-log NEWER --after TIME says whether anybody still acts with its tokens")
    part("limits", r["limits"])
    # A name in the log is chosen by whoever sent the request: it must not begin a line of its own.
    return "\n".join(x.replace("\r", " ").replace("\n", " ") for x in lines)


__all__ = ["STEPS", "RespondError", "exit_code", "respond", "script", "text"]
