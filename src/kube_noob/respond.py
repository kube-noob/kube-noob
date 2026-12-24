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
import shlex
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob import attack_paths, blast_radius, impact, rights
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
_LASTS = frozenset(
    {"pods", "deployments", "statefulsets", "daemonsets", "replicasets", "replicationcontrollers", "jobs", "cronjobs",
     "serviceaccounts", "roles", "rolebindings", "clusterroles", "clusterrolebindings",
     "validatingwebhookconfigurations", "mutatingwebhookconfigurations", "apiservices"}
)  # fmt: skip
_ROOT_WEIGHT = 8  # attack_paths' weight of what takes the node over, and not only touches it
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
    def __init__(self, world: impact.World, ns: str, name: str, saved: Obj | None = None) -> None:
        self.w, self.ns, self.name, self.out = world, ns, name, _Found()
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
        self.already = MARK in self.labels  # cut off before, by the script of this command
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
        self.excepted: list[Obj] = []  # policies that leave quarantined pods out already
        for p in sorted(policies, key=_name):
            if _name(p) == POLICY:
                continue
            if why := netpol.policy_problem(p):
                self.out.unknown.append(f"whether NetworkPolicy {self.ns}/{_name(p)} still allows something: {why}")
                continue
            spec = p["spec"]
            selector = spec.get("podSelector") or {}
            allows = [w for w in ("ingress", "egress") if spec.get(w) and w.capitalize() in netpol.policy_types(spec)]
            for i, x in enumerate(selector.get("matchExpressions") or []):
                if x == _LEFT_OUT:
                    at = f"/spec/podSelector/matchExpressions/{i}"
                    self.excepted.append({"policy": _name(p), "patch": [
                        {"op": "test", "path": at, "value": _LEFT_OUT}, {"op": "remove", "path": at}]})  # fmt: skip
            if not allows or not netpol.selector_matches(selector, self.mark):
                continue
            still.append({"policy": _name(p), "allows": allows, "selects": netpol.describe_selector(selector)})
            has = isinstance(selector.get("matchExpressions"), list)
            path = "/spec/podSelector/matchExpressions" + ("/-" if has else "")
            ops: list[Obj] = [{"op": "test", "path": "/metadata/uid", "value": str(impact._meta(p).get("uid") or "")}]
            if not isinstance(spec.get("podSelector"), dict):
                ops.append({"op": "add", "path": "/spec/podSelector", "value": {}})
            ops.append({"op": "add", "path": path, "value": _LEFT_OUT if has else [_LEFT_OUT]})
            changes.append({"policy": _name(p), "patch": ops})
        for resource in _FIRST:
            if found := self.read(resource, "what decides before a NetworkPolicy is not known"):
                kind = impact._KIND_OF[resource]
                self.out.unknown.append(
                    f"{kind} {', '.join(_name(o) for o in found[:3])} may allow what the quarantine denies: it is "
                    "asked first, and is not read here"
                )
        if self.ended:
            return {"labels": self.mark, "policy": self._policy(), "stillAllowed": [], "changes": []}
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
        takes = [c for c in found if c.weight >= _ROOT_WEIGHT or c.name.startswith("near-root")]
        touches = [c.name for c in found if c not in takes and c.name.startswith("host path")]
        for t in touches:
            self.out.notes.append(f"it may have left something on the node: {t}")
        if not takes:
            return {"taken": False, "how": [], "pods": [], "secrets": []}
        how = [f"{c.name} ({c.evidence})" for c in takes]
        if not self.node:
            self.out.unknown.append("the pod can take its node over, and which node that is is not in its spec")
            return {"taken": True, "how": how, "pods": [], "secrets": []}
        self.out.ways.append(f"the pod can take over the node {self.node} ({takes[0].name}): treat the node as theirs. "
                             "Nothing done to the pod holds somebody who has the node")  # fmt: skip
        beside = [p for p in self.read("pods", f"what else runs on {self.node} is not known")
                  if impact._active(p) and _sub(p, "spec", "nodeName") == self.node and p is not self.pod
                  and (_ns(p), _name(p)) != (self.ns, self.name)]  # fmt: skip
        secrets = {(_ns(p), s) for p in beside for s, _ in blast_radius._secret_refs(p.get("spec") or {})}
        return {
            "taken": True, "how": how, "node": self.node,
            "pods": sorted(f"{_ns(p)}/{_name(p)}" for p in beside),
            "accounts": sorted(
                {str(rights.account_of(p.get("spec"), _ns(p))) for p in beside if rights.holds_token(p)}
            ),
            "secrets": sorted(f"{ns}/{s}" for ns, s in secrets),
        }  # fmt: skip

    # -- the account

    def rights(self) -> Obj:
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
            self.reads += [r for r in rules if _reads_secrets(r)]
            if a not in subjects:  # by a group that every account is in, or every one of its namespace
                if rights.power(mine):
                    atoms |= mine
                    out["bindings"].append({"binding": _label(key), "through": "a group it is in"})
                    self.out.ways.append(f"{_label(key)} gives {a} its rights through a group, so they cannot be taken "
                                         "from it alone: end its tokens, or change that binding for all")  # fmt: skip
                continue
            atoms |= mine
            out["bindings"].append({"binding": _label(key), "through": "its name"})
            out["commands"].append(_unbind(key, b, a))
        if side.absent:
            self.out.unknown.append(f"{why}: a role that a binding names is not there or was not read")
        out["may"], out["powers"] = rights.phrase(atoms), [{"what": w, "namespace": s} for w, s in rights.power(atoms)]
        others = [p for p in self.pods if impact._active(p) and p is not self.pod
                  and rights.account_of(p.get("spec"), self.ns) == a]  # fmt: skip
        out["others"] = sorted(dict.fromkeys("/".join(x for x in _top(p) if x) for p in others))
        if out["commands"] and others:
            self.out.breaks.append(f"{impact._count(len(others), 'other pod')} of {a} will lose the "
                                   f"same rights: {_some(out['others'])}")  # fmt: skip
        accounts = self.read("serviceaccounts", "whether its account has a role in a cloud is not known", self.ns)
        sa = next((o for o in accounts if _name(o) == a.name), None)
        notes = _strings(_sub(sa or {}, "metadata", "annotations"))
        out["cloud"] = [f"{what} {notes[k]}" for k, what in _CLOUD.items() if notes.get(k)]
        self.sa = sa
        return out

    # -- what is on record

    def did(self, log: runtime.Log | None) -> Obj:
        out: Obj = {"read": log is not None, "window": None, "wrote": [], "entered": [], "secrets": [], "minted": [],
                    "refused": 0, "elsewhere": []}  # fmt: skip
        self.theirs: set[str] = set()  # accounts it made tokens for
        self.lasting = False  # a token of this account that names no pod is known of
        if log is None:
            self.out.unknown.append("what was done with the pod's token: give the audit log with --audit-log")
            return out
        if log.first and log.last:
            out["window"] = [_at(log.first), _at(log.last)]
        if log.unread or log.cut:
            self.out.unknown.append(f"{log.unread + log.cut} lines of the audit log could not be read")
        began = runtime._time(_sub(self.pod, "status", "startTime"))
        if log.first is None:
            self.out.unknown.append("what was done with the pod's token: the audit log holds no event with a time")
        elif began is None or log.first > began:
            self.out.unknown.append("what the pod's token did before the audit log begins, at " + _at(log.first))
        if log.blind:
            self.out.unknown.append(f"what the audit policy leaves out: {_some(log.blind)}")
        mine = [e for e in log.events if self._mine(e)]
        out["refused"] = sum(e.refused for e in mine)
        done = [e for e in mine if not e.refused and not e.dry_run]
        minted: dict[str, runtime.Event] = {}
        for e in done:
            if e.resource == "secrets" and not e.sub and e.verb in _READS:
                out["secrets"].append(e.what.removeprefix("secrets ") if e.name else f"every Secret of {e.ns or 'all'}")
            elif e.resource == "serviceaccounts" and e.sub == "token" and e.verb == "create":
                minted.setdefault(f"{e.ns}/{e.name}", e)
            elif (inside := runtime._entering(e)) is not None:
                out["entered"].append({"pod": "/".join(inside), "how": runtime._how(e), "at": e.at})
            elif e.verb in _WRITES and e.resource not in _ASKS:
                row = {"what": f"{e.verb} {e.what}", "at": e.at}
                out["wrote"].append(row)
                self._left_behind(e)
        out["secrets"] = sorted(set(out["secrets"]))
        self.theirs = {f"system:serviceaccount:{k.replace('/', ':')}" for k in minted}
        out["minted"] = [{"account": k, "at": e.at} for k, e in sorted(minted.items())]
        for e in log.events:
            if e.unbound and not e.refused and (e.unbound == self.account.user or e.unbound in self.theirs):
                out["elsewhere"].append(
                    {"account": e.unbound, "what": f"{e.verb} {e.what}", "from": e.source, "at": e.at}
                )
        for x in out["entered"]:
            self.out.ways.append(f"it went into the pod {x['pod']} ({x['how']}): run respond for that pod too")
        for k in sorted(minted):
            if f"system:serviceaccount:{k.replace('/', ':')}" != self.account.user:
                space, _, name = k.partition("/")
                self.out.ways.append(f"it made a token for the account {k}, which outlives everything done here: make "
                                     f"that account again (kubectl -n {space} delete serviceaccount {name}, then "
                                     "create it)")  # fmt: skip
        self.lasting = self.account.user in self.theirs or any(x["account"] == self.account.user
                                                              for x in out["elsewhere"])  # fmt: skip
        return out

    def _left_behind(self, e: runtime.Event) -> None:
        """Something it made or changed that goes on without it, where it is still there."""
        if e.resource == "certificatesigningrequests":
            self.out.ways.append("it asked for a client certificate, which nobody can take back once it is signed: "
                                 f"look at CertificateSigningRequest {e.name or '(in the audit log)'}")  # fmt: skip
        if e.resource not in _LASTS or e.sub or e.verb not in {"create", "update", "patch"}:
            return
        if e.name and e.resource in impact._KIND_OF:
            held = self.w.items(e.resource, e.ns or None)
            if held is not None and not any(_name(o) == e.name for o in held):
                return  # it is gone again
        done = "made" if e.verb == "create" else "changed"
        way = f"it {done} {e.what}, which goes on without the pod: look at it, and delete it if nobody of yours did"
        if way not in self.out.ways:
            self.out.ways.append(way)

    def _mine(self, e: runtime.Event) -> bool:
        """Made with the token of this pod: by its uid where the log has one, for a name is used again."""
        account, pod, uid = e.token
        return account == self.account.user and pod == self.name and (not uid or not self.uid or uid == self.uid)

    def rotate(self, did: Obj, node: Obj) -> list[Obj]:
        """Which Secrets to change, by how it is known: names, and never a value."""
        rows: dict[str, str] = {}
        for s in did["secrets"]:
            rows.setdefault(s, "read with the pod's token, by the audit log")
        for s, at in blast_radius._secret_refs(self.spec):
            rows.setdefault(f"{self.ns}/{s}", f"in the pod itself ({at})")
        for s in node["secrets"]:
            rows.setdefault(s, f"in another pod of the node {self.node}")
        for r in self.reads:
            where = r.space or "all namespaces"
            names = [f"{r.space}/{n}" for n in sorted(r.names)] if r.names and r.space else [f"every Secret of {where}"]
            for n in names:
                rows.setdefault(n, "its account may read it, and no read is on record" if did["read"] else
                                "its account may read it")  # fmt: skip
        return [{"secret": k, "why": v} for k, v in rows.items()]


def _reads_secrets(r: rights.Rule) -> bool:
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
            for ip in [_sub(p, "status", "podIP"), *(_sub(x, "ip") for x in _sub(p, "status", "podIPs") or [])]:
                if isinstance(ip, str) and ip:
                    known[ip] = f"pod {_ns(p)}/{_name(p)}"
    for n in case.w.items("nodes") or []:
        for x in _sub(n, "status", "addresses") or []:
            if isinstance(x, dict) and isinstance(x.get("address"), str):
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
    users = {case.account.user, *case.theirs}
    for e in log.events:
        if e.when is None or e.when <= since:
            continue
        # Other pods of the same account go on working. What names no pod, or this one, is somebody with its token.
        if not (case._mine(e) or (e.unbound and e.unbound in users)):
            continue
        if e.refused:
            out["refused"] += 1
        else:
            out["acts"].append({"account": e.authenticated, "what": f"{e.verb} {e.what}", "from": e.source, "at": e.at})
    if out["acts"]:
        out["verdict"] = "still-acting"
        return out
    start = since.timestamp()
    holes = [h for sp in log.spans for h in sp.holes(start)]
    if log.last <= since:
        case.out.unknown.append(f"whether it is over: the audit log ends at {_at(log.last)}, before that time")
    elif holes:
        case.out.unknown.append("whether it is over: the audit log has a gap from "
                                f"{_at(dt.datetime.fromtimestamp(holes[0][0], dt.UTC))}")  # fmt: skip
    elif not any(sp.threshold for sp in log.spans):
        case.out.unknown.append("whether it is over: the audit log holds too few events to tell a silence from a gap")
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
    refused: Iterable[Knock] = (), saved: Obj | None = None,
) -> Obj:  # fmt: skip
    case = _Case(world, ns, name, saved)
    cut, node, may = case.cut(), case.onto_node(), case.rights()
    did = case.did(log)
    rotate = case.rotate(did, node)
    if case.lasting:
        case.out.breaks.append(f"the account has to be made again, since a token of it is out that names no pod: other "
                               f"pods of {case.account} are refused until they are restarted")  # fmt: skip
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
        "source": world.source, "waysOpen": case.out.ways, "cut": cut, "onNode": node, "rights": may, "did": did,
        "rotate": rotate, "after": later, "accountAgain": case.lasting, "breaks": case.out.breaks,
        "notes": case.out.notes,
        "notDetermined": list(dict.fromkeys(case.out.unknown)), "limits": _LIMITS,
    }  # fmt: skip
    out["alreadyCutOff"], out["ended"] = case.already, case.ended
    out["scripts"] = {s: _script(s, case, out) for s in STEPS}
    out["notDetermined"] = list(dict.fromkeys(case.out.unknown))
    return out


def exit_code(r: Obj) -> int:
    return {"covered": 0, "not-determined": 5}.get(r["verdict"], 1)


# -- the scripts ---------------------------------------------------------------------------------------------------


def _q(words: Iterable[str]) -> str:
    return shlex.join(["kubectl", *words])


def _json(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _in(ns: str) -> list[str]:
    return ["-n", ns] if ns else []


def _piped(words: Iterable[str], body: Any) -> str:
    return f"printf '%s\\n' {shlex.quote(_json(body))} | {_q(words)}"


def _script(step: str, case: _Case, r: Obj) -> list[str]:
    """The commands of one step. Each one that changes a pod names its uid, so that another of that name is not hit."""
    if case.ended and step in {"cut", "keep", "end", "restore"}:
        return []
    ns, pod = case.ns, case.name
    same = [{"op": "test", "path": "/metadata/uid", "value": case.uid}] if case.uid else []
    patch = [*_in(ns), "patch", "pod", pod, "--type=json", "-p"]
    if step == "cut":
        labels = {"op": "add", "path": "/metadata/labels", "value": case.mark}
        notes = impact._meta(case.pod).get("annotations")
        kept = {BEFORE: _json(case.labels)}
        note = (
            {"op": "add", "path": f"/metadata/annotations/{BEFORE.replace('/', '~1')}", "value": kept[BEFORE]}
            if isinstance(notes, dict) and notes
            else {"op": "add", "path": "/metadata/annotations", "value": kept}
        )
        return [
            _piped(["apply", "-f", "-"], r["cut"]["policy"]),
            *(_q([*_in(ns), "patch", "networkpolicy", c["policy"], "--type=json", "-p", _json(c["patch"])])
              for c in r["cut"]["changes"]),
            *([] if case.already else [_q([*patch, _json([*same, note, labels])])]),
            *([_q(["cordon", case.node])] if r["onNode"]["taken"] and case.node else []),
        ]  # fmt: skip
    if step == "rights":
        return [
            _q([*_in(c["namespace"]), "patch", c["resource"], c["name"], "--type=json", "-p", _json(c["patch"])])
            for c in r["rights"]["commands"]
        ]
    if step == "keep":
        return _keep(case)
    if step == "restore":
        return _restore(case, r)
    if step == "account":
        return _again(case) if case.sa is not None else []
    lines = []
    if case.uid:
        gone = {"apiVersion": "v1", "kind": "DeleteOptions", "preconditions": {"uid": case.uid}}
        lines.append(_piped(["delete", "--raw", f"/api/v1/namespaces/{ns}/pods/{pod}", "-f", "-"], gone))
    return lines


def _restore(case: _Case, r: Obj) -> list[str]:
    """Works from what is there: the labels are in the pod's own annotation, and another pod may still be cut off."""
    if not case.already:
        return []
    try:
        labels = json.loads(_strings(_sub(case.pod, "metadata", "annotations")).get(BEFORE, ""))
    except ValueError:
        labels = None
    if not isinstance(labels, dict):
        case.out.unknown.append(f"which labels the pod had: its annotation {BEFORE} is not there or cannot be read")
        return []
    test = [{"op": "test", "path": "/metadata/uid", "value": case.uid}] if case.uid else []
    ops = [*test, {"op": "replace", "path": "/metadata/labels", "value": labels},
           {"op": "remove", "path": f"/metadata/annotations/{BEFORE.replace('/', '~1')}"}]  # fmt: skip
    out = [_q([*_in(case.ns), "patch", "pod", case.name, "--type=json", "-p", _json(ops)])]
    others = [p for p in case.pods if p is not case.pod and MARK in _strings(impact._meta(p).get("labels"))]
    if not others:
        out += [_q([*_in(case.ns), "patch", "networkpolicy", c["policy"], "--type=json", "-p", _json(c["patch"])])
                for c in case.excepted]  # fmt: skip
        out.append(_q([*_in(case.ns), "delete", "networkpolicy", POLICY, "--ignore-not-found"]))
    if r["onNode"]["taken"] and case.node:
        out.append(_q(["uncordon", case.node]))
    return out


def _keep(case: _Case) -> list[str]:
    """What goes with the pod, into a folder of its own, with a checksum of each file. It only reads the cluster."""
    ns, pod = case.ns, case.name
    folder = shlex.quote(f"evidence-{ns}-{pod}-{case.mark[MARK]}")
    lines = ["umask 077", f"mkdir {folder}", f"cd {folder}"]

    def save(words: list[str], to: str, may_fail: bool = False) -> None:
        lines.append(f"{_q([*_in(ns), *words])} > {shlex.quote(to)}{' || :' if may_fail else ''}")

    lines.append("date -u > collected-at.txt")
    save(["get", "pod", pod, "-o", "yaml"], "pod.yaml")
    save(["get", "events", f"--field-selector=involvedObject.name={pod}", "-o", "yaml"], "events.yaml", True)
    for key in ("initContainers", "containers", "ephemeralContainers"):
        for c in case.spec.get(key) or []:
            if isinstance(c, dict) and (n := str(c.get("name") or "")):
                save(["logs", pod, "-c", n, "--timestamps"], f"log-{n}.txt", True)
                save(["logs", pod, "-c", n, "--timestamps", "--previous"], f"log-{n}-previous.txt", True)
    lines.append("if command -v sha256sum >/dev/null; then sha256sum ./* > ../SHA256SUMS; else shasum -a 256 ./* > "
                 "../SHA256SUMS; fi")  # fmt: skip
    lines.append("mv ../SHA256SUMS SHA256SUMS")
    return lines


def _again(case: _Case) -> list[str]:
    """The account made again under its name: a token names the uid of the account it was made for."""
    sa = case.sa or {}
    meta = impact._meta(sa)
    kept: Obj = {k: meta[k] for k in _KEPT if meta.get(k)}
    body: Obj = {"apiVersion": "v1", "kind": "ServiceAccount",
                 "metadata": {"name": case.account.name, "namespace": case.ns, **kept}}  # fmt: skip
    body |= {k: sa[k] for k in ("imagePullSecrets", "automountServiceAccountToken") if k in sa}
    out = [_q([*_in(case.ns), "delete", "serviceaccount", case.account.name])]
    # The controller makes `default` again by itself, and may be first.
    verb = "apply" if case.account.name == "default" else "create"
    return [*out, _piped([verb, "-f", "-"], body)]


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
    head = ["#!/bin/sh", f"# Made by kube-noob respond, step: {step}. Read it, then run it.", f"# {_WHAT[step]}",
            "set -eu"]  # fmt: skip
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
    part("Secrets to change, the surest first", (f"{x['secret']}: {x['why']}" for x in r["rotate"]))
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
    return "\n".join(lines)


__all__ = ["STEPS", "RespondError", "exit_code", "respond", "script", "text"]
