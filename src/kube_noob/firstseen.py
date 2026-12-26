"""``kube-noob posture first-seen``: what an account did that it never did before (G680).

A stolen token is let in: its rights are its rights. What gives a thief away is that the account does something it has
never done, and most accounts of a cluster do the same few things every day. This reads an audit log of the past, keeps
what each account did, and says what in a newer log is not among it:

- **A deed** is a verb and a kind of object, and where: reading the Secrets of its own namespace is another deed than
  reading those of every namespace, and one Secret by name another than all of them.
- **Only deeds an attacker has a use for are findings**: a command in a container, a token for another account, a
  Secret, a grant, a guard taken away. The table is ``_weigh``. Whatever else is new is named and not judged.
- **What did not succeed** is not done. It is told a step lower, and as new again when it succeeds.
- **Nothing is learned in silence.** What is too little for a finding is told once and kept apart: it is not told again,
  and it does not make the account one that does such things everywhere.
- The account is the one that logged in. One that acts as somebody else is kept apart for each of those.
- **An open finding stays open.** It is saved beside the past and told every time until somebody accepts it.

What the past holds is taken for usual: somebody who was there already is not found. It reads files only.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from kube_noob import accounts, sanitize
from kube_noob.containment import runtime
from kube_noob.errors import ConfigError

Obj = dict[str, Any]
#: A verb, a kind of object with its API group, and a subresource; for a path that is no object, the verb and the path
Deed = tuple[str, str, str]
#: A namespace, and a name where that is told apart. The namespace is "" for a kind that is in none, and
#: ``EVERYWHERE`` for a request that is about all of them.
Place = tuple[str, str]
#: What becomes usual when a finding is accepted: ("deed", …, how it ended), ("as", who, how it ended), ("with",
#: program) or ("in", group)
Key = tuple[str, ...]
EVERYWHERE = "*"
_HEAD = "kube-noob first-seen"
_ACCOUNT, _NODE, _JOINS = "system:serviceaccount:", "system:node:", "system:bootstrap:"
#: So many names of one namespace, or programs of one account, are kept.
MANY = 50
#: In so many namespaces, or to so many objects that are in none, and the account does it wherever it is asked to.
ANYWHERE = 5
#: Somebody who acts as so many others stands before the API server for all of them.
PROXY = 20
#: So many different things that an account never did and may not do, and it is trying what it can.
TRYING = 5
DONE, FAILED, REFUSED = "done", "failed", "refused"
#: Three digits or more are a number that somebody counts up: pr-1234, and the 1234 is not what is new about it.
_COUNTED = re.compile(r"\d{3,}")
_READ, _READ_ALL, _CONNECT, _TRIED = "read", "read all", "connect", "try"
_CONNECTS = frozenset({"exec", "attach", "portforward", "proxy", "console", "vnc"})
#: Programs that a person types into. The token of an application in one of them has left its application.
_BY_HAND = re.compile(r"(?i)(kubectl|oc)[-_.]?v?[\d.]*(exe)?|curl|wget|python-requests|k9s|helm|httpie|lens|busybox")
_SHOWN = 20
#: In so many lines of any cluster somebody reads something.
_ENOUGH = 100
_WEEK = timedelta(days=6, hours=12)
_ORDER = ("high", "medium", "low")

_RBAC = "rbac.authorization.k8s.io"
_GRANTS = {_RBAC, "authorization.openshift.io", "user.openshift.io", "oauth.openshift.io", "security.openshift.io",
           "management.cattle.io", "iam.cnrm.cloud.google.com", "iam.services.k8s.aws"}  # fmt: skip
#: API groups of which any change can take a guard away or make a hole for everybody
_GUARDS = ("admissionregistration.k8s.io", "apiregistration.k8s.io", "apiextensions.k8s.io", "kyverno.io",
           "gatekeeper.sh", "kubewarden.io", "stackrox.io", "falco.org", "machineconfiguration.openshift.io",
           "config.openshift.io", "operator.openshift.io", "logging.openshift.io",
           "observability.openshift.io", "neuvector.com", "aquasecurity.github.io")  # fmt: skip
_TRACING = ("tracingpolicies.cilium.io", "tracingpoliciesnamespaced.cilium.io")
_NETWORK = re.compile(
    r"\w*(networkpolic|authorizationpolic|egressfirewall|networkset|peerauthentication|localredirectpolic)\w*\."
)
#: API groups whose controllers run or grant what an object tells them to, with their own rights
_DELEGATES = ("operators.coreos.com", "argoproj.io", "toolkit.fluxcd.io", "tekton.dev", "helm.cattle.io",
              "external-secrets.io", "cert-manager.io", "crossplane.io", "cluster.x-k8s.io", "apps.openshift.io",
              "build.openshift.io", "kubevirt.io", "karpenter.sh", "serving.knative.dev", "kubeflow.org", "ray.io",
              "secrets-store.csi.x-k8s.io", "bitnami.com", "kruise.io", "keda.sh", "machine.openshift.io",
              "sparkoperator.k8s.io", "olm.operatorframework.io", "velero.io")  # fmt: skip
#: Copies of what is stored
_COPIES = ("snapshot.storage.k8s.io", "velero.io")
_WORKLOADS = {"daemonsets.apps", "deployments.apps", "statefulsets.apps", "replicasets.apps", "jobs.batch",
              "cronjobs.batch", "replicationcontrollers", "controllerrevisions.apps"}  # fmt: skip
_WAYS_IN = {"ingresses.networking.k8s.io", "routes.route.openshift.io", "httproutes.gateway.networking.k8s.io",
            "gateways.gateway.networking.k8s.io", "tcproutes.gateway.networking.k8s.io",
            "tlsroutes.gateway.networking.k8s.io", "grpcroutes.gateway.networking.k8s.io",
            "virtualservices.networking.istio.io", "gateways.networking.istio.io",
            "ingressroutes.traefik.io", "ingressroutes.traefik.containo.us", "ingressroutetcps.traefik.io",
            "httpproxies.projectcontour.io", "services"}  # fmt: skip
#: Where guards run by their own instructions. Another place is another namespace here, and no guard.
_GUARDED = {"falco", "kyverno", "gatekeeper-system", "stackrox", "rhacs-operator", "kubewarden", "neuvector",
            "tetragon", "trivy-system", "calico-system", "calico-apiserver", "tigera-operator", "cosign-system",
            "sysdig-agent", "twistlock", "aqua", "wiz", "qualys", "istio-system", "cert-manager",
            "argocd", "flux-system"}  # fmt: skip
#: What the parts of Kubernetes are there to do, in whatever namespace: verbs, and kinds. None: any.
Duty = tuple[set[str] | None, set[str] | None]
_REMOVE = {"delete", "deletecollection"}
_CHANGE = {"create", "delete", "patch", "update"}
_PODS: list[Duty] = [({"create", "delete", "patch"}, {"pods"}), ({"create", "patch", "update", "delete"},
                                                               {"controllerrevisions.apps"})]  # fmt: skip
#: The accounts of kube-system that kube-controller-manager uses for its controllers
_DUTIES: dict[str, list[Duty]] = {
    "daemon-set-controller": _PODS, "replicaset-controller": _PODS, "statefulset-controller": [
        *_PODS, ({"create", "update", "delete"}, {"persistentvolumeclaims"})], "job-controller": _PODS,
    "replication-controller": _PODS, "deployment-controller": [(_CHANGE, {"replicasets.apps"})],
    "cronjob-controller": [(_CHANGE, {"jobs.batch"})], "ttl-after-finished-controller": [({"delete"}, {"jobs.batch"})],
    "pod-garbage-collector": [(_REMOVE, {"pods"})], "namespace-controller": [(_REMOVE | {_READ_ALL}, None)],
    "generic-garbage-collector": [(_REMOVE | {"patch"}, None)],
    "clusterrole-aggregation-controller": [({"patch", "update"}, {f"clusterroles.{_RBAC}"})],
    "horizontal-pod-autoscaler": [({"patch", "update"}, {"deployments.apps", "statefulsets.apps", "replicasets.apps",
                                                         "replicationcontrollers"})],
    "endpointslice-controller": [(_CHANGE, {"endpointslices.discovery.k8s.io"})],
    "endpointslicemirroring-controller": [(_CHANGE, {"endpointslices.discovery.k8s.io"})],
    "endpoint-controller": [(_CHANGE, {"endpoints"})],
    "node-controller": [({"patch", "update", "delete"}, {"nodes", "pods"})],
    "taint-eviction-controller": [({"delete"}, {"pods"})], "ttl-controller": [({"patch", "update"}, {"nodes"})],
    "attachdetach-controller": [({"patch", "update"}, {"nodes"})],
    "persistent-volume-binder": [(_CHANGE, {"persistentvolumes", "persistentvolumeclaims", "pods"})],
    "expand-controller": [({"patch", "update"}, {"persistentvolumes", "persistentvolumeclaims"})],
    "pv-protection-controller": [({"patch", "update"}, {"persistentvolumes"})],
    "pvc-protection-controller": [({"patch", "update"}, {"persistentvolumeclaims"})],
    "ephemeral-volume-controller": [({"create"}, {"persistentvolumeclaims"})],
    "root-ca-cert-publisher": [({"create", "update"}, {"configmaps"})],
    "service-account-controller": [({"create"}, {"serviceaccounts"})],
    "service-controller": [({"patch", "update"}, {"services"})], "route-controller": [({"patch"}, {"nodes"})],
    "legacy-service-account-token-cleaner": [({"patch", "update", "delete"}, {"secrets"})],
    "bootstrap-signer": [({_READ, _READ_ALL, "update", "patch"}, {"secrets", "configmaps"})],
    "token-cleaner": [({_READ, _READ_ALL, "delete"}, {"secrets"})],
    "certificate-controller": [(_CHANGE, {"certificatesigningrequests.certificates.k8s.io"})],
}  # fmt: skip
_PARTS: dict[str, list[Duty]] = {
    "system:apiserver": [(None, None)], "system:kube-scheduler": [({"create", "delete"}, {"pods"})],
    "system:kube-controller-manager": [(None, {"secrets", "serviceaccounts"})],
    # What the Node authorizer lets a kubelet do. It never lets one read all Secrets.
    f"{_NODE}*": [({_READ}, {"secrets"}), ({"create"}, {"serviceaccounts"}), (
        {"create", "delete", "patch", "update"}, {"nodes", "pods"}), (
        {"create"}, {"certificatesigningrequests.certificates.k8s.io"})],
}  # fmt: skip


def _is_system(ns: str) -> bool:
    return ns in ("kube-system", EVERYWHERE) or ns.startswith("openshift-")


def _special(ns: str) -> bool:
    """Where the cluster itself or a guard runs. That an account does something elsewhere says nothing about here."""
    return _is_system(ns) or ns in _GUARDED


def _weigh(deed: Deed, ns: str) -> tuple[str, str] | None:
    """How much a deed is worth to an attacker and for what, or None where it is not in the table."""
    act, kind, sub = deed
    resource, _, group = kind.partition(".")
    if act == _TRIED or kind.startswith("/"):
        return None
    if act == _CONNECT:
        if group.endswith("kubevirt.io"):
            return "high", "takes over the console of a virtual machine"
        return {
            "pods/exec": ("high", "runs a command in a container"),
            "pods/attach": ("high", "takes over the terminal of a container"),
            "nodes/proxy": ("high", "reaches a kubelet, which runs commands in every pod of its node"),
            "pods/portforward": ("medium", "opens a way to a port of a pod"),
            "pods/proxy": ("medium", "opens a way to a port of a pod"),
            "services/proxy": ("medium", "opens a way to a service"),
        }.get(f"{kind}/{sub}")
    if kind == "secrets":
        if act == _READ_ALL:
            return ("high", "gets every Secret there")
        return ("medium", "gets what is in a Secret") if act == _READ else ("medium", "can plant or change a login")
    if (kind, sub) == ("pods", "log"):
        return "low", "reads what a program wrote"
    if resource == "selfsubjectrulesreviews":
        return "medium", "asks for the list of its own rights, as somebody who does not know them"
    if act in (_READ, _READ_ALL) or resource.endswith("reviews"):
        return None
    if sub == "ephemeralcontainers":
        return "high", "puts a container into a running pod"
    if (kind, sub) == ("serviceaccounts", "token"):
        return "high", "makes a login for another account"
    if group == "certificates.k8s.io" and sub != "status":
        return ("high", "approves a login") if sub == "approval" else ("medium", "asks for a login that lasts")
    removes = act in _REMOVE
    if kind in _WORKLOADS and sub in ("", "scale"):
        if _special(ns):
            return "high", "can take a guard or a part of the cluster away, or run something in its place"
        if sub:
            return None
        if removes:
            return "medium", "takes a workload away"
    if (kind, sub) == ("pods", "binding") or kind == "bindings":
        return "medium", "puts a pod on a node of its choice"
    if sub in ("status", "scale", "finalizers", "finalize", "eviction", "resize"):
        return None
    if group in _GRANTS:
        return "high", "changes who may do what"
    if group.endswith(_GUARDS) or kind in _TRACING:
        return "high", "changes what guards the cluster or how it is set up"
    if _NETWORK.match(kind):
        return "medium", "changes which connections are let through"
    if resource == "events" and removes:
        return "high", "removes traces"
    if group.endswith(_COPIES):
        return "medium", "removes a copy" if removes else "copies or brings back what is stored"
    if act == "deletecollection" or (removes and kind in {"namespaces", "persistentvolumeclaims", "persistentvolumes"}):
        return "medium", "removes what may not come back"
    if group.endswith(_DELEGATES):
        return None if removes else ("medium", "has a controller run or grant something with its own rights")
    if kind == "configmaps" and _special(ns):
        return "high", "changes the settings of a guard or a part of the cluster"
    if kind == "services" and _special(ns):
        return "medium", "can cut off or answer for a guard or a part of the cluster"
    if kind == "pods" and not removes:
        return "medium", "runs a program of its choice"
    if kind in _WORKLOADS:
        return ("high", "runs a program on every node") if kind == "daemonsets.apps" else (
            "medium", "runs a program of its choice")  # fmt: skip
    if removes:
        return None
    if kind in ("namespaces", "projects.project.openshift.io"):
        return "medium", "can change what Pod Security asks for there"
    if kind == "serviceaccounts":
        return "medium", "makes an account, or gives one a role of the cloud or a login of a registry"
    if kind in ("endpoints", "endpointslices.discovery.k8s.io"):
        return "medium", "can send the traffic of a service elsewhere"
    if kind in _WAYS_IN:
        return "medium", "opens a way in from outside"
    if kind in ("nodes", "persistentvolumes"):
        return "medium", "changes a node or a disk that every namespace shares"
    return None


def _on_duty(who: str, deed: Deed) -> bool:
    """Whether a part of Kubernetes does what it is there for."""
    if deed[0] == _CONNECT or deed[2] == "ephemeralcontainers":
        return False  # nothing in Kubernetes does this by itself
    return any(
        (acts is None or deed[0] in acts) and (kinds is None or deed[1] in kinds) for acts, kinds in _duties(who)
    )


def _duties(who: str) -> list[Duty]:
    """What an account is there for, where it is a part of Kubernetes."""
    if who.startswith(f"{_ACCOUNT}kube-system:"):
        return _DUTIES.get(who.removeprefix(f"{_ACCOUNT}kube-system:"), [])
    return _PARTS.get(who, [])


def _shape(name: str) -> str:
    return _COUNTED.sub("#", name)


def _login(e: runtime.Event) -> str:
    who = e.authenticated or e.user
    for all_of in (_NODE, _JOINS):
        if who.startswith(all_of):
            return f"{all_of}*"  # one node does what all do, and a token to join with is made anew each time
    return _shape(who) if who.startswith(_ACCOUNT) else who or "nobody"


def _acts(item: Obj) -> str:
    """Whom a request acts as: a name, its groups, and what a token of OpenShift is limited to."""
    acted = item.get("impersonatedUser")
    if not isinstance(acted, dict):
        return ""
    groups, extra = acted.get("groups"), acted.get("extra")
    held = sorted(str(g) for g in groups if g != "system:authenticated") if isinstance(groups, list) else []
    scopes = sorted(f"{k}={v}" for k, v in extra.items() if "scopes" in str(k)) if isinstance(extra, dict) else []
    return (f"{acted.get('username')}" + (f" in {', '.join(held)}" if held else "")
            + (f" with {', '.join(scopes)}" if scopes else ""))  # fmt: skip


#: What the API server answers itself. Any other path is one that somebody tried.
_PATHS = {"api", "apis", "healthz", "livez", "readyz", "metrics", "version", "openapi", "openid", ".well-known", "logs",
          "debug", "configz", "statusz", "flagz"}  # fmt: skip


def _deed(e: runtime.Event) -> tuple[Deed, Place]:
    """What a request does, and where."""
    if not e.resource:
        first = e.uri.partition("?")[0].strip("/").partition("/")[0]
        return (e.verb, f"/{first}" if first in _PATHS else "/other", ""), ("", "")
    kind = f"{e.resource}.{e.group}" if e.group else e.resource
    ns = _shape(e.ns)
    own = e.authenticated.split(":")
    if e.authenticated.startswith(_ACCOUNT) and ns != e.ns != own[2] and ns == _shape(own[2]):
        ns = e.ns  # the numbered namespace of somebody else
    if e.sub in _CONNECTS:
        act = _CONNECT
    elif e.verb in ("get", "list", "watch"):
        act = _READ if e.verb == "get" or e.name else _READ_ALL
        if act == _READ and kind == "secrets":
            return ((_READ, kind, e.sub), (ns, _shape(e.name))) if ns else ((_READ_ALL, kind, e.sub), (EVERYWHERE, ""))
        if act == _READ_ALL and not ns:
            ns = EVERYWHERE
    else:
        # Only these ask the query whether it is a trial. A deletion can ask its body, and a token is made all the same.
        tried = e.dry_run and not e.sub and e.verb in ("create", "update", "patch")
        act = _TRIED if tried else e.verb
        if e.verb == "deletecollection" and not ns:
            ns = EVERYWHERE
    return (act, kind, e.sub), (ns, "" if ns else _shape(e.name))


def _end(deed: Deed, e: runtime.Event) -> str:
    """How a request ended. What goes through a proxy is answered by what is behind it."""
    if e.decision == "forbid" or e.code in (401, 403):
        return REFUSED
    if e.code is None or e.code < 400 or (deed[0] == _CONNECT and deed[2] == "proxy"):
        return DONE
    return FAILED


def _begun(item: Obj) -> bool:
    """A line that was written before the answer was known. Another one follows."""
    return item.get("stage") == "RequestReceived"


#: A deed -> its namespaces -> the names in each
Held = dict[Deed, dict[str, set[str]]]


@dataclass
class _Known:
    """What one account did."""

    lines: int = 0
    first: str = ""
    last: str = ""
    done: Held = field(default_factory=dict)
    failed: Held = field(default_factory=dict)
    programs: set[str] = field(default_factory=set)
    acted: set[str] = field(default_factory=set)
    groups: set[str] = field(default_factory=set)
    #: What was too little for a finding when it was new, and was told once
    told: set[Key] = field(default_factory=set)

    def seen(self, when: datetime | None) -> None:
        self.lines += 1
        if when is not None:
            at = when.isoformat()
            self.first = min(self.first or at, at)
            self.last = max(self.last, at)

    @staticmethod
    def _in(held: Held, deed: Deed, place: Place) -> bool:
        ns, name = place
        where = held.get(deed)
        if where is not None:
            names = where.get(ns)
            if EVERYWHERE in where or (names is not None and (name in names or (ns and len(names) > MANY))):
                return True
        if deed == (_READ, "secrets", ""):  # who reads all of them there has read this one
            every = held.get((_READ_ALL, "secrets", ""), {})
            return EVERYWHERE in every or ns in every
        return False

    def has(self, deed: Deed, place: Place, end: str) -> bool:
        if self._in(self.done, deed, place) or ("deed", *deed, *place, DONE) in self.told:
            return True
        return end != DONE and (
            self._in(self.failed, deed, place)
            or any(("deed", *deed, *place, x) in self.told for x in (FAILED, REFUSED))
        )

    def anywhere(self, deed: Deed, ns: str) -> bool:
        """Whether it does this in so many places that one more is no news."""
        where = self.done.get(deed, {})
        if not ns:
            return len(where.get("", ())) >= ANYWHERE
        return len(where) >= ANYWHERE and sum(not _special(w) for w in where) >= ANYWHERE

    def add(self, deed: Deed, place: Place, end: str) -> None:
        names = (self.done if end == DONE else self.failed).setdefault(deed, {}).setdefault(place[0], set())
        if len(names) <= MANY:
            names.add(place[1])

    def keep(self, key: Key) -> None:
        """Take something for usual."""
        kind, *rest = key
        if kind == "deed":
            act, of, sub, ns, name, end = rest
            self.add((act, of, sub), (ns, name), end)
        elif kind == "as":
            if rest[1] == DONE:
                self.acted.add(rest[0])
            else:
                self.told.add(key)
        else:
            {"with": self.programs, "in": self.groups}[kind].add(rest[0])


@dataclass
class _New:
    """One thing that is new: how much it is worth, and what becomes usual with it."""

    level: str
    what: str
    why: str
    first: str = ""
    names: dict[str, None] = field(default_factory=dict)
    keys: set[Key] = field(default_factory=set)
    #: The requests, each of which can have several lines
    audits: set[str] = field(default_factory=set)

    def also(self, o: _New) -> None:
        self.level = min(self.level, o.level, key=_ORDER.index)
        self.first = min((x for x in (self.first, o.first) if x), default="")
        self.names.update(o.names)
        self.keys |= o.keys
        self.audits |= o.audits


#: For each account, its new things by what they are
News = dict[str, dict[str, _New]]


@dataclass
class Past:
    """What a log of the past holds, and what was found since and is still open."""

    accounts: dict[str, _Known] = field(default_factory=dict)
    first: datetime | None = None
    last: datetime | None = None
    lines: int = 0
    unread: int = 0
    #: A read is in it, so reads were written down
    reads: bool = False
    #: Up to when it was taken from a log that nobody judged
    taken: datetime | None = None
    open: News = field(default_factory=dict)

    def of(self, who: str) -> _Known:
        return self.accounts.setdefault(who, _Known())

    def at(self, when: datetime | None) -> None:
        if when is not None:
            self.first = min(self.first or when, when)
            self.last = max(self.last or when, when)


def _program(item: Obj) -> str:
    agent = item.get("userAgent")
    return re.split(r"[/ (]", agent, maxsplit=1)[0][:80] if isinstance(agent, str) else ""


def _groups(item: Obj) -> set[str]:
    """The groups of a login that give it more than any login has."""
    user = item.get("user")
    groups = user.get("groups") if isinstance(user, dict) else None
    usual = ("system:authenticated", "system:unauthenticated", "system:nodes", "system:serviceaccounts",
             "system:bootstrappers")  # fmt: skip
    return {str(g) for g in groups if not str(g).startswith(usual)} if isinstance(groups, list) else set()


def _when(e: runtime.Event, item: Obj) -> datetime | None:
    """When the API server received a request. A watch ends hours after that."""
    return runtime._time(item.get("requestReceivedTimestamp")) or e.when


def _actor(e: runtime.Event, item: Obj) -> tuple[str, str]:
    """Who logged in, and under what name its deeds are kept."""
    who, acts = _login(e), _acts(item)
    return who, f"{who} acting as {acts}" if acts else who


def _note(past: Past, e: runtime.Event, item: Obj) -> None:
    who, actor = _actor(e, item)
    login, known = past.of(who), past.of(actor)
    when = _when(e, item)
    past.at(when)
    past.lines += 1
    login.seen(when)
    if known is not login:
        known.seen(when)
    deed, place = _deed(e)
    end = _end(deed, e)
    known.add(deed, place, end)
    if acts := _acts(item):
        login.keep(("as", acts, end))
    login.groups |= _groups(item)
    if len(login.programs) <= MANY:
        login.programs.add(_program(item))


def learn(lines: Iterable[str], until: datetime | None = None, past: Past | None = None) -> Past:
    """What each account did, out of an audit log up to a time, or out of what ``save`` wrote."""
    from kube_noob import limits

    out = past or Past()
    rest = iter(limits.timed_lines(lines, "reading the log of the past"))
    first = next((x for x in rest if x.strip("\ufeff \t\r\n")), "").lstrip("\ufeff")
    if first.startswith('{"' + _HEAD):
        _load(first, rest, out)
        if until is not None and out.last is not None and out.last >= until:
            raise ConfigError("the saved past reaches past the time of --since, and cannot be divided: give the logs")
        return out

    def each(e: runtime.Event, item: Obj) -> None:
        when = _when(e, item)
        if _begun(item) or (until is not None and (when is None or when >= until)):
            return
        _note(out, e, item)

    def whole() -> Iterator[str]:
        yield first
        for line in rest:
            if line.startswith('{"' + _HEAD):
                raise ConfigError("a saved past stands in the middle of a log: give each as a file of its own")
            yield line

    out.unread += accounts.read_log(whole(), each).unread
    out.reads = out.reads or _reads(out)
    out.taken = max((x for x in (out.taken, out.last) if x), default=None)
    return out


def _reads(past: Past) -> bool:
    """Whether reads were written down. A log without those has them of nobody."""
    return any(d[0] in (_READ, _READ_ALL) for k in past.accounts.values() for d in (*k.done, *k.failed))


# ------------------------------------------------------------------------------------------------- keeping it


def save(past: Past) -> str:
    """One line for all of it and one for each account. It holds names of accounts, namespaces and objects."""

    def rows(held: Held) -> list[Any]:
        return [[*d, {ns: sorted(names) for ns, names in sorted(where.items())}] for d, where in sorted(held.items())]

    head = {_HEAD: 1, "first": past.first and past.first.isoformat(), "last": past.last and past.last.isoformat(),
            "lines": past.lines, "unread": past.unread, "reads": past.reads,
            "taken": past.taken and past.taken.isoformat()}  # fmt: skip
    out = [json.dumps(head)]
    for who, k in sorted(past.accounts.items()):
        out.append(json.dumps({
            "account": who, "lines": k.lines, "first": k.first, "last": k.last, "done": rows(k.done),
            "failed": rows(k.failed), "programs": sorted(k.programs), "acted": sorted(k.acted),
            "groups": sorted(k.groups), "told": sorted(k.told)}))  # fmt: skip
    for who, held in sorted(past.open.items()):
        for name, n in sorted(held.items()):
            out.append(json.dumps({
                "open": who, "thing": name, "level": n.level, "what": n.what, "why": n.why, "first": n.first,
                "names": list(n.names), "keys": sorted(n.keys), "audits": sorted(n.audits)}))  # fmt: skip
    return "\n".join(out) + "\n"


def _load(first: str, rest: Iterable[str], out: Past) -> None:
    def deeds(rows: Any, held: Held) -> None:
        for act, kind, sub, where in rows:
            into = held.setdefault((str(act), str(kind), str(sub)), {})
            for ns, names in where.items():
                into.setdefault(str(ns), set()).update(str(n) for n in names)

    try:
        head = sanitize.loads_bounded(first)
        if head[_HEAD] != 1:
            raise ValueError("it is of another version")
        for at in (head["first"], head["last"]):
            out.at(runtime._time(at))
        out.lines += int(head["lines"])
        out.unread += int(head["unread"])
        out.reads = out.reads or head["reads"] is True
        out.taken = max((x for x in (out.taken, runtime._time(head["taken"])) if x), default=None)
        for line in rest:
            if not line.strip():
                continue
            o = sanitize.loads_bounded(line)
            if "open" in o:
                if o["level"] not in _ORDER:
                    raise ValueError("a finding that is none")
                one = _New(o["level"], str(o["what"]), str(o["why"]), str(o["first"]),
                           dict.fromkeys(map(str, o["names"])),
                           _keys(o["keys"]), {str(x) for x in o["audits"]})  # fmt: skip
                _found(out.open, str(o["open"]), str(o["thing"]), one)
                continue
            k = _Known(int(o["lines"]), str(o["first"]), str(o["last"]), programs={str(x) for x in o["programs"]},
                       acted={str(x) for x in o["acted"]}, groups={str(x) for x in o["groups"]},
                       told=_keys(o["told"]))  # fmt: skip
            deeds(o["done"], k.done)
            deeds(o["failed"], k.failed)
            _into(out.of(str(o["account"])), k)
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as exc:
        raise ConfigError(f"what was saved of the past cannot be read ({type(exc).__name__}): make it again") from exc


_PARTS_OF = {"deed": 7, "as": 3, "with": 2, "in": 2}


def _keys(rows: Any) -> set[Key]:
    if any(len(k) != _PARTS_OF[k[0]] for k in rows):
        raise ValueError("a key of another length")
    return {tuple(map(str, k)) for k in rows}


def _into(known: _Known, more: _Known) -> None:
    known.lines += more.lines
    known.first = min((x for x in (known.first, more.first) if x), default="")
    known.last = max(known.last, more.last)
    for held, his in ((known.done, more.done), (known.failed, more.failed)):
        for deed, where in his.items():
            for ns, names in where.items():
                held.setdefault(deed, {}).setdefault(ns, set()).update(names)
    known.programs |= more.programs
    known.acted |= more.acted
    known.groups |= more.groups
    known.told |= more.told


def _found(news: News, who: str, thing: str, one: _New) -> None:
    held = news.setdefault(who, {})
    if thing in held:
        held[thing].also(one)
    else:
        held[thing] = one


def may_write(path: Path) -> None:
    """Refuse a place that the past cannot be saved to, before anything is read."""
    if path.is_symlink():
        raise ConfigError(f"{path} is a symbolic link: give the file that it stands for")
    if not path.parent.is_dir():
        raise ConfigError(f"there is no directory {path.parent}")
    if path.exists():
        ours = False
        if path.is_file():
            with path.open(encoding="utf-8", errors="replace") as f:
                ours = f.read(len(_HEAD) + 2) == '{"' + _HEAD
        if not ours:
            raise ConfigError(f"{path} is there already, and is no past that this saved: give another name")


def write(path: Path, past: Past) -> None:
    from kube_noob import receipt

    may_write(path)
    receipt.write_text(path, save(past))


# ------------------------------------------------------------------------------------------------- the answer

_LIMITS = [
    "What the past holds is taken for usual. Somebody who used an account before the past ends is not found in it.",
    "It judges what is in its own table of what an attacker has a use for. Anything else that is new is named and not "
    "judged, a kind of your own operators among it.",
    "What is of little weight, such as something that was refused, one more Secret of a namespace that the account "
    "reads, or one more user behind a console that acts for many, is told once and makes no finding.",
    "It sees only what the audit policy wrote: a request that the policy does not log at all is not in the log, and "
    "nothing in the log says so.",
    "A thief who does only what the account does every day does nothing new. `posture tokens` goes by where a token is "
    "used from.",
    f"An account that did a thing in {ANYWHERE} namespaces of the past, or to {ANYWHERE} objects that are in none, is "
    "taken to do it to any, but not where the cluster itself or a guard runs. What the parts of Kubernetes are there "
    "for is no finding: whoever has the login of one can hide in it.",
    "All nodes are one account here, and all tokens to join a node with. In names of accounts of the cluster, of "
    "namespaces and of objects, a number of three digits or more is not told from another one.",
]


def _said(deed: Deed, place: Place) -> str:
    act, kind, sub = deed
    of = f"{kind}/{sub}" if sub else kind
    if kind.startswith("/"):
        return f"{act} {of}"
    ns = {"": "", EVERYWHERE: " of every namespace"}.get(place[0], f" in {place[0]}")
    if place[0] == EVERYWHERE and kind not in _IN_ONE:
        ns = ""  # it may be a kind that is in none
    return f"{ {_READ: 'reads', _READ_ALL: 'reads all', _CONNECT: 'opens'}.get(act, act) } {of}{ns}"


#: Kinds that are in a namespace, as far as anything here is said of all of them
_IN_ONE = _WORKLOADS | {"secrets", "pods", "configmaps", "services", "events", "serviceaccounts", "endpoints",
                        "persistentvolumeclaims", "events.events.k8s.io"}  # fmt: skip


def _digest(*parts: Any) -> str:
    return hashlib.sha256(json.dumps(parts).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _down(level: str, steps: int) -> str:
    """So many steps lower, or "" for what is not worth a word."""
    at = _ORDER.index(level) + steps
    return _ORDER[at] if at < len(_ORDER) else ""


@dataclass
class _Judged:
    past: Past
    after: datetime | None = None
    #: What is new, for each account; what is close to what it does; and what the table does not know
    new: News = field(default_factory=dict)
    near: News = field(default_factory=dict)
    other: dict[str, set[str]] = field(default_factory=dict)
    #: The log without what is new in it
    now: Past = field(default_factory=Past)
    #: Reads that cannot be judged, and requests of which the answer is not in the log
    unjudged: dict[tuple[str, Key], str] = field(default_factory=dict)
    waiting: dict[tuple[str, str], str] = field(default_factory=dict)
    answered: set[tuple[str, str]] = field(default_factory=set)
    #: What somebody may not do and the table does not judge
    barred: dict[str, set[str]] = field(default_factory=dict)
    reads: bool = False
    #: Lines from the time that was taken for usual
    inside: int = 0

    def event(self, e: runtime.Event, item: Obj) -> None:
        when = _when(e, item)
        if self.after is not None and when is not None and when < self.after:
            return
        who, actor = _actor(e, item)
        deed, place = _deed(e)
        weighty = _weigh(deed, place[0]) is not None
        if _begun(item):
            if weighty and self._weight(actor, deed, place, DONE)[0] in ("high", "medium"):
                self.waiting[e.request] = f"{actor}: {_said(deed, place)}"
            return
        if weighty:
            self.answered.add(e.request)
        self.now.at(when)
        self.now.lines += 1
        self.inside += self.past.taken is not None and e.when is not None and e.when <= self.past.taken
        self.now.of(who).seen(when)
        if actor != who:
            self.now.of(actor).seen(when)
        self._login(who, e, item, when, _end(deed, e))
        self._deed(actor, e, when, deed, place)

    def _tell(self, who: str, thing: str, key: Key, level: str, what: str, why: str, e: runtime.Event,
              when: datetime | None, name: str = "") -> None:  # fmt: skip
        into = self.new if level in ("high", "medium") else self.near
        if into is self.near:
            self.now.of(who).told.add(key)
        one = _New(
            level, what, why, when.isoformat() if when else "", {name: None} if name else {}, {key}, {e.request[0]}
        )
        _found(into, who, thing, one)

    def _login(self, who: str, e: runtime.Event, item: Obj, when: datetime | None, end: str) -> None:
        """Whom it acts as, with what program it comes and in what groups."""
        known, own = self.past.accounts.get(who) or _Known(), self.now.of(who)
        if acts := _acts(item):
            tried = any(("as", acts, x) in known.told for x in (FAILED, REFUSED))
            if acts in known.acted or ("as", acts, DONE) in known.told or (end != DONE and tried):
                own.keep(("as", acts, end))
            else:
                level = "high" if _strong(acts) else "low" if len(known.acted) >= PROXY else "medium"
                why = "takes the rights of another account"
                if end != DONE:
                    level, why = _down(level, 1) or "low", f"{why}: did not succeed"
                elif tried:
                    why += ": it never succeeded until now"
                self._tell(who, f"as {acts} {end}", ("as", acts, end), level, f"acts as {acts}", why, e, when)
        program = _program(item)
        machine = who.startswith((_ACCOUNT, _NODE))
        if machine and _BY_HAND.fullmatch(program) and program not in known.programs:
            self._tell(who, f"with {program}", ("with", program), "medium", f"comes with {program}",
                       "the login of an application or a node in a tool for people", e, when)  # fmt: skip
        elif len(own.programs) <= MANY:
            own.programs.add(program)
        for group in _groups(item):
            high = _strong(group)
            if group in known.groups or who in _PARTS or not (high or known.lines):
                own.groups.add(group)
            else:
                self._tell(who, f"in {group}", ("in", group), "high" if high else "medium",
                           f"logs in as a member of {group}", "has the rights of that group", e, when)  # fmt: skip

    def _weight(self, who: str, deed: Deed, place: Place, end: str, code: int = 0) -> tuple[str, str]:
        """How much something is worth, "" where nothing, "usual" for what it did before and "other" for what the table
        does not know."""
        known = self.past.accounts.get(who) or _Known()
        if known.has(deed, place, end):
            return "usual", ""
        ns, name = place
        weight = _weigh(deed, ns)
        if weight is None:
            if not who.startswith("system:anonymous") or deed[1].startswith("/") or end != DONE:
                return "other", ""
            weight = "high", "is answered without a login"
        level, why = weight
        steps = 0
        if _on_duty(who, deed):
            steps = 2
        elif deed in known.done:
            if known.anywhere(deed, ns) and not _special(ns):
                steps = 2
            elif name and ns in known.done[deed] and ns and not _special(ns):
                steps = 1  # one more Secret where it reads some
            elif level == "high" and (not _special(ns) or who.startswith((f"{_ACCOUNT}openshift-", _ADDON))):
                steps = 1  # it does this, and not there
        if end == FAILED and code >= 500:
            why = f"{why}: answered with {code}, and may be done all the same"
        elif end != DONE:
            steps, why = steps + 1, f"{why}: did not succeed"
        elif known.has(deed, place, FAILED):
            why += ": it never succeeded until now"
        return _down(level, steps), why

    def _deed(self, who: str, e: runtime.Event, when: datetime | None, deed: Deed, place: Place) -> None:
        end, own = _end(deed, e), self.now.of(who)
        key: Key = ("deed", *deed, *place, end)
        self.reads = self.reads or deed[0] in (_READ, _READ_ALL)
        level, why = self._weight(who, deed, place, end, e.code or 0)
        if level in ("usual", ""):
            known = self.past.accounts.get(who)
            if known and ("deed", *deed, *place, DONE) in known.told and not known._in(known.done, deed, place):
                return  # it was told and is still no reason to take more for usual
            own.add(deed, place, end)
        elif level == "other":
            own.add(deed, place, end)
            self.other.setdefault(who, set()).add(_said(deed, place))
            if end == REFUSED:
                self.barred.setdefault(who, set()).add(_said(deed, place))
        elif deed[0] in (_READ, _READ_ALL) and not self.past.reads:
            self.unjudged[who, key] = f"{who}: {_said(deed, place)}"
        else:
            name = "/".join(x for x in (e.ns, e.name) if x)
            thing = " ".join((*deed, place[0], end))
            self._tell(who, thing, key, level, _said(deed, place), why, e, when, name)


#: Before the name of an account of an add-on
_ADDON = f"{_ACCOUNT}kube-system:"


def _strong(name: str) -> bool:
    """Whether a group, or somebody in it, has rights by itself."""
    return "system:" in name or "cluster-admins" in name


def _trying(j: _Judged) -> None:
    """Somebody who tries many things that are refused is a finding, however little each is, and also over days."""
    for who, held in j.near.items():
        refused = {t: n for t, n in held.items() if t.endswith(f" {REFUSED}")}
        known = j.past.accounts.get(who) or _Known()
        before = {k[:5] for k in known.told if k[-1] == REFUSED}
        many = len(refused) + len(before) + len(j.barred.get(who, ()))
        if refused and many >= TRYING:
            for thing, n in refused.items():
                n.level = "medium"
                n.why += f", one of {many} things that were refused to it for the first time"
                _found(j.new, who, thing, n)
                del held[thing]
                j.now.of(who).told -= n.keys
    for who, things in j.barred.items():
        if len(things) >= TRYING and not any(t.endswith(f" {REFUSED}") for t in j.new.get(who, ())):
            one = _New("medium", f"was refused {len(things)} things that it never asked for before",
                       "tries what it may do", names=dict.fromkeys(sorted(things)))  # fmt: skip
            _found(j.new, who, f"tried {_digest(sorted(things))}", one)


def report(past: Past, lines: Iterable[str], accepted: Iterable[str] = (), after: datetime | None = None
           ) -> tuple[Obj, Past]:  # fmt: skip
    """What is new in a log, and the past together with all of the log, in which what is open stays open."""
    from kube_noob import limits
    from kube_noob.detections import _answer, _count

    j = _Judged(past, after)
    read = accounts.read_log(limits.timed_lines(lines, "looking for what is new in the log"), j.event)
    asked = {str(a) for a in accepted}
    if not past.lines:
        j.new, j.near = {}, {}
    _trying(j)
    fresh = {who: set(held) for who, held in j.new.items()}
    for who, held in past.open.items():
        for thing, n in held.items():
            _found(j.new, who, thing, n)
    findings: list[Obj] = []
    still: News = {}
    for who, held in j.new.items():
        known = past.accounts.get(who)
        things = sorted(held.items(), key=lambda x: (_ORDER.index(x[1].level), x[1].first, x[0]))
        key = f"first={_digest(who, sorted((t, sorted(n.names), sorted(n.keys)) for t, n in held.items()))}"
        since = f"in {_count(known.lines, 'line')} since {known.first[:16]}" if known else "it is not in the past"
        findings.append({
            "id": "first-seen", "severity": things[0][1].level, "objects": [who],
            "title": f"{who}: {_count(len(held), 'thing')} that it never did before ({since})",
            "new": [{"what": n.what, "why": n.why, "severity": n.level, "times": len(n.audits), "first": n.first,
                     "names": list(n.names), "inThisLog": t in fresh.get(who, ()), "auditIDs": sorted(n.audits)[:100]}
                    for t, n in things], "acceptAs": key})  # fmt: skip
        if sanitize.visible(key) in asked:
            for n in held.values():
                for k in n.keys:
                    j.now.of(who).keep(k)
        else:
            still[who] = held
    opened: list[Obj] = []
    if not past.lines:
        opened.append({"what": "the past holds no audit event, so everything in the log would be new"})
    if j.inside and after is None:
        opened.append({"what": f"{_count(j.inside, 'line')} of the log are from the time of the past, and what they "
                       "did was taken for usual: give a past that ends before the log, or divide it with --since",
                       "acceptAs": f"inside-the-past={j.inside}"})  # fmt: skip
    if j.unjudged:
        what = sorted(set(j.unjudged.values()))
        key = f"reads-not-in-the-past={_digest(what)}"
        opened.append({"what": "the past holds no read of anybody, so it did not write them down, and these are not "
                       f"judged: {'; '.join(what[:_SHOWN])}" + (f" and {len(what) - _SHOWN} more, in --format json"
                                                                if len(what) > _SHOWN else ""),
                       "all": what, "acceptAs": key})  # fmt: skip
        if sanitize.visible(key) in asked:  # from here on they are written down
            for who, key_ in j.unjudged:
                j.now.of(who).keep(key_)
    if waiting := {k: v for k, v in j.waiting.items() if k not in j.answered}:
        what = sorted(set(waiting.values()))
        opened.append({"what": f"the log does not hold the answer to {_count(len(waiting), 'request')}: "
                       f"{'; '.join(what[:_SHOWN])}", "all": what,
                       "acceptAs": f"no-answer={_digest(what)}"})  # fmt: skip
    if past.reads and j.now.lines >= _ENOUGH and not j.reads:
        opened.append({"what": "the log holds no read of anybody and the past does, so the log does not write them "
                       "down", "acceptAs": "no-reads"})  # fmt: skip
    if not j.now.lines:
        opened.append({"what": "the log holds no audit event" + (" from that time on" if after else "")})
    if runtime._ADMIN_ONLY in read.notes:
        opened.append({"what": "the log is AKS's kube-audit-admin, which leaves out every get and list: export "
                       "kube-audit", "acceptAs": "kube-audit-admin"})  # fmt: skip
    if "page" in read.notes:
        opened.append({"what": "the log is one page of a longer answer (it carries a next token): the rest is not in "
                       "it", "acceptAs": "one-page"})  # fmt: skip
    if read.unread:
        opened.append({"what": f"{_count(read.unread, 'line')} of the log cannot be read",
                       "acceptAs": f"lines={read.unread}"})  # fmt: skip
    kinds = Counter(what for x in j.other.values() for what in x)
    out = _answer(findings, opened, accepted, {
        "past": {"from": past.first and past.first.isoformat(), "to": past.last and past.last.isoformat(),
                 "events": past.lines, "accounts": len(past.accounts), "unread": past.unread,
                 "short": bool(past.first and past.last and past.last - past.first < _WEEK)},
        "log": {"events": j.now.lines, "accounts": len(j.now.accounts)},
        "near": [{"account": who, "what": n.what, "why": n.why, "names": list(n.names)[:MANY], "times": len(n.audits)}
                 for who, held in sorted(j.near.items()) for _, n in sorted(held.items())],
        "otherNew": {who: sorted(x) for who, x in sorted(j.other.items())},
        "otherKinds": [{"what": w, "accounts": n} for w, n in sorted(kinds.items(), key=lambda x: (-x[1], x[0]))],
        "limits": _LIMITS})  # fmt: skip
    for who, now in j.now.accounts.items():
        _into(past.of(who), now)
    past.lines += j.now.lines
    past.reads = past.reads or _reads(j.now)
    past.at(j.now.first)
    past.at(j.now.last)
    past.open = still
    return out, past


def text(r: Obj) -> str:
    import shlex

    from kube_noob.detections import _count

    def few(names: list[str], n: int) -> str:
        return f" ({', '.join(x[:100] for x in names[:n])}{f' and {len(names) - n} more' if len(names) > n else ''})"

    p, log = r["past"], r["log"]
    lines = [f"kube-noob posture first-seen: {r['verdict']}",
             f"  the past: {_count(p['events'], 'line')} of {_count(p['accounts'], 'account')}"
             + (f", {p['from'][:16]} to {p['to'][:16]}" if p["from"] else "")
             + (": less than a week, so what is done once a week looks new" if p["short"] else ""),
             f"  the log: {_count(log['events'], 'line')} of {_count(log['accounts'], 'account')}"]  # fmt: skip
    if p["unread"]:
        lines.append(f"  {_count(p['unread'], 'line')} of the past could not be read, and what they hold looks new")
    for f in r["findings"]:
        lines.append(f"{'accepted' if f['accepted'] else f['severity'].upper()} {f['title']}")
        for n in f["new"][:_SHOWN]:
            times = f", {n['times']} times" if n["times"] > 1 else ""
            older = "" if n["inThisLog"] else " (open since then)"
            names = few(n["names"], 3) if n["names"] else ""
            lines.append(f"    {n['first'][:19]} {n['what'][:200]}{names}{times}: {n['why']}{older}")
        if len(f["new"]) > _SHOWN:
            lines.append(f"    and {len(f['new']) - _SHOWN} more, in --format json: accepting takes them all")
        if not f["accepted"]:
            lines.append(f"  meant to be so? --accept {shlex.quote(f['acceptAs'])}")
    if near := r["near"]:
        lines.append(f"new, and of too little weight for a finding (told once): {_count(len(near), 'thing')}")
        lines += [f"    {n['account']}: {n['what'][:200]}{few(n['names'], 2) if n['names'] else ''}" for n in near[:10]]
        lines += [f"    and {len(near) - 10} more, in --format json"] if len(near) > 10 else []
    if kinds := r["otherKinds"]:
        lines.append("new as well, and not in the table of what is judged here: " + ", ".join(
            k["what"][:100] + (f" ({k['accounts']} accounts)" if k["accounts"] > 1 else "") for k in kinds[:10])
            + (f" and {len(kinds) - 10} more, in --format json" if len(kinds) > 10 else ""))  # fmt: skip
    if r["notDetermined"]:
        lines.append("not determined:")
    for x in r["notDetermined"]:
        lines.append(f"  - {x['what']}")
        if "acceptAs" in x:
            lines.append(f"    looked into and fine? --accept {shlex.quote(x['acceptAs'])}")
    lines += [f"not determined, accepted: {x['what']}" for x in r["acceptedUndetermined"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])


def exit_code(r: Obj) -> int:
    from kube_noob import detections

    return detections.exit_code(r)
