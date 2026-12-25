"""Which guards were taken down or weakened, by whom, and whether they are back, for ``posture lowered`` (G647).

Somebody deletes a webhook to get a deployment through, sets a policy to report only, or takes the Pod Security label
off a namespace, and means to put it back. An intruder does the same and does not. Every one of these is a request, so
the audit log has it. ``posture guards`` says what is weak now; this says who made it so, from where and when, and what
was let in meanwhile.

- **Each guard is followed as the log changes it.** Its state is what the log last had of the whole object, or an export
  from before the log, with every patch applied to it that can be. A guard is back when it is as it was: made again
  under the same name and empty is not back.
- **What cannot be followed is said.** The log has the content of a change only where the audit policy writes request
  bodies. A change without its content, or one that is seen and not understood, such as another rule of a NetworkPolicy,
  is not determined and is never taken for harmless.
- **Nothing found counts only in a log without gaps.**
"""

from __future__ import annotations

import copy
import datetime as dt
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

from kube_noob.containment import runtime
from kube_noob.errors import KubeNoobError
from kube_noob.sanitize import loads_bounded
from kube_noob.verify import _apply_patch

Obj = dict[str, Any]
Key = tuple[str, str, str, str]  # API group, resource, namespace, name
_ENFORCE = "pod-security.kubernetes.io/enforce"
_VERSION = f"{_ENFORCE}-version"
_LEVELS = {"baseline": 1, "restricted": 2}
_ADMISSION = "admissionregistration.k8s.io"
#: API group -> its resources that guard, or None for every resource of the group. The second value says whether what
#: is created while it is down went past it.
_GUARDS: dict[str, tuple[frozenset[str] | None, bool]] = {
    _ADMISSION: (None, True), "kyverno.io": (frozenset({"clusterpolicies", "policies"}), True),
    "policies.kyverno.io": (None, True), "constraints.gatekeeper.sh": (None, True),
    "templates.gatekeeper.sh": (None, True), "config.gatekeeper.sh": (None, True),
    "networking.k8s.io": (frozenset({"networkpolicies"}), False),
    "policy.networking.k8s.io": (None, False),
    "cilium.io": (frozenset({"ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies", "tracingpolicies",
                             "tracingpoliciesnamespaced"}), False),
    "projectcalico.org": (frozenset({"networkpolicies", "globalnetworkpolicies"}), False),
    "crd.projectcalico.org": (frozenset({"networkpolicies", "globalnetworkpolicies"}), False),
    "security.openshift.io": (frozenset({"securitycontextconstraints"}), True),
}  # fmt: skip
#: Kinds that let something past a guard: making one weakens, and taking it away does not.
_EXCEPTIONS = frozenset({("kyverno.io", "policyexceptions"), ("policies.kyverno.io", "policyexceptions")})
#: The programs behind them, by the names their charts give, and whether they stand at the door. A program with another
#: name is not known, which the limits say.
_ENGINES = {"kyverno": True, "gatekeeper": True, "falco": False, "tetragon": False, "neuvector": True,
            "kubearmor": False, "stackrox": True}  # fmt: skip
_RUNS = frozenset({"deployments", "daemonsets", "statefulsets"})
_CRDS = ("apiextensions.k8s.io", "customresourcedefinitions")
#: What a guard at the door looks at, and what can carry an intruder.
_CARRIES = frozenset({"pods", "deployments", "daemonsets", "statefulsets", "replicasets", "replicationcontrollers",
                      "jobs", "cronjobs"})  # fmt: skip
_WRITES = frozenset({"create", "update", "patch", "delete", "deletecollection"})
#: The namespace is gone, and what was in it goes with it.
_SWEEPER = "system:serviceaccount:kube-system:namespace-controller"
#: The cluster's own controllers write a workload again and again to note how far it is.
_CONTROLLERS = ("system:serviceaccount:kube-system:", "system:kube-", "system:node:")
MOST = 20
LIMITS = [
    "It knows the engines behind the guards by the usual names of their Deployments. A webhook's own program under "
    "another name can be stopped without a word here: `failurePolicy: Fail` then refuses requests, `Ignore` lets them "
    "through.",
    "A certificate that a ServiceAccount renews in a webhook is taken for the routine it nearly always is.",
]


class LoweredError(KubeNoobError):
    """Input that cannot be used."""


# -- what a value means --------------------------------------------------------------------------------------------

#: The fields that say by themselves whether a guard stops anything. They are judged, and left out of the comparison.
_TELLING = frozenset({"failurePolicy", "validationFailureAction", "failureAction", "enforcementAction",
                      "validationActions"})  # fmt: skip


def _weak(key: str, value: Any) -> str:
    """Why this value of this field lets more through, or ""."""
    low = str(value).lower()
    if key == "failurePolicy" and low == "ignore":
        return "failurePolicy is Ignore: when it does not answer, everything passes"
    if key in {"validationFailureAction", "failureAction"} and low == "audit":
        return f"{key} is {value}: it only reports"
    if key == "enforcementAction" and low in {"dryrun", "warn"}:
        return f"enforcementAction is {value}: it only reports"
    if key == "validationActions" and isinstance(value, list) and "Deny" not in value:
        return f"validationActions are {', '.join(str(v) for v in value) or 'none'}: it denies nothing"
    return ""


def _part(x: Any, n: int) -> str:
    return f"[{x['name']}]" if isinstance(x, dict) and isinstance(x.get("name"), str) else f"[{n}]"


def _fields(body: Any, at: str = "") -> Iterator[tuple[str, str, Any]]:
    """(where, field, value) of every field that tells, in an object or in a patch of one."""
    if len(at) > 2000:
        return
    if isinstance(body, dict):
        for k, v in body.items():
            if k in _ASIDE:
                continue
            if k in _TELLING:
                yield at, str(k), v
            else:
                yield from _fields(v, f"{at}/{k}")
    elif isinstance(body, list):
        for n, x in enumerate(body):
            yield from _fields(x, at + _part(x, n))


def _steps(patch: list[Any]) -> list[Obj]:
    return [x for x in patch if isinstance(x, dict) and isinstance(x.get("op"), str) and isinstance(x.get("path"), str)
            and x["op"] != "test"]  # fmt: skip


def _told(patch: Any) -> list[tuple[str, str, Any]]:
    """The same of a patch by itself, where the object it is made to is not known."""
    if not isinstance(patch, list):
        return list(_fields(patch))
    out = []
    for x in _steps(patch):
        where, _, last = x["path"].rpartition("/")
        if last in _TELLING and x["op"] != "remove":
            out.append((where, last, x.get("value")))
        else:
            out += _fields(x.get("value"), x["path"])
    return out


def _whys(o: Obj) -> dict[str, str]:
    return {f"{at}/{k}": w for at, k, v in _fields(o) if (w := _weak(k, v))}


# -- whether two states are the same -------------------------------------------------------------------------------

_ASIDE = frozenset({"metadata", "status", "caBundle", "apiVersion", "kind"})
#: What the API server, or the engine, writes into an object where the author wrote nothing.
_DEFAULTS: Obj = {
    "timeoutSeconds": 10, "matchPolicy": "Equivalent", "namespaceSelector": {}, "objectSelector": {}, "scope": "*",
    "reinvocationPolicy": "Never", "port": 443, "protocol": "TCP", "podSelector": {}, "admission": True,
    "background": True, "emitWarning": False, "skipBackgroundRequests": True, "allowExistingViolations": True,
}  # fmt: skip
_MISSING = object()


def _same(a: Any, b: Any) -> bool:
    if isinstance(a, dict) and isinstance(b, dict):
        for k in a.keys() | b.keys():
            if k in _ASIDE or k in _TELLING:
                continue
            x, y = a.get(k, _MISSING), b.get(k, _MISSING)
            if x is _MISSING or y is _MISSING:
                there, other = (y, a) if x is _MISSING else (x, b)
                usual = _DEFAULTS.get(k, _MISSING)
                if k == "policyTypes":
                    usual = ["Ingress", *(["Egress"] if other.get("egress") else [])]
                if usual is _MISSING or there != usual:
                    return False
            elif not _same(x, y):
                return False
        return True
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b, strict=True))
    return bool(a == b)


def _touches(patch: Any, item: bool = False) -> bool:
    """Whether a patch changes more than what is judged by itself. An empty list or object is a value too:
    ``ingress: [{}]`` lets everything in."""
    if isinstance(patch, list):
        return not patch or any(_touches(x, item=True) for x in patch)
    if not isinstance(patch, dict) or not patch:
        return True
    # In a list the name says which part is meant, unless it is all there is.
    skip = _ASIDE | _TELLING | ({"name"} if item and len(patch) > 1 else set())
    return any(_touches(v) for k, v in patch.items() if k not in skip and not str(k).startswith("$setElementOrder"))


def _edits(patch: Any) -> bool:
    if isinstance(patch, list):
        mine = [x["path"] for x in _steps(patch)]
        return any(not p.startswith(("/metadata", "/status")) and p.rpartition("/")[2] not in _ASIDE | _TELLING
                   for p in mine)  # fmt: skip
    return bool(patch) and _touches(patch)


def _parts(patch: Any) -> bool:
    """Whether it has a list of objects: which of two ways it is merged in, the log does not say."""
    if isinstance(patch, dict):
        return any(_parts(v) for k, v in patch.items() if k not in {"metadata", "status"})
    return isinstance(patch, list) and any(isinstance(x, dict | list) for x in patch)


def _renews(patch: Any) -> bool:
    if isinstance(patch, dict):
        return "caBundle" in patch or any(_renews(v) for k, v in patch.items() if k != "metadata")
    if isinstance(patch, list):
        return any(str(x.get("path")).endswith("/caBundle") if isinstance(x, dict) and "path" in x else _renews(x)
                   for x in patch)  # fmt: skip
    return False


# -- the Pod Security label ----------------------------------------------------------------------------------------


def _label(o: Obj) -> tuple[int, str, str]:
    """(how strict, the label, the version it is held to) of a namespace."""
    meta = o.get("metadata")
    labels = meta.get("labels") if isinstance(meta, dict) else None
    labels = labels if isinstance(labels, dict) else {}
    level, version = str(labels.get(_ENFORCE) or ""), str(labels.get(_VERSION) or "latest")
    return _LEVELS.get(level, 0), level, version


def _says(level: str) -> str:
    return f"Pod Security enforces only {level} there" if level in _LEVELS else "Pod Security enforces nothing there"


# -- reading the log -----------------------------------------------------------------------------------------------


@dataclass
class _Write:
    e: runtime.Event
    body: Any
    answer: Any = None

    @property
    def row(self) -> Obj:
        e = self.e
        who = e.authenticated or e.user
        if e.user and e.user != who:
            who = f"{who} as {e.user}"
        pod = f"{e.token[0].split(':')[2]}/{e.token[1]}" if e.token[1] else ""
        return {"who": who, "pod": pod, "from": e.source, "at": e.at, "did": e.verb}


@dataclass
class _Log:
    guards: dict[Key, list[_Write]] = field(default_factory=dict)
    carried: list[_Write] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)


def _engine(resource: str, space: str, name: str) -> str:
    if resource not in _RUNS | {"namespaces"}:
        return ""
    return next((x for x in _ENGINES if name.startswith(x) or (resource != "namespaces" and space.startswith(x))), "")


def _guard(e: runtime.Event, name: str) -> bool:
    if (e.group, e.resource) in {("", "namespaces"), *_EXCEPTIONS}:
        return not e.sub
    if e.group == "apps" and _engine(e.resource, e.ns, name):
        return e.sub in {"", "scale"}
    if (e.group, e.resource) == _CRDS:
        return not e.sub and name.partition(".")[2] in _GUARDS
    kinds, _ = _GUARDS.get(e.group, (frozenset(), False))
    return not e.sub and (kinds is None or e.resource in kinds)


def _carries(e: runtime.Event) -> bool:
    if e.resource not in _CARRIES or e.sub or e.verb not in {"create", "update", "patch"}:
        return False
    return e.verb == "create" or not (e.authenticated or e.user).startswith(_CONTROLLERS)


def _read(lines: Iterable[str]) -> _Log:
    out = _Log()
    held: dict[Any, _Write] = {}
    waiting: dict[Any, _Write] = {}
    answered = set()
    for n, line in enumerate(lines):
        if not any(f'"{v}' in line or f'\\"{v}' in line for v in ("create", "update", "patch", "delete")):
            continue
        start = line.find("{")
        try:
            body = loads_bounded(line[start:]) if start >= 0 else None
        except (ValueError, RecursionError):
            continue  # counted by the reader of the whole log
        for k, item in enumerate(runtime._unwrapped(body)):
            if not isinstance(item, dict) or not isinstance(item.get("verb"), str):
                continue
            e = runtime._event(item)
            if e.authenticated == _SWEEPER or e.verb not in _WRITES or e.dry_run:
                continue
            w = _Write(e, item.get("requestObject"), item.get("responseObject"))
            guards = _guard(e, e.name or _named(w.body))
            if not guards and not _carries(e):
                continue
            key = (e.request, e.verb, e.what) if all(e.request) else (n, k)
            # What was only received can lack the name that the answer has, as a create does.
            request = e.request if all(e.request) else (n, k)
            if item.get("stage") in {"RequestReceived", "ResponseStarted"}:
                if guards:
                    waiting[request] = w
                continue
            answered.add(request)
            if not e.refused:
                held[key] = w
    for key, w in waiting.items():
        if key not in answered:
            out.unknown.append(f"what came of it: {w.row['who']} asked to {w.e.verb} {w.e.what} at {w.e.at}, and the "
                               "log has no answer to that")  # fmt: skip
    for w in sorted(held.values(), key=_when):
        e, name = w.e, w.e.name or _named(w.body)
        if not _guard(e, name):
            if e.when is not None:
                out.carried.append(w)
        elif e.when is None:
            out.unknown.append(f"when {w.row['who']} did {e.verb} {e.what}: the log has no time for it")
        else:
            out.guards.setdefault((e.group, e.resource, "" if e.resource == "namespaces" else e.ns, name), []).append(w)
    # Everything of a kind taken away at once has no name, and is a delete of each one that is known.
    for sweep in [k for k in out.guards if not k[3] and k[1] != "namespaces"]:
        for w in [x for x in out.guards[sweep] if x.e.verb == "deletecollection"]:
            for other, writes in out.guards.items():
                if other[3] and other[:3] == sweep[:3]:
                    writes.append(w)
                    writes.sort(key=_when)
    return out


def _when(w: _Write) -> dt.datetime:
    return w.e.when or dt.datetime.min.replace(tzinfo=dt.UTC)


def _named(body: Any) -> str:
    meta = body.get("metadata") if isinstance(body, dict) else None
    return str(meta.get("name") or "") if isinstance(meta, dict) else ""


# -- one guard through the log -------------------------------------------------------------------------------------


class _Guard:
    """Follows one guard: ``first`` is how it was before anything the log shows, ``base`` how it was before it was
    lowered, ``cur`` how it is, each None where that is not known."""

    def __init__(self, key: Key, before: Obj | None, carried: list[_Write]) -> None:
        self.key, self.carried = key, carried
        group, resource, space, name = key
        self.title = f"{resource}{'.' + group if group else ''} {'/'.join(x for x in (space, name) if x) or 'all'}"
        self.space_label = resource == "namespaces"
        self.exception = (group, resource) in _EXCEPTIONS
        self.engine = _engine(resource, space, name) if group in {"apps", ""} else ""
        self.crd = (group, resource) == _CRDS
        self.first = self.base = self.cur = before
        self.rows: list[Obj] = []
        self.open: Obj | None = None
        self.asks: dict[str, tuple[str, _Write]] = {}

    # -- rows

    def lower(self, w: _Write, state: str, why: dict[str, str]) -> None:
        self.open = {"guard": self.title, "state": state, "why": why, "by": w.row, "backBy": None, "letIn": [],
                     "from": w.e.when}  # fmt: skip
        self.rows.append(self.open)

    def close(self, w: _Write | None, state: str = "back") -> None:
        if self.open is None:
            return
        self.open |= {"state": state, "backBy": w.row if w else {"who": "", "at": ""}}
        self.let_in(self.open, w.e.when if w else None)
        self.open = None

    def let_in(self, row: Obj, until: dt.datetime | None) -> None:
        group, _, space, name = self.key
        if self.engine:
            door, inside = _ENGINES[self.engine], ""
        elif self.space_label:
            door, inside = True, name
        elif self.exception:  # its own namespace says where it is kept, not what it lets through
            door, inside = True, ""
        elif self.crd:
            door, inside = _GUARDS[name.partition(".")[2]][1], ""
        else:
            door, inside = _GUARDS[group][1], space
        for w in self.carried if door else []:
            if _when(w) < row["from"] or (until is not None and _when(w) > until) or (inside and w.e.ns != inside):
                continue
            who = w.e.name or _named(w.body) or "(a name the log does not have)"
            what = f"{w.e.resource} {w.e.ns}/{who}" + ("" if w.e.verb == "create" else ", changed")
            row["letIn"].append({"what": what, "by": w.row["who"], "at": w.e.at})

    def ask(self, which: str, what: str, w: _Write) -> None:
        self.asks[which] = (what, w)

    # -- states

    def compare(self, was: Obj, is_: Obj) -> tuple[str, dict[str, str]]:
        if self.space_label:
            (a, _, av), (b, level, bv) = _label(was), _label(is_)
            if b < a:
                return "weak", {"label": _says(level)}
            return ("same", {}) if bv in {av, "latest"} else ("other", {})
        old = _whys(was)
        if new := {k: v for k, v in _whys(is_).items() if k not in old}:
            return "weak", new
        return ("same" if _same(was, is_) else "other"), {}

    def after(self, w: _Write) -> Obj | None:
        """The whole object after this write, or None where the log does not give it."""
        if isinstance(w.answer, dict) and w.answer.get("kind") != "Status" and _named(w.answer) == self.key[3]:
            return w.answer
        if w.e.verb in {"create", "update"}:
            return w.body if isinstance(w.body, dict) else None
        if self.cur is None or not isinstance(w.body, dict | list):
            return None
        now = copy.deepcopy(self.cur)
        if isinstance(w.body, list):
            steps = _steps(w.body)
            for n, x in enumerate(steps):
                if x["path"] == "" and isinstance(x.get("value"), dict):  # the whole object, and what comes after it
                    now, steps = copy.deepcopy(x["value"]), steps[n + 1 :]
                    break
            return _apply_patch(now, steps, "json")
        if self.space_label:
            return _apply_patch(now, w.body, "merge")
        if not _edits(w.body) and not _told(w.body):
            return now
        # A server-side apply names all its author holds, and what it leaves out may be taken away.
        applied = {"apiVersion", "kind"} <= w.body.keys()
        return None if applied or _parts(w.body) else _apply_patch(now, w.body, "merge")

    # -- one write

    def step(self, w: _Write) -> None:
        if w.e.verb in {"delete", "deletecollection"}:
            self.gone(w)
        elif self.crd:
            if self.open is not None and w.e.verb == "create":
                self.again(w, "the policies of that kind went with it, and are not in the log's answer")
        elif self.engine and not self.space_label:
            self.runs(w)
        elif self.engine and self.open is not None and self.open["state"] == "down":
            if w.e.verb == "create":
                self.again(w, "what ran in it has to be made again as well")
        elif self.exception and w.e.verb == "create":
            if self.open is None:
                self.lower(w, "weak", {"": "it lets something past a policy"})
            self.cur = self.after(w)
        else:
            whole = self.after(w)
            if whole is None:
                self.partly(w)
            else:
                self.wholly(w, whole)
            self.renewed(w)

    def gone(self, w: _Write) -> None:
        if isinstance(w.answer, dict) and self.base is None and w.answer.get("kind") != "Status":
            self.first = self.base = self.cur = w.answer if _named(w.answer) == self.key[3] else None
        self.asks = {}
        self.cur = None
        if self.exception:
            self.close(w)
        elif self.space_label and not self.engine:  # nothing is left to guard, until it is made again
            self.close(w, "gone")
        elif self.open is None or self.open["state"] != "down":
            self.close(w, "gone")
            self.lower(w, "down", {"": "it was deleted"})

    def again(self, w: _Write, what: str) -> None:
        if self.open is not None:
            self.open |= {"state": "again", "backBy": w.row}
        self.ask("again", what, w)

    def runs(self, w: _Write) -> None:
        """An engine's own workload: is any of it asked to run."""
        patch = _steps(w.body) if isinstance(w.body, list) else w.body
        if isinstance(patch, list):
            said = next((x.get("value") for x in patch if x["path"] == "/spec/replicas"), None)
        else:
            spec = patch.get("spec") if isinstance(patch, dict) else None
            said = spec.get("replicas") if isinstance(spec, dict) else None
        if said == 0:
            if self.open is None:
                self.lower(w, "weak", {"": "it was scaled to 0, so nothing of it runs"})
        elif self.open is not None and (w.e.verb == "create" or isinstance(said, int)):
            self.close(w)
        elif w.e.sub == "scale" and patch is None:
            self.ask("blind", "the log does not hold to what size", w)

    def wholly(self, w: _Write, whole: Obj) -> None:
        for k in ("blind", "again"):
            self.asks.pop(k, None)
        if self.open is not None and not self.exception:
            self.judge(w, whole)
        elif self.open is None and self.cur is not None:
            self.moved(w, whole)
        elif self.open is None and w.e.verb == "create":
            # Made weak is not weakened, unless one that was here before was not.
            if self.first is not None:
                self.moved(w, whole)
        elif self.open is None:
            self.unseen(w, whole)
        if self.open is None:
            self.base = whole
        if w.e.verb == "create":
            self.first = self.first or whole
        self.cur = whole
        if (
            self.open is None
            and self.first is not None
            and self.first is not whole
            and self.compare(self.first, whole)[0] == "same"
        ):
            self.asks = {}

    def moved(self, w: _Write, whole: Obj) -> None:
        how, why = self.compare(self.base or self.cur or whole, whole)
        if how == "weak":
            self.lower(w, "weak", why)
        elif how == "other":
            self.ask("edit", "what that opens is not judged here", w)

    def unseen(self, w: _Write, whole: Obj) -> None:
        """The first the log has of it is a change, and how it was before is not known."""
        if self.space_label:
            rank, level, _ = _label(whole)
            if rank < max(_LEVELS.values()):
                self.ask("weak", f"{_says(level)}, and may have been stricter before", w)
        elif why := _whys(whole):
            self.ask("weak", f"it is weak, and may have been before ({_join(why)})", w)
        else:
            self.ask("first", "the log does not hold how it was before", w)

    def judge(self, w: _Write | None, whole: Obj) -> None:
        """What an open row is now that the whole object is known."""
        row = self.open
        if row is None:
            return
        if self.base is not None:
            how, why = self.compare(self.base, whole)
        elif self.space_label:
            rank, level, _ = _label(whole)
            how, why = ("same" if rank == 2 else "other" if rank else "weak"), {"label": _says(level)}
        else:
            why = _whys(whole)
            how = "weak" if why else "same" if row["state"] == "weak" else "other"
        if how == "same":
            self.close(w)
        elif how == "weak":
            row |= {"state": "weak", "why": why}
        elif row["state"] == "weak":
            self.close(w)
            if w is not None:
                self.ask("edit", "it is not as it was before, and what that opens is not judged here", w)
        elif w is None:
            row["state"] = "again"
        else:
            self.again(w, "it is not as it was before" if self.base else "the log does not hold how it was before")

    def partly(self, w: _Write) -> None:
        """A change to an object that is not known in whole: only what it says itself can be judged."""
        body, self.cur = w.body, None
        if not isinstance(body, dict | list):
            if w.e.verb == "create" and self.open is not None:
                self.again(w, "the log does not hold what was made")
            elif w.e.verb != "create":
                self.ask("blind", "the log does not hold what was changed", w)
            return
        if self.space_label:
            return self.labelled(w)
        told = _told(body)
        why = {f"{at}/{k}": x for at, k, v in told if (x := _weak(k, v))}
        fine = {f"{at}/{k}" for at, k, v in told} - why.keys()
        if self.open is not None and self.open["state"] == "weak" and not self.exception:
            self.open["why"] = {k: v for k, v in self.open["why"].items() if k not in fine} | why
            if not self.open["why"]:
                self.close(w)
        elif why and self.open is None:
            self.lower(w, "weak", why)
        if _edits(body) and not (self.exception and self.open is not None):
            self.ask("edit", "what that opens is not judged here", w)
        return None

    def labelled(self, w: _Write) -> None:
        steps = _steps(w.body) if isinstance(w.body, list) else []
        meta = w.body.get("metadata") if isinstance(w.body, dict) else None
        labels: Any = meta.get("labels", {}) if isinstance(meta, dict) else {}
        whole = isinstance(meta, dict) and "labels" in meta and not isinstance(labels, dict)
        for x in steps:
            path = x["path"].replace("~1", "/")
            if path in {"", "/metadata", "/metadata/labels"}:  # "" is the whole object
                whole, value = True, x.get("value")
                for part in ("metadata", "labels")[path.count("/") if path else 0 :]:
                    value = value.get(part) if isinstance(value, dict) else None
                labels = value
            elif path.startswith("/metadata/labels/"):
                labels = {**(labels or {}), path.removeprefix("/metadata/labels/"): x.get("value")}
        labels = labels if isinstance(labels, dict) else {}
        if _ENFORCE in labels:
            level = str(labels[_ENFORCE] or "")
            rank = _LEVELS.get(level, 0)
            if rank == 2:
                self.close(w)
            elif rank == 0 and self.open is None:
                self.lower(w, "weak", {"label": _says(level) + (" (the label was taken off)" if not level else "")})
            elif rank == 1:
                self.close(w)
                self.ask("edit", f"{_says(level)}, and may have been stricter before", w)
        elif whole:
            self.ask("edit", "it replaced every label, and whether one was of Pod Security is not known", w)
        if str(labels.get(_VERSION) or "latest") != "latest":
            self.ask("version", f"the level is held to the rules of {labels[_VERSION]}", w)

    def renewed(self, w: _Write) -> None:
        """A certificate renewed by a tool is routine. By anybody else it may send the questions to another."""
        tool = w.row["who"].startswith("system:serviceaccount:")
        if self.key[0] == _ADMISSION and w.e.verb == "patch" and _renews(w.body) and not tool:
            self.ask("ca", "it is the certificate that says who may answer for this webhook", w)

    # -- the end

    def finish(self, now: Obj | None, last: dt.datetime) -> list[str]:
        """``now`` is the object as it was exported after the log. What is still not known is given back."""
        if now is not None and not self.exception and not self.crd and not self.engine:
            if self.open is not None:
                self.judge(None, now)
                if self.open is not None and self.open["state"] == "again" and "again" not in self.asks:
                    more = "not as it was before" if self.base else "how it was before is not in the log"
                    self.asks["again"] = (f"it is there again now, and {more}", _Write(runtime._event({}), None))
            elif self.first is not None:
                how, why = self.compare(self.first, now)
                if how == "same":
                    self.asks = {}
                elif how == "weak" and self.asks:
                    _, w = next(iter(self.asks.values()))
                    self.lower(w, "weak", why)
            elif self.space_label and _label(now)[0] == 2:
                self.asks.pop("blind", None)
                self.asks.pop("edit", None)
        if self.open is not None:
            self.let_in(self.open, last)
        out = []
        for which, (what, w) in self.asks.items():
            if not w.e.at:
                out.append(f"{self.title}: {what}")
                continue
            line = f"{self.title}: {w.row['who']} changed it at {w.e.at}, and {what}"
            if which == "blind" and now is not None and not self.space_label:
                line += f". It is weak now: {_join(why)}" if (why := _whys(now)) else ". Nothing in it reports only"
            out.append(line)
        return out


def _join(why: dict[str, str]) -> str:
    return "; ".join(dict.fromkeys(why.values()))


# -- the answer ----------------------------------------------------------------------------------------------------


def report(
    files: Sequence[tuple[str, Sequence[str]]], now: Sequence[Any] | None = None, before: Sequence[Any] | None = None
) -> Obj:
    """``files`` are the audit logs, ``now`` the objects as they are, exported after the log ends, and ``before`` as
    they were when it begins."""
    log = runtime.read(files=files)
    if log.last is None:
        raise LoweredError("the audit log holds no event with a time")
    seen = _read(x for _, lines in files for x in lines)
    was, is_ = _objects(before or ()), _objects(now or ())
    rows, unknown = [], [*log.reasons, *seen.unknown]
    asks = 0
    for key, writes in sorted(seen.guards.items()):
        guard = _Guard(key, _find(was, key), seen.carried)
        for w in writes:
            guard.step(w)
        found = guard.finish(_find(is_, key), log.last)
        asks += len(found)
        unknown += found
        rows += guard.rows
    if any(sp.window and not sp.threshold for sp in log.spans):
        unknown.append("whether the log has gaps: a file of it holds too few events to tell")
    down = [r for r in rows if r["state"] in {"down", "weak"}]
    verdict = "lowered" if down else "not-determined" if unknown else "back" if rows else "none"
    for r in rows:
        r.pop("from")
        r["why"] = list(dict.fromkeys(r["why"].values()))
    return {
        "schema": "kube-noob.lowered/1", "verdict": verdict, "guards": rows, "from": _at(log.first or log.last),
        "until": _at(log.last), "nowGiven": now is not None, "beforeGiven": before is not None,
        "changesNotJudged": asks, "notDetermined": list(dict.fromkeys(unknown)), "limits": LIMITS,
    }  # fmt: skip


def _objects(given: Iterable[Any]) -> dict[Key, Obj]:
    out: dict[Key, Obj] = {}
    for o in given:
        if isinstance(o, dict) and isinstance(o.get("items"), list):
            out |= _objects(o["items"])
            continue
        meta = o.get("metadata") if isinstance(o, dict) else None
        if not isinstance(meta, dict) or not isinstance(meta.get("name"), str):
            continue
        group = str(o.get("apiVersion") or "").rpartition("/")[0]
        space = "" if o.get("kind") == "Namespace" else str(meta.get("namespace") or "")
        out[(group, str(o.get("kind")).lower(), space, meta["name"])] = o
    return out


def _find(there: dict[Key, Obj], key: Key) -> Obj | None:
    group, resource, space, name = key
    kinds = {resource, resource.removesuffix("s"), resource.removesuffix("es"), resource.replace("policies", "policy")}
    return next((o for k in kinds if (o := there.get((group, k, space, name))) is not None), None)


def _at(when: dt.datetime) -> str:
    return when.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def exit_code(r: Obj) -> int:
    return {"lowered": 1, "not-determined": 5}.get(r["verdict"], 0)


# -- in words ------------------------------------------------------------------------------------------------------


def text(r: Obj) -> str:
    says = {
        "lowered": "a guard was taken down or weakened and is not back",
        "not-determined": "nothing is known to be down, and not everything could be told",
        "back": "guards were down or weak for a time, and each is back",
        "none": "nobody took a guard down or weakened one, and the log has no gap",
    }
    lines = [f"kube-noob posture lowered: {r['verdict']}: {says[r['verdict']]}",
             f"  the log: {r['from']} to {r['until']}"]  # fmt: skip
    order = ["down", "weak", "again", "back", "gone"]
    for g in sorted(r["guards"], key=lambda g: (order.index(g["state"]), g["by"]["at"])):
        by, back = g["by"], g["backBy"]
        pod = f" (pod {by['pod']})" if by["pod"] else ""
        lines += [f"{g['state'].upper()} {g['guard']}: {'; '.join(g['why'])}",
                  f"  by {by['who']}{pod} from {by['from'] or 'no address'} at {by['at']}"]  # fmt: skip
        ends = {"back": "put back", "again": "made again, which is not yet back,", "gone": "deleted"}
        if back and back["who"]:
            lines.append(f"  {ends.get(g['state'], 'changed')} by {back['who']} at {back['at']}")
        elif g["state"] in {"back", "again"}:
            lines.append("  the objects given have it, and the log does not show who did that")
        else:
            lines.append("  put it back from your own files, then ask who that was")
        if g["letIn"]:
            lines.append(f"  came in meanwhile, and was not looked at by it: {len(g['letIn'])}")
            lines += [f"    - {x['what']} by {x['by']} at {x['at']}" for x in g["letIn"][:MOST]]
            if len(g["letIn"]) > MOST:
                lines.append(f"    - and {len(g['letIn']) - MOST} more (--format json has them all)")
            lines.append("    putting the guard back does not look at these again: check them")
    if r["notDetermined"]:
        lines.append("not determined:")
        lines += [f"  - {x}" for x in r["notDetermined"]]
        if r["changesNotJudged"] and not r["beforeGiven"]:
            lines.append("  --before with an export from before the log, and -f with one from after it, settle most of "
                         "these")  # fmt: skip
    lines.append("limits:")
    lines += [f"  - {x}" for x in r["limits"]]
    # A name in the log is chosen by whoever sent the request: it must not begin a line of its own.
    return "\n".join(" ".join(x.splitlines()) for x in lines)


__all__ = ["LoweredError", "exit_code", "report", "text"]
