"""A credential that nobody has a reason to touch, for ``kube-noob decoy`` (G646).

An intruder looks for credentials first. ``decoy make`` writes one to be found: a ServiceAccount without a single right,
and the Secret that holds its token. Whoever reads the Secret by its name shows up in the audit log, and whoever uses
the token is named by the API server itself, with the address the request came from. The token opens nothing.

Three things make a decoy worthless, and each is checked:

- **It is not harmless.** Rights given to a group that every account is in are the decoy's as well. ``make`` works them
  out from the cluster and refuses to write a decoy that could do more than ask who it is.
- **Nobody can trip it.** Only who may read Secrets there can find it. ``make`` says which accounts can.
- **The wire is cut.** A silence in a log that does not write such requests says nothing. ``check`` says quiet only when
  the log holds a touch you made yourself on purpose, and goes on after it without a gap.

Nothing on the objects says what they are, since the intruder reads them too. Keep the name to yourself.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from kube_noob import impact, rights
from kube_noob.containment import runtime
from kube_noob.errors import KubeNoobError
from kube_noob.impact import _name, _ns
from kube_noob.sanitize import loads_bounded

Obj = dict[str, Any]
_TOKEN = "kubernetes.io/service-account-token"  # noqa: S105  # the type of a Secret, and no secret
#: What the cluster itself does with a Secret that holds a token: fills it in, and notes the day it was last used.
_OWN = frozenset({
    "system:kube-controller-manager", "system:apiserver", "system:serviceaccount:kube-system:tokens-controller",
    "system:serviceaccount:kube-system:legacy-service-account-token-cleaner",
    "system:serviceaccount:kube-system:generic-garbage-collector",
    "system:serviceaccount:kube-system:namespace-controller",
})  # fmt: skip
#: Paths every signed-in account may ask for, which say nothing about the cluster's content.
_PLAIN = ("/api", "/apis", "/openapi", "/healthz", "/livez", "/readyz", "/version", "/.well-known",
          "/openid")  # fmt: skip
_LOOKS = frozenset({"get", "list", "watch"})
#: What some platforms let every account look at, and what that tells is in the platform's own documents: links of a
#: console, the version, the names of classes, the roles that come with it, the projects one is in. Kubernetes lets
#: every account read the trust bundles, which are public certificates (found on 1.37).
_KNOWN_GROUPS = frozenset({"console.openshift.io", "helm.openshift.io", "config.openshift.io", "storage.k8s.io",
                           "snapshot.storage.k8s.io"})  # fmt: skip
_KNOWN = frozenset({"projects", "users", "clusterroles", "customresourcedefinitions", "apiservices",
                    "ingressclasses", "priorityclasses", "runtimeclasses",
                    "clustertrustbundles"})  # fmt: skip
#: What OpenShift lets every account do beside looking (its bootstrap policy): ask about itself, narrow its own
#: token's scope, and start a build whose webhook secret it knows. The build strategies are a right to choose one in a
#: BuildConfig, which nobody can write with this alone.
_OPENSHIFT_ACTS = frozenset({
    ("impersonate", "authentication.k8s.io", "userextras/scopes.authorization.openshift.io"),
    *((v, g, "buildconfigs/webhooks") for v in ("get", "create") for g in ("", "build.openshift.io")),
    *(("create", g, f"builds/{k}") for g in ("", "build.openshift.io")
      for k in ("docker", "optimizeddocker", "source", "jenkinspipeline")),
})  # fmt: skip
#: The controllers of OpenShift that make a pull secret, with a token, for every account.
_OPENSHIFT = "system:serviceaccount:openshift-infra:"
#: Whoever may make one of these in a namespace may mount every Secret of it.
_MAKERS = (("", "pods"), ("apps", "deployments"), ("apps", "daemonsets"), ("apps", "statefulsets"),
           ("apps", "replicasets"), ("batch", "jobs"), ("batch", "cronjobs"))  # fmt: skip
MOST = 30
#: Seconds of log after your own touch before a silence says anything.
LEAST = 600


class DecoyError(KubeNoobError):
    """A decoy that would do harm, or a question that cannot be answered."""


# -- making one ----------------------------------------------------------------------------------------------------


def objects(ns: str, name: str) -> list[Obj]:
    """The account and the Secret with its token, which the cluster fills in. No label or note tells what they are."""
    return [
        {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": name, "namespace": ns},
         "automountServiceAccountToken": False},
        {"apiVersion": "v1", "kind": "Secret", "type": _TOKEN,
         "metadata": {"name": f"{name}-token", "namespace": ns,
                      "annotations": {"kubernetes.io/service-account.name": name}}},
    ]  # fmt: skip


def _read(world: impact.World, resource: str, unknown: list[str], ns: str | None = None) -> list[Obj]:
    found = world.items(resource, ns)
    if found is None:
        unknown.append(f"{resource} could not be read ({world.unread.get(resource, 'it was not said why')})")
    return found or []


def make(world: impact.World, ns: str, name: str, anyway: bool = False) -> Obj:
    """The objects, what the account could do, and who can find it. Refuses what is not harmless or not free, unless
    the person has seen what it could do and wants it ``anyway``."""
    unknown: list[str] = []
    if any(_name(o) == name for o in _read(world, "serviceaccounts", unknown, ns)):
        raise DecoyError(f"there is a ServiceAccount {ns}/{name} already: a decoy needs a name nothing uses")
    side = rights._Side(
        {(_ns(r), _name(r)): r for r in _read(world, "roles", unknown)},
        {_name(r): r for r in _read(world, "clusterroles", unknown)},
        {("ClusterRoleBinding", "", _name(b)): b for b in _read(world, "clusterrolebindings", unknown)}
        | {("RoleBinding", _ns(b), _name(b)): b for b in _read(world, "rolebindings", unknown)},
    )  # fmt: skip
    me = rights.Account("ServiceAccount", name, ns)
    try:
        side.aggregate()  # in files a role that is put together from others can still be empty
        may = {a for r in side.held_by(me) for a in r.atoms()}
        finders, mounters = _finders(side, ns, name)
    except rights._Malformed as exc:
        raise DecoyError(
            "a role or a binding of the cluster cannot be read, so what the decoy could do is not known"
        ) from exc
    more = {a for a in may if not _harmless(a)}
    harm = {a for a in more if not _usual(a)}
    if harm and not anyway:
        raise DecoyError(f"it would not be harmless: every account there may {rights.phrase(harm)}. Take that from the "
                         "group, since an intruder with any account has it already, or pass --anyway")  # fmt: skip
    if side.absent:
        unknown.append("a role that a binding names is not there or was not read")
    verdict = "not-determined" if unknown else "not-harmless" if harm else "harmless"
    return {"schema": "kube-noob.decoy/1", "verdict": verdict, "may": rights.phrase(more),
            "decoy": f"{ns}/{name}", "holds": f"{ns}/{name}-token", "objects": objects(ns, name), "finders": finders,
            "mounters": mounters,
            "source": world.source, "notDetermined": unknown}  # fmt: skip


def _harmless(a: rights.Atom) -> bool:
    if a.url:
        path = a.url.rstrip("*").rstrip("/")
        return a.verb in {"get", "head"} and any(path == p or path.startswith(f"{p}/") for p in _PLAIN)
    asks = {"authorization.k8s.io", "authentication.k8s.io", "authorization.openshift.io"}
    return a.group in asks and a.resource.startswith("self")


def _usual(a: rights.Atom) -> bool:
    if a.url:
        return False
    if a.verb not in _LOOKS:
        return (a.verb, a.group, a.resource) in _OPENSHIFT_ACTS
    if a.resource == "users":  # OpenShift: only oneself
        return a.name == "~"
    if a.resource == "clusterversions/status":
        return True
    return "/" not in a.resource and (a.group in _KNOWN_GROUPS or (a.group not in {"", "*"} and a.resource in _KNOWN))


def _finders(side: rights._Side, ns: str, name: str) -> tuple[list[str], list[str]]:
    """Who may read the Secret, or make a token for the account, and who else may mount it into a pod: they are the ones
    whose loss the decoy shows."""
    reads = [rights.Atom(ns, v, "", "secrets", f"{name}-token" if v == "get" else "") for v in sorted(_LOOKS)]
    reads.append(rights.Atom(ns, "create", "", "serviceaccounts/token", name))
    makes = [rights.Atom(ns, "create", g, r) for g, r in _MAKERS]
    out: tuple[set[str], set[str]] = (set(), set())
    for key, binding in side.bindings.items():
        if key[1] not in {"", ns}:
            continue
        for found, asked in zip(out, (reads, makes), strict=True):
            if any(r.covers(a) for a in asked for r in side.rules_by(key)):
                found |= {str(s) for s in rights._subjects(binding, key[1])}
    return sorted(out[0]), sorted(out[1] - out[0])


# -- asking the log ------------------------------------------------------------------------------------------------


@dataclass
class _Seen:
    used: list[Obj] = field(default_factory=list)  # a request with the decoy's own token
    read: list[Obj] = field(default_factory=list)  # the Secret touched, or a token made for the account
    listed: dict[str, int] = field(default_factory=dict)  # who read a list with the Secret in it
    expected: dict[str, int] = field(default_factory=dict)  # your own tools that read it by its name
    tests: list[dt.datetime] = field(default_factory=list)
    made: list[Obj] = field(default_factory=list)  # who made the Secret
    gone: str = ""  # when it was last taken away, where nobody made it again after that


def _requests(lines: Iterable[str], ns: str, name: str) -> list[tuple[runtime.Event, str, bool]]:
    """Each request once, by its answer where the log has that, with its line and whether it has an answer. What was
    only received says nothing about what came of it."""
    held: dict[Any, tuple[runtime.Event, str, bool]] = {}
    for n, line in enumerate(lines):
        if "secrets" not in line and name not in line and not ("delete" in line and ns in line):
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
            answered = item.get("stage") != "RequestReceived" and e.code is not None
            key = (e.request, e.verb, e.what) if all(e.request) else (n, k)
            if key not in held or answered > held[key][2]:
                held[key] = (e, line, answered)
    return list(held.values())


def _look(lines: Iterable[str], ns: str, name: str, testers: set[str], expected: set[str]) -> _Seen:
    out, user, bait = _Seen(), f"system:serviceaccount:{ns}:{name}", f"{name}-token"
    made: list[tuple[dt.datetime, Obj]] = []
    gone: list[tuple[dt.datetime, str]] = []
    early: list[tuple[dt.datetime | None, Obj]] = []  # asked for and not there, as `kubectl apply` does first
    for e, line, answered in _requests(lines, ns, name):
        who = e.authenticated or e.user
        if e.user and e.user != who:  # who says to be the tester is not the tester
            who = f"{who} as {e.user}"
        row = {
            "who": who, "pod": f"{e.token[0].split(':')[2]}/{e.token[1]}" if e.token[1] else "",
            "what": f"{e.verb} {e.what or e.uri}".strip(), "from": e.source, "at": e.at, "refused": e.refused,
        }  # fmt: skip
        done = answered and e.happened
        its = (e.resource, e.ns, e.name) in {("secrets", ns, bait), ("serviceaccounts", ns, name)}
        # The whole of them at once, or the namespace with all that is in it.
        swept = (
            (e.verb == "deletecollection" and e.resource in {"secrets", "serviceaccounts"} and e.ns == ns)
            or (e.verb == "delete" and e.resource == "namespaces" and ns in {e.name, e.ns} and not e.sub)
        )  # fmt: skip
        if e.when is not None and e.happened and (swept or (its and e.verb == "delete" and not e.sub)):
            gone.append((e.when, e.at))
        if user in {e.authenticated, e.user}:
            out.used.append(row)
        elif e.resource == "tokenreviews" and f'"{user}"' in line:
            out.used.append({**row, "what": "had its token checked"})
        elif e.authenticated in _OWN:
            continue
        elif its or swept:
            if e.resource == "serviceaccounts":
                # Tools read and mark every account all day. Whoever takes this one away has found it.
                if e.sub == "token" and e.authenticated.startswith(_OPENSHIFT):
                    continue
                if e.sub != "token" and e.verb not in {"delete", "deletecollection"}:
                    continue
            if e.resource == "secrets" and e.verb == "create" and done and e.when is not None:
                made.append((e.when, row))
            elif e.authenticated in testers:
                if done and e.when is not None and e.resource == "secrets" and e.verb == "get":
                    out.tests.append(e.when)
            elif e.authenticated in expected:
                out.expected[e.authenticated] = out.expected.get(e.authenticated, 0) + 1
            elif answered and e.code == 404:
                early.append((e.when, row))
            else:
                out.read.append(row)
        elif (e.resource == "secrets" and not e.name and e.ns in {"", ns} and e.verb in {"list", "watch"}
              and not e.refused and e.authenticated not in expected | testers):  # fmt: skip
            out.listed[e.authenticated] = out.listed.get(e.authenticated, 0) + 1
    made.sort(key=lambda x: x[0])
    out.made = [row for _, row in made]
    first = made[0][0] if made else None
    out.read += [row for when, row in early if first is None or when is None or when > first]
    # Made a second time it is somebody's doing, and the first time as well where it was there before.
    before = first is not None and any((runtime._time(x["at"]) or first) < first for x in out.read)
    again = made if before or (gone and first and min(gone)[0] < first) else made[1:]
    out.read += [row for _, row in again if row["who"] not in testers | expected]
    if gone and (not made or max(gone)[0] > made[-1][0]):
        out.gone = max(gone)[1]
    return out


def check(
    files: Sequence[tuple[str, Sequence[str]]], ns: str, name: str, testers: Iterable[str], expected: Iterable[str] = ()
) -> Obj:
    """Whether anybody touched the decoy. Quiet needs a touch of your own in the log, and no gap after it."""
    log = runtime.read(files=files)
    seen = _look((x for _, lines in files for x in lines), ns, name, set(testers), set(expected))
    since = min(seen.tests, default=None)
    # Gaps after that time, a rotated file that is missing, lines that were not read, a log without reads.
    unknown = list(dict.fromkeys(replace(log, since=since).reasons))
    if since is None:
        unknown.append("whether the log would show it at all: it holds no touch of yours. Read the Secret once on "
                       "purpose, and say who you are with --tested-by")  # fmt: skip
    else:
        if not (seen.used or seen.read) and (log.last is None or (log.last - since).total_seconds() < LEAST):
            unknown.append(
                f"whether it stayed quiet: the log ends less than {LEAST // 60} minutes after your own touch"
            )
        thin = [sp for sp in log.spans if sp.window and sp.window[1] >= since.timestamp() and not sp.threshold]
        if thin:
            unknown.append(f"whether the log has gaps: {len(thin)} of its files hold too few events to tell")
        if seen.gone and not (seen.used or seen.read):
            unknown.append(f"anything after {seen.gone}: the decoy was taken away then, so nobody can touch it")
    touched = bool(seen.used or seen.read)
    return {
        "schema": "kube-noob.decoy/1", "decoy": f"{ns}/{name}", "holds": f"{ns}/{name}-token",
        "verdict": "touched" if touched else "not-determined" if unknown else "quiet",
        "used": sorted(seen.used, key=lambda x: x["at"]), "read": sorted(seen.read, key=lambda x: x["at"]),
        "listedBy": [{"who": k, "times": n} for k, n in sorted(seen.listed.items())],
        "expected": [{"who": k, "times": n} for k, n in sorted(seen.expected.items())],
        "madeBy": seen.made, "takenAwayAt": seen.gone or None,
        "tests": len(seen.tests), "since": _at(since) if since else None,
        "until": _at(log.last) if log.last else None, "notDetermined": unknown,
    }  # fmt: skip


def _at(when: dt.datetime) -> str:
    return when.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def exit_code(r: Obj) -> int:
    return {"harmless": 0, "quiet": 0, "touched": 1, "not-harmless": 1}.get(r["verdict"], 5)


# -- in words ------------------------------------------------------------------------------------------------------


def made(r: Obj) -> str:
    """What is said beside the objects, on stderr."""
    find = r["finders"]
    says = {"harmless": "may do nothing that opens anything", "not-harmless": "may do more than a decoy should",
            "not-determined": "may do what could not be read in full"}  # fmt: skip
    lines = [f"kube-noob decoy make: {r['verdict']}: the account {r['decoy']} {says[r['verdict']]}"]
    if r["may"]:
        lines.append(f"  beside asking who it is, like every account here: {r['may']}")
    if find:
        more = f" and {len(find) - 12} more" if len(find) > 12 else ""
        lines.append(f"  who can find it, so whose loss it shows: {', '.join(find[:12])}{more}")
    else:
        lines.append("  no binding lets anybody read it: only an administrator would find it")
    if r["mounters"]:
        more = f" and {len(r['mounters']) - 6} more" if len(r["mounters"]) > 6 else ""
        lines.append(f"  who can mount it into a pod: {', '.join(r['mounters'][:6])}{more}")
    lines += [f"  not determined: {x}" for x in r["notDetermined"]]
    space, _, held = r["holds"].partition("/")
    lines += [
        "  nothing on it says what it is, and an intruder reads this too: keep the name to yourself, out of your "
        "repository",
        f"  then trip it once yourself: kubectl -n {space} get secret {held} -o name",
        f"  and ask: kube-noob decoy check {r['decoy']} --audit-log audit.log --tested-by YOU",
    ]
    return _flat(lines)


def _flat(lines: Iterable[str]) -> str:
    """A name in the log or in a role is chosen by somebody else: it must not begin a line of its own."""
    return "\n".join(" ".join(x.splitlines()) for x in lines)


def text(r: Obj) -> str:
    says = {"touched": "somebody was there", "quiet": "nobody touched it, and the log would show it",
            "not-determined": "nobody is seen, and that is not enough to say nobody was there"}  # fmt: skip
    lines = [f"kube-noob decoy check: {r['verdict']}: {says[r['verdict']]}", f"  decoy: {r['decoy']}"]
    if r["madeBy"]:
        lines.append("  made by " + ", ".join(f"{x['who']} at {x['at']}" for x in r["madeBy"][:4]))
    if r["since"]:
        more = f", with {r['tests'] - 1} more of yours" if r["tests"] > 1 else ""
        lines.append(f"  your own touch is in the log at {r['since']}{more}, and it goes on until {r['until']}")

    def rows(title: str, found: list[Obj]) -> None:
        if found:
            lines.append(f"{title}:")
            for x in found[:MOST]:
                refused = " (refused)" if x["refused"] else ""
                pod = f" (pod {x['pod']})" if x["pod"] else ""
                lines.append(f"  - {x['at']} {x['who']}{pod}: {x['what']} from {x['from'] or 'no address'}{refused}")
            if len(found) > MOST:
                lines.append(f"  - and {len(found) - MOST} more (--format json has them all)")

    rows("its token was used: whoever did has read the Secret", r["used"])
    rows("it was read or changed, or a token was made for it", r["read"])
    if r["read"] or r["used"]:
        for pod in dict.fromkeys(x["pod"] for x in [*r["read"], *r["used"]] if x["pod"]):
            ns, _, name = pod.partition("/")
            lines.append(f"next: kube-noob --cluster-enabled respond {name} -n {ns} --audit-log FILE")
        lines.append("a person who did it can be asked. A tool of yours that reads every Secret by name goes in "
                     "--expected")  # fmt: skip
    if r["listedBy"]:
        lines.append("read a list that has it, which a controller does as well and is not counted: "
                     + ", ".join(f"{x['who']} ({x['times']})" for x in r["listedBy"][:8]))  # fmt: skip
    if r["expected"]:
        lines.append("read by what you named as expected, so look here if one of them is taken over: "
                     + ", ".join(f"{x['who']} ({x['times']})" for x in r["expected"][:8]))  # fmt: skip
    if r["notDetermined"]:
        lines.append("not determined:")
        lines += [f"  - {x}" for x in r["notDetermined"]]
    return _flat(lines)


__all__ = ["DecoyError", "check", "exit_code", "made", "make", "text"]
