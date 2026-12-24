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
#: Kinds whose content is worth something by itself, and "*" for every kind.
_TELLS = frozenset({"*", "secrets", "configmaps", "pods", "nodes", "serviceaccounts"})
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
        may = {a for r in side.held_by(me) for a in r.atoms()}
        finders = _finders(side, ns)
    except rights._Malformed as exc:
        raise DecoyError(
            "a role or a binding of the cluster cannot be read, so what the decoy could do is not known"
        ) from exc
    more = {a for a in may if not _harmless(a)}
    # Some platforms let every account read a few kinds, such as a console's links. That opens nothing.
    harm = {a for a in more if a.verb not in _LOOKS or a.resource.partition("/")[0] in _TELLS}
    if harm and not anyway:
        raise DecoyError(f"it would not be harmless: every account there may {rights.phrase(harm)}. Take that from the "
                         "group, since an intruder with any account has it already, or pass --anyway")  # fmt: skip
    if side.absent:
        unknown.append("a role that a binding names is not there or was not read")
    verdict = "not-determined" if unknown else "not-harmless" if harm else "harmless"
    return {"schema": "kube-noob.decoy/1", "verdict": verdict, "may": rights.phrase(more),
            "decoy": f"{ns}/{name}", "secret": f"{ns}/{name}-token", "objects": objects(ns, name), "finders": finders,
            "source": world.source, "notDetermined": unknown}  # fmt: skip


def _harmless(a: rights.Atom) -> bool:
    if a.url:
        return a.verb in {"get", "head"} and a.url.startswith(_PLAIN)
    return a.group in {"authorization.k8s.io", "authentication.k8s.io"} and a.resource.startswith("self")


def _finders(side: rights._Side, ns: str) -> list[str]:
    """Who may read Secrets of the namespace: they are the ones whose loss the decoy shows."""
    asked = rights.Atom(ns, "get", "", "secrets")
    out = set()
    for key, binding in side.bindings.items():
        if key[1] in {"", ns} and any(r.covers(asked) for r in side.rules_by(key)):
            out |= {str(s) for s in rights._subjects(binding, key[1])}
    return sorted(out)


# -- asking the log ------------------------------------------------------------------------------------------------


@dataclass
class _Seen:
    used: list[Obj] = field(default_factory=list)  # a request with the decoy's own token
    read: list[Obj] = field(default_factory=list)  # the Secret read by its name, or a token made for the account
    listed: dict[str, int] = field(default_factory=dict)  # who read a list with the Secret in it
    expected: dict[str, int] = field(default_factory=dict)  # your own tools that read it by its name
    tests: list[dt.datetime] = field(default_factory=list)
    made: dt.datetime | None = None  # when the Secret was made, where the log has that


def _look(lines: Iterable[str], ns: str, name: str, testers: set[str], expected: set[str]) -> _Seen:
    out, user, secret = _Seen(), f"system:serviceaccount:{ns}:{name}", f"{name}-token"
    seen: set[tuple[tuple[str, str], str]] = set()
    made: list[tuple[dt.datetime, Obj]] = []
    for line in lines:
        if "secrets" not in line and name not in line:
            continue
        start = line.find("{")
        try:
            body = loads_bounded(line[start:]) if start >= 0 else None
        except (ValueError, RecursionError):
            continue  # counted by the reader of the whole log
        for item in runtime._unwrapped(body):
            if not isinstance(item, dict) or not isinstance(item.get("verb"), str):
                continue
            e = runtime._event(item)
            if (e.request, e.what) in seen:  # one request is written once for each stage
                continue
            who = e.authenticated or e.user
            if e.user and e.user != who:  # who says to be the tester is not the tester
                who = f"{who} as {e.user}"
            row = {
                "who": who, "pod": f"{e.token[0].split(':')[2]}/{e.token[1]}" if e.token[1] else "",
                "what": f"{e.verb} {e.what or e.uri}".strip(), "from": e.source, "at": e.at, "refused": e.refused,
            }  # fmt: skip
            if user in {e.authenticated, e.user}:
                out.used.append(row)
            elif e.authenticated in _OWN:
                continue
            elif (e.resource, e.ns, e.name) in {("secrets", ns, secret), ("serviceaccounts", ns, name)}:
                # Tools read and mark every account all day. Whoever takes this one away has found it.
                if e.resource == "serviceaccounts" and e.sub != "token" and e.verb != "delete":
                    continue
                if e.resource == "secrets" and e.verb == "create" and not e.refused and e.when is not None:
                    made.append((e.when, row))
                elif e.authenticated in testers:
                    if not e.refused and e.when is not None and e.resource == "secrets" and e.verb == "get":
                        out.tests.append(e.when)
                elif e.authenticated in expected:
                    out.expected[e.authenticated] = out.expected.get(e.authenticated, 0) + 1
                else:
                    out.read.append(row)
            elif e.resource == "secrets" and not e.name and e.ns in {"", ns} and e.verb in {"list", "watch"}:
                if not e.refused and e.authenticated not in expected | testers:
                    out.listed[e.authenticated] = out.listed.get(e.authenticated, 0) + 1
                continue
            else:
                continue
            seen.add((e.request, e.what))
    if made:
        # `kubectl apply` asks for it before it is there. Made a second time it is somebody's doing: who takes it away
        # and puts another in its place must not wipe out what was seen before.
        made.sort(key=lambda x: x[0])
        out.made = first = made[0][0]
        out.read = [x for x in out.read if (runtime._time(x["at"]) or first) >= first]
        out.read += [row for _, row in made[1:] if row["who"] not in testers | expected]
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
        if not any(sp.threshold for sp in log.spans):
            unknown.append("whether the log has gaps: it holds too few events to tell")
    touched = bool(seen.used or seen.read)
    return {
        "schema": "kube-noob.decoy/1", "decoy": f"{ns}/{name}", "secret": f"{ns}/{name}-token",
        "verdict": "touched" if touched else "not-determined" if unknown else "quiet",
        "used": sorted(seen.used, key=lambda x: x["at"]), "read": sorted(seen.read, key=lambda x: x["at"]),
        "listedBy": [{"who": k, "times": n} for k, n in sorted(seen.listed.items())],
        "expected": [{"who": k, "times": n} for k, n in sorted(seen.expected.items())], "tests": len(seen.tests),
        "since": _at(since) if since else None, "until": _at(log.last) if log.last else None, "notDetermined": unknown,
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
        lines.append("  no binding lets anybody read Secrets there: only an administrator would find it")
    lines += [f"  not determined: {x}" for x in r["notDetermined"]]
    secret = r["secret"].partition("/")
    lines += [
        "  nothing on it says what it is, and an intruder reads this too: keep the name to yourself, out of your "
        "repository",
        f"  then trip it once yourself: kubectl -n {secret[0]} get secret {secret[2]} -o name",
        f"  and ask: kube-noob decoy check {r['decoy']} --audit-log audit.log --tested-by YOU",
    ]
    return "\n".join(lines)


def text(r: Obj) -> str:
    says = {"touched": "somebody was there", "quiet": "nobody touched it, and the log would show it",
            "not-determined": "nobody is seen, and that is not enough to say nobody was there"}  # fmt: skip
    lines = [f"kube-noob decoy check: {r['verdict']}: {says[r['verdict']]}", f"  decoy: {r['decoy']}"]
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
    # A name in the log is chosen by whoever sent the request: it must not begin a line of its own.
    return "\n".join(x.replace("\r", " ").replace("\n", " ") for x in lines)


__all__ = ["DecoyError", "check", "exit_code", "made", "make", "text"]
