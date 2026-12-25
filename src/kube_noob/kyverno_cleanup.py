"""Kyverno's cleanup policies and its TTL label, as a dry run (G658).

A ``CleanupPolicy`` or ``ClusterCleanupPolicy`` has Kyverno's cleanup controller delete, on a schedule, every
resource it matches whose conditions hold; the label ``cleanup.kyverno.io/ttl`` has it delete one resource when its
time is up. kube-noob deletes nothing. This says what such a run would delete: for each object among the files, or
read from a cluster through the read-only allowlist, deleted, kept, or not determined, with the policy's conditions
worked out as Kyverno 1.19.2 works them out (`kyverno_vars`).

The controller's steps are followed in its order (``pkg/controllers/cleanup``): the kinds the policy matches, its
namespace for a namespaced policy, match and exclude with no user (it is no request), then the conditions with
``target`` as the object, ``all`` before ``any``. The policy's context is answered by the objects given. An error in a
condition keeps the object and is said, because Kyverno keeps it too and says so only in its log.

Two things are configuration of a Kyverno installation and not of the policy, and are left to the caller: the
namespaces its ``resourceFilters`` leave alone, and whether its service account may delete the kind at all.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from kube_noob import cel, vap
from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_context as kctx
from kube_noob import kyverno_generate as kg
from kube_noob import kyverno_jmespath as kj
from kube_noob import kyverno_lookup as kl
from kube_noob import kyverno_vars as kv

__all__ = ["dry_run", "exit_code", "is_cleanup"]

Obj = dict[str, Any]
TTL_LABEL = "cleanup.kyverno.io/ttl"
_VERSIONS = ("kyverno.io/v2", "kyverno.io/v2beta1")
_DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})\Z", re.ASCII)
_DATE_TIME = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2})(\d{2})(\d{2})Z\Z", re.ASCII)


def is_cleanup(o: Any) -> bool:
    return (
        isinstance(o, dict)
        and o.get("kind") in {"CleanupPolicy", "ClusterCleanupPolicy"}
        and o.get("apiVersion") in _VERSIONS
        and isinstance(o.get("spec"), dict)
    )


@dataclass
class Row:
    policy: str
    object: str
    #: delete, keep, error (Kyverno's own, and it keeps the object), refused (not determined here)
    outcome: str
    reason: str = ""


def _blocks(part: Any) -> list[Any]:
    part = part if isinstance(part, dict) else {}
    return [*(part.get("any") or []), *(part.get("all") or []), part]


def _context_refusal(context: Any) -> str:
    """Why the context of a policy is not followed, or ''. Kyverno loads an entry when a condition first names it, and
    keeps it for every object of the run: one that reads the object would be about the first object it asked."""
    if not context:
        return ""
    try:
        entries = kl.Names.of(kv.Partial({}, {}), kl.Lookup(kg.FileSource([])), context).entries
    except (kv.NotFollowed, kv.KyvernoError) as exc:
        return f"a context: {exc}"
    for e in entries:
        if e.kind not in {"variable", "configMap", "apiCall"}:
            return f"the context entry {e.name[:40]!r} ({e.kind}), which asks more than the API server"
        texts = list(kctx._queries(e.kind, e.said))
        about = [w for w in ("target", "request", "images") if any(kj.mentions(t, w) for t in texts)]
        if about:
            return (f"the context entry {e.name[:40]!r}, which reads {about[0]}: Kyverno loads it once, for the first "
                    "object it asks about, and keeps it for the others of the run")  # fmt: skip
    return ""


def static_refusal(policy: Obj, namespace: str = "") -> str:
    """Why this policy is not followed for any object, or ''."""
    spec = policy["spec"]
    if policy.get("kind") == "CleanupPolicy" and not (kg._meta(policy).get("namespace") or namespace):
        return ("a CleanupPolicy without a namespace in its file: it deletes in the one namespace it is applied "
                "to, so say which with -n")  # fmt: skip
    if why := _context_refusal(spec.get("context")):
        return why
    match, exclude = spec.get("match"), spec.get("exclude")
    for part, word in ((match, "match"), (exclude, "exclude")):
        if part is None and word == "exclude":
            continue
        # A cleanup policy's match is `any` or `all` and nothing else (kyverno.io/v2beta1 MatchResources). With
        # neither, Kyverno's check finds nothing to object to: such a match takes, such an exclude spares, everything.
        if not isinstance(part, dict) or set(part) - {"any", "all"} or not (part.get("any") or part.get("all")):
            return f"{'a' if word == 'match' else 'an'} {word} that is not written as any or all"
    for block in [*_blocks(match), *_blocks(exclude)]:
        if not isinstance(block, dict):
            return "a match that is no map"
        resources = block.get("resources")
        if isinstance(resources, dict) and resources.get("operations"):
            return "a match on operations, which a cleanup run has none of"
        if isinstance(resources, dict) and any("*" in str(k) or "?" in str(k) for k in resources.get("kinds") or []):
            return (
                "a kind with a wildcard: the cleanup controller lists by kind, and what it lists for one is not known"
            )
        if any(block.get(k) for k in ("subjects", "roles", "clusterRoles")):
            return "a match on who asks, which a cleanup run has nobody for"
    if isinstance(exclude, dict) and not exclude.get("all") and not match.get("all"):
        both_any = bool(match.get("any")) and bool(exclude.get("any"))
        if both_any and any(a == b for a in match["any"] for b in exclude["any"]):
            return "a match and an exclude that are the same, which Kyverno does not take"
        if not both_any:
            return "an exclude beside a match that is not written the same way (any), which Kyverno does not take"
    conditions = spec.get("conditions")
    if conditions is not None and not isinstance(conditions, dict):
        return "conditions that are no map of any and all"
    return ""


def _one(
    policy: Obj, obj: Obj, source: kg.Source, now: str | None, skip: tuple[str, ...], namespace: str = "",
    complete: bool = False,
) -> Row | None:  # fmt: skip
    spec = policy["spec"]
    name = str(kg._meta(policy).get("name") or "")
    space = str(kg._meta(policy).get("namespace") or namespace) if policy.get("kind") == "CleanupPolicy" else ""
    row = Row(name, kg._where(obj), "refused")
    where = vap.resource_of(obj)
    try:
        rule = {"match": spec.get("match"), "exclude": spec.get("exclude") or None}
        try:
            expression = kc.match_expression(rule, kc._Where(operation="CREATE"), space)
        except kc.Refused as exc:
            raise kv.NotFollowed(f"a match with {exc}") from exc
        if expression == "false":
            return None
        if expression != "true":
            in_space = None
            if where[3] and kg._meta(obj).get("namespace"):
                in_space = source.space(str(kg._meta(obj)["namespace"]))
            asked = vap.Request(object=kg.stored(obj, source.live), namespace=in_space, user={})
            names = vap._names(asked, where, None, declared=False)
            try:
                if not cel.evaluate(expression, names):
                    return None
            except cel.Unsupported as exc:
                raise kv.NotFollowed(f"a match that reads {exc}") from exc
            except cel.CelError as exc:
                raise kv.NotFollowed(f"a match that could not be worked out: {exc}") from exc
        if kg._meta(obj).get("namespace") in skip or (
            obj.get("kind") == "Namespace" and kg._meta(obj).get("name") in skip
        ):
            row.outcome, row.reason = "keep", "the namespace is one Kyverno is told to leave alone"
            return row
        conditions = spec.get("conditions")
        if conditions is None:
            row.outcome = "delete"
            return row
        request = {"namespace": str(kg._meta(obj).get("namespace") or "")}
        hidden = {"images": "the images variable, which Kyverno works out from the pod"}
        context = kv.Partial(
            {"target": kg.held(obj, source.live, True, "the object"), "request": request}, hidden, "the context"
        )
        try:
            met = kv.at_both_ends(
                now,
                lambda at: kv.holds(
                    conditions,
                    kl.Names.of(context, kl.Lookup(source, complete, at, space), spec.get("context")),
                    "", at, all_first=True,
                ),
            )  # fmt: skip
        except kv.KyvernoError as exc:
            row.outcome, row.reason = "error", f"Kyverno fails on a condition and keeps the object: {exc}"[:300]
            return row
        row.outcome, row.reason = ("delete", "") if met else ("keep", "the conditions do not hold")
    except kv.NotFollowed as exc:
        row.outcome, row.reason = "refused", str(exc)
    except RecursionError:
        row.outcome, row.reason = "refused", "a policy or an object nested too deeply to follow"
    return row


def _ttl(obj: Obj, live: bool, now: str | None) -> Row | None:
    """The TTL label (``pkg/controllers/ttl``): a duration from when the object was made, or a date."""
    labels = kg._meta(obj).get("labels")
    if not isinstance(labels, dict) or TTL_LABEL not in labels:
        return None
    text = str(labels[TTL_LABEL])
    row = Row(f"the label {TTL_LABEL}={text[:40]}", kg._where(obj), "refused")
    try:
        if kg._meta(obj).get("deletionTimestamp"):
            row.outcome, row.reason = "keep", "it is being deleted already"
            return row
        if now is None:
            raise kv.NotFollowed("the time of the run, which no file says")
        at = kv._instant(kv._time(now))
        ns = kv._duration(text)
        if ns is not None:
            made = kg._meta(obj).get("creationTimestamp")
            if not isinstance(made, str):
                why = (
                    "the object has no creationTimestamp" if live else "the file does not hold when the object was made"
                )
                raise kv.NotFollowed(why)
            due = kv._instant(kv._time(made)) + ns
        else:
            m = _DATE_TIME.match(text) or _DATE.match(text)
            if m is None:
                raise kv.NotFollowed(
                    "a TTL that is neither a duration of Go nor a date (2006-01-02, 2006-01-02T150405Z): "
                    "days and weeks are read by a library that is not at hand"
                )
            parts = [int(g) for g in m.groups()] + [0, 0, 0]
            stamp = f"{parts[0]:04d}-{parts[1]:02d}-{parts[2]:02d}T{parts[3]:02d}:{parts[4]:02d}:{parts[5]:02d}Z"
            due = kv._instant(kv._time(stamp))
        row.outcome, row.reason = ("delete", "its time is up") if at > due else ("keep", "its time is not up")
    except kv.KyvernoError as exc:
        row.outcome, row.reason = "keep", f"Kyverno cannot read the label and never deletes by it: {exc}"[:200]
    except kv.NotFollowed as exc:
        row.outcome, row.reason = "refused", str(exc)
    return row


def dry_run(
    policies: Iterable[Any],
    source: kg.Source,
    now: str | None = None,
    skip_namespaces: tuple[str, ...] = (),
    ttl: bool = True,
    namespace: str = "",
    complete: bool = False,
) -> dict[str, Any]:
    """What each cleanup policy, and the TTL label, would delete at a run at ``now`` (RFC 3339).

    ``namespace`` is where a namespaced CleanupPolicy is applied whose file names none. From files the TTL label
    is looked for on every object; in a cluster on the objects the policies had read, and the rest is said to be
    not read, because no list of every kind is made. ``ttl=False`` leaves the label out altogether. ``complete`` says
    that the files hold every object of the kinds a policy looks up."""
    found = [p for p in policies if is_cleanup(p)]
    rows: list[Row] = []
    listed: list[Obj] = []
    unread = list(source.passed)
    seen: dict[str, Obj] = {}
    for policy in found:
        refusal = static_refusal(policy, namespace)
        matched = 0
        if refusal:
            # A policy that is not followed is nobody's answer, whether or not it would have matched anything.
            unread.append(f"{kg._meta(policy).get('name')}: not followed: {refusal}")
        else:
            kinds = sorted({str(k) for block in _blocks(policy["spec"].get("match")) if isinstance(block, dict)
                            for k in (block.get("resources") or {}).get("kinds") or []})  # fmt: skip
            try:
                objects = source.triggers(kinds)
            except kg.Unread as exc:
                objects = []
                unread.append(f"{kg._meta(policy).get('name')}: {exc}")
            for obj in objects:
                seen.setdefault(kg._where(obj) + "|" + str(obj.get("apiVersion")), obj)
                asked = [_one(policy, o, source, now, skip_namespaces, namespace, complete)
                         for o in source.readings(obj)]  # fmt: skip
                row = asked[0]
                if (row and row.outcome) != (asked[-1] and asked[-1].outcome):
                    row = Row(str(kg._meta(policy).get("name") or ""), kg._where(obj), "refused", kg.SCOPE_UNTOLD)
                if row is not None:
                    matched += 1
                    rows.append(row)
        listed.append({"policy": str(kg._meta(policy).get("name") or ""), "kind": policy.get("kind"),
                       "schedule": str(policy["spec"].get("schedule") or ""), "matched": matched,
                       "refused": refusal})  # fmt: skip
    if ttl:
        for obj in seen.values() if source.live else source.triggers([]):
            row = _ttl(obj, source.live, now)
            if row is not None:
                rows.append(row)
        if source.live:
            unread.append(
                f"the label {TTL_LABEL} is looked for on the objects the policies given name; on every other kind "
                "of the cluster it is not read (leave the label out of the answer with --no-ttl)"
            )
    counts = {"delete": 0, "keep": 0, "error": 0, "refused": 0}
    for row in rows:
        counts[row.outcome] += 1
    summary = {
        "policies": len(found),
        "at": now,
        "wouldDelete": counts["delete"],
        "kept": counts["keep"],
        "errors": counts["error"],
        "notDetermined": counts["refused"] + len(unread),
        "source": source.described,
    }
    return {"summary": summary, "policies": listed, "rows": rows, "unread": unread}


def exit_code(report: dict[str, Any]) -> int:
    """0 every object is answered; 1 Kyverno has an error on one (and keeps it, saying so only in its log); 5
    neither, and one is not determined."""
    summary = report["summary"]
    return 1 if summary["errors"] else 5 if summary["notDetermined"] else 0
