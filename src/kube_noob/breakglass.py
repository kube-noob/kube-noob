"""``kube-noob rhacs break-glass``: break-glass that needs a ticket and a time, and ends by itself (G742).

The annotation ``admission.stackrox.io/break-glass`` lets a workload past every policy of RHACS, whatever it says and
for as long as it is there. Nobody takes it away. This writes one admission policy that the API server asks itself:

- whoever sets it names a ticket, says until when, and is in one of the groups that may;
- that time is at most so many hours ahead;
- when it is over, nothing of the workload can be changed while the annotation is there. Without it RHACS is asked
  again, as if it had never been.

An admission policy has no clock. A new object has the time at which it was made, and in a change the API server writes
down who changed which field, and when: the newest of these times that the old object had not is now. A change that only
takes fields away writes no time. Then it is not known what time it is, and it is refused with that reason. So is a
second change by the same program within one second, which looks the same.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from kube_noob.errors import ConfigError
from kube_noob.rhacs_bypass import _RESOURCES, KEY, UNTIL
from kube_noob.rhacs_enforce import _ACCOUNT, _BLESSED, lit

Obj = dict[str, Any]
NAME = "kube-noob-break-glass"
_RFC3339 = r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$"
MOST = 720  # hours


def _annotations(of: str) -> str:
    return f"(has({of}.metadata.annotations) ? {of}.metadata.annotations : {{}})"


def documents(ticket: str, hours: int, groups: Sequence[str], action: str = "Deny") -> list[Obj]:
    """The policy and its binding. ``ticket`` is a pattern that RE2 takes."""
    if not 1 <= hours <= MOST:
        raise ConfigError(f"--hours is a number from 1 to {MOST}")
    if not ticket:
        raise ConfigError("--ticket is a pattern, such as '^(INC|CHG)-[0-9]+$'")
    same = ("o.manager == m.manager && o.operation == m.operation && has(o.time) && o.time == m.time && "
            "(has(o.subresource) ? o.subresource : '') == (has(m.subresource) ? m.subresource : '')")  # fmt: skip
    variables = [
        ("notes", _annotations("object")),
        ("were", f"oldObject == null ? {{}} : {_annotations('oldObject')}"),
        ("until", f"{lit(UNTIL)} in variables.notes ? variables.notes[{lit(UNTIL)}] : ''"),
        ("dated", f"variables.until.matches({lit(_RFC3339)})"),
        # Whether this request is the one that sets it, or only changes something else under it
        ("sets", f"!({lit(KEY)} in variables.were) || variables.were[{lit(KEY)}] != variables.notes[{lit(KEY)}] || "
                 f"!({lit(UNTIL)} in variables.were) || variables.were[{lit(UNTIL)}] != variables.until"),
        ("old", "oldObject != null && has(oldObject.metadata.managedFields) ? oldObject.metadata.managedFields : []"),
        ("fields", "has(object.metadata.managedFields) ? object.metadata.managedFields.filter(m, has(m.time)) : []"),
        ("fresh", f"variables.fields.filter(m, !variables.old.exists(o, {same})).map(m, timestamp(m.time))"),
        ("all", "variables.fields.map(m, timestamp(m.time))"),
        # Whoever sets the annotation writes a field, so there is a time of now. It has no parts of a second, and is the
        # one of before when both were in the same.
        ("times", "oldObject == null ? [timestamp(object.metadata.creationTimestamp)] : variables.fresh.size() > 0 ? "
                  "variables.fresh : variables.sets ? variables.all.filter(t, variables.all.all(u, u <= t)) : []"),
        ("idle", "oldObject != null && !variables.sets && object.spec == oldObject.spec && "
                 "variables.notes == variables.were"),
        ("groups", "has(request.userInfo.groups) ? request.userInfo.groups : []"),
    ]  # fmt: skip
    end = "timestamp(variables.until)"
    checks = [
        (f"!variables.sets || variables.notes[{lit(KEY)}].matches({lit(ticket)})",
         f"break-glass needs a ticket: {KEY} has to match {ticket}"),
        ("variables.dated", f"break-glass needs an end: set {UNTIL} to a time such as 2027-01-02T18:00:00Z"),
        ("variables.idle || variables.times.size() > 0",
         "break-glass: this change only takes fields away, so the API server wrote no time and it is not known whether "
         "break-glass is over. Change something else with it, or take the annotation away. After another change in the "
         "same second, try again"),
        (f"variables.idle || !variables.dated || variables.times.all(t, t < {end})",
         f"break-glass is over: take {KEY} away, and RHACS is asked again"),
        (f"!variables.sets || !variables.dated || variables.times.all(t, {end} - t <= duration('{hours}h'))",
         f"break-glass lasts {hours} hours at most: {UNTIL} is later than that"),
    ]  # fmt: skip
    if groups:
        checks.append((f"!variables.sets || variables.groups.exists(g, g in {json.dumps(list(groups))})",
                       f"break-glass is for {', '.join(groups)}"))  # fmt: skip
    rules: dict[str, list[str]] = {}
    for group, resource in _RESOURCES:
        rules.setdefault(group, []).append(resource)
    user = "(has(request.userInfo.username) ? request.userInfo.username : '')"
    who = "(has(request.userInfo.groups) ? request.userInfo.groups : [])"
    labels = {"app.kubernetes.io/managed-by": "kube-noob"}
    policy = {
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicy",
        "metadata": {"name": NAME, "labels": labels},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": [
                {"apiGroups": [g], "apiVersions": ["*"], "operations": ["CREATE", "UPDATE"], "resources": r}
                for g, r in rules.items()]},
            "matchConditions": [
                {"name": "has-break-glass", "expression": f"{lit(KEY)} in {_annotations('object')}"},
                # What is being deleted only loses its finalizers, and that has to go on.
                {"name": "not-going", "expression": "!has(object.metadata.deletionTimestamp)"},
                # The controllers go on with what is there: a ReplicaSet has the annotations of its Deployment.
                {"name": "not-by-the-system", "expression": f"!({user}.matches({lit(_ACCOUNT)}) || {user} in "
                                                            f"{json.dumps(_BLESSED)} || 'system:nodes' in {who})"},
            ],
            "variables": [{"name": n, "expression": e} for n, e in variables],
            "validations": [{"expression": e, "message": m, "reason": "Forbidden"} for e, m in checks],
        },
    }  # fmt: skip
    binding = {
        "apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
        "metadata": {"name": NAME, "labels": labels},
        "spec": {"policyName": NAME, "validationActions": [action]},
    }  # fmt: skip
    return [policy, binding]
