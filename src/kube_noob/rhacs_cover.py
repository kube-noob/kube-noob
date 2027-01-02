"""For each policy of RHACS: what answers it without Central, and what can stop it (G732).

The policies are the product of somebody's work, and the question before leaving Central out is which of them still
mean something. This goes through them and says what has to be given for an answer, and what stands in for Central's
own blocking. Both are worked out from the code that answers and that writes the guards, and not from a list.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import replace
from typing import Any

from kube_noob import rhacs_enforce, rhacs_kill, rhacs_run, sanitize
from kube_noob import rhacs_engine as eng

Obj = dict[str, Any]

MANIFESTS = "manifests (-f)"
WHOLE = "all Services, Routes, NetworkPolicies and roles of the cluster (-f, --complete)"
REPORT = "a scanner's report of the image (-r)"
CENTRAL = "Central's own answer about the image (-r, GET /v1/images/ID)"
LISTED = "a report that lists every package (-r, trivy --list-all-pkgs)"
KEV = "CISA's list (--kev)"
SCORES = "a report with EPSS (-r, Grype or Central)"
EVENTS = "Tetragon's events (--events)"
FILES = "Tetragon's events of file hooks (--events, rhacs enforce --tetragon)"
LEARNED = "an earlier export of the events (--learned)"
FLOWS = "Hubble's flows and an earlier export of them (--flows, --learned-flows)"
AUDIT = "the API server's audit log (--audit-log)"

_OF_IMAGE = {
    "Image Signature Verified By": CENTRAL, "Days Since CVE Was First Discovered In Image": CENTRAL,
    "Days Since CVE Was First Discovered In System": CENTRAL, "Days Since CVE Fix Was Available": CENTRAL,
    "Image Component": LISTED, "CISA KEV": KEV, "EPSS": SCORES,
}  # fmt: skip


def needs(p: eng.Policy) -> list[str]:
    """What has to be given for the policy to be answered yes or no."""
    out: list[str] = []
    for s in p.sections:
        for q in s.queries:
            c = eng.CRITERIA[q.name]
            if c.image:
                out += [REPORT, KEV] if q.name == "CISA KEV" else [_OF_IMAGE.get(q.name, REPORT)]
            elif eng.FILE in c.kinds:
                out.append(FILES)
            elif q.name == "Unexpected Process Executed":
                out += [EVENTS, LEARNED]
            elif eng.PROCESS in c.kinds:
                out.append(FILES if s.files else EVENTS)
            elif eng.FLOW in c.kinds:
                out.append(FLOWS)
            elif eng.KUBE in c.kinds or eng.AUDITED in c.kinds:
                out.append(AUDIT)
            else:
                out.append(WHOLE if q.label in eng._NEEDS else MANIFESTS)
    if p.layers and any(s.image for s in p.sections):
        out.append(CENTRAL)
    if "DEPLOY" in p.stages or ("RUNTIME" in p.stages and p.source == eng.WORKLOAD and (p.scopes or p.exclusions)):
        out.append(MANIFESTS)
    found = list(dict.fromkeys(out))
    return [x for x in found if not (x == MANIFESTS and WHOLE in found) and not (x == REPORT and CENTRAL in found)]


def _only_images(p: eng.Policy, why: str, cluster: str) -> bool:
    """Whether the images are all that keeps it from being written: the rest of each section can be."""
    if "(-r" not in why:
        return False
    rest = [replace(s, queries=tuple(q for q in s.queries if q.name not in s.image), image=()) for s in p.sections]
    try:
        rhacs_enforce.compile_policy(replace(p, sections=tuple(s for s in rest if s.queries)), cluster=cluster,
                                     action="Deny")  # fmt: skip
    except (rhacs_enforce.CannotCarry, eng.Unsettled):
        return False
    return True


def guard(p: eng.Policy, cluster: str = "") -> tuple[str, str]:
    """What stops what the policy is about, and what has to be said of it: a word of the summary, and why."""
    if rhacs_kill.is_runtime(p):
        if p.source == eng.NODE or any(s.files for s in p.sections):
            return "none", "Tetragon tells of the file, and nothing here stops it"
        try:
            rhacs_kill.compile_process(p, kill=True)
            return "tracing policy", "rhacs enforce --tetragon --action Deny"
        except rhacs_enforce.CannotCarry as exc:
            first = str(exc)
        try:
            made = rhacs_kill.compile_process(p, kill=True, partly=True)
            gone = [n.removeprefix("not in it: ") for n in made.notes if n.startswith("not in it: ")]
            how = "rhacs enforce --tetragon --partly --action Deny"
            return "tracing policy, in part", f"{how}; without {'; '.join(gone)}"
        except rhacs_enforce.CannotCarry:
            return "none", first
    try:
        rhacs_enforce.compile_policy(p, cluster=cluster, action="Deny")
        return "admission policy", "rhacs enforce --action Deny"
    except (rhacs_enforce.CannotCarry, eng.Unsettled) as exc:
        why = str(exc)
    if _only_images(p, why, cluster):
        return "list of images", "rhacs enforce -r REPORT --action Deny: the images of the reports that violate it"
    try:
        rhacs_enforce.compile_policy(p, cluster=cluster, action="Deny", pods=True)
        return "admission policy", "rhacs enforce --action Deny --exclude-by-pod-name"
    except (rhacs_enforce.CannotCarry, eng.Unsettled):
        return "none", why


def report(ps: rhacs_run.Policies, cluster: str = "") -> Obj:
    rows = []
    for p in ps.held:
        dead = [n for s in p.sections for n in s.never]
        how, why = guard(p, cluster)
        never = len([s for s in p.sections if s.never]) == len(p.sections)
        rows.append({
            "policy": p.name, "severity": rhacs_run._severity(p), "stages": list(p.stages),
            "command": "rhacs runtime" if "RUNTIME" in p.stages else "rhacs check" if "DEPLOY" in p.stages
            else "rhacs image",
            "needs": needs(p), "guard": how, "how": why,
            **({"neverFires": f"no value of {', '.join(dict.fromkeys(dead))} can match"} if never else {}),
        })  # fmt: skip
    count = Counter(r["guard"] for r in rows)
    return {
        "command": "rhacs coverage",
        "summary": {"policies": len(rows), "answered": sum("neverFires" not in r for r in rows),
                    "guarded": sum(v for k, v in count.items() if k != "none"), "guards": dict(sorted(count.items()))},
        "policies": rows, "refused": ps.refused,
        "leftOut": {"disabled": len(ps.disabled)},
        "limits": ["Central deletes a pod and scales a workload to nothing after the fact. These guards stop the "
                   "request or the program, and what runs already is left alone",
                   "a list of images is as old as the reports it was made from"],
    }  # fmt: skip


def exit_code(r: Obj) -> int:
    if any("neverFires" in x for x in r["policies"]):
        return 1
    return 5 if r["refused"] or not r["policies"] else 0


def text(r: Obj) -> str:
    out = []
    for x in r["policies"]:
        out.append(f"{x['policy']} ({x['severity'] or 'no severity'})")
        out.append(f"    never fires: {x['neverFires']}" if "neverFires" in x else
                   f"    {x['command']} with {' and '.join(x['needs']) or 'nothing'}")  # fmt: skip
        out.append(f"    {'no guard' if x['guard'] == 'none' else x['guard']}: {x['how']}")
    out += [f"StackRox would not run: {x['policy']}: {x['why']}" for x in r["refused"]]
    s = r["summary"]
    kinds = ", ".join(f"{n} by {k}" for k, n in s["guards"].items() if k != "none")
    out.append(f"{s['policies']} policies: {s['answered']} can be answered without Central, {s['guarded']} can be "
               f"blocked without it ({kinds or 'none'})")  # fmt: skip
    if r["leftOut"]["disabled"]:
        out.append(f"note: {r['leftOut']['disabled']} disabled policies are left out (--disabled)")
    out += [f"note: {x}" for x in r["limits"]]
    return "\n".join(("    " if x.startswith("    ") else "") + sanitize.one_line(x) for x in out)
