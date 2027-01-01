"""The portal's questions: what each asks for, the command it becomes, and its answer in plain words (G721).

The verdict is the command's own, from its exit code, and never worked out anew: the portal may only make it stricter.
``not-determined`` is an answer of its own. It is never shown, counted or written as fine: ``safe`` is then None.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import csv
import hashlib
import io
import json
import re
import shlex
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from kube_noob import __version__, sanitize
from kube_noob.errors import KubeNoobError
from kube_noob.portal import runner, scrub
from kube_noob.portal.store import Store

Obj = dict[str, Any]
ALLOW, DENY, OPEN = "allow", "deny", "not-determined"
TOLD = "explained"  # an error was explained: that says nothing about whether something is safe
SAFE: dict[str, bool | None] = {ALLOW: True, DENY: False, OPEN: None, TOLD: None}
LOOKS = ("file", "cve", "packets", "breakin")  # these look for something: to find nothing is not to be safe
MAX_FILE = 20 * 1024 * 1024
MAX_TEXT = 200_000
STALE_DAYS = 7
MAX_ITEMS = 2000


class Asked(KubeNoobError):
    """The question is not complete or not one. The message is for the person who asked."""


@dataclass(frozen=True)
class Field:
    name: str
    label: str
    kind: str = "text"  # text, long, file, choice, yes, cluster
    help: str = ""
    required: bool = False
    options: tuple[tuple[str, str], ...] = ()


@dataclass
class Call:
    args: list[str]
    files: dict[str, bytes]
    shown: dict[str, str] = field(default_factory=dict)  # the portal's file name -> what the client called it
    cluster: Obj | None = None
    online: bool = False


@dataclass(frozen=True)
class Check:
    id: str
    title: str  # the question on the first page
    lead: str
    button: str
    fields: tuple[Field, ...]
    call: Callable[[Mapping[str, str], Mapping[str, tuple[str, bytes]]], Call]
    read: Callable[[Obj, int], Obj]
    more: bool = False  # under "More questions"


# -- from a form to a command --------------------------------------------------------------------------------------

_NAMESPACE = re.compile(r"[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
_VERSION = re.compile(r"\d{1,2}\.\d{1,3}\Z")


def _file(files: Mapping[str, tuple[str, bytes]], fields: Mapping[str, str], name: str) -> tuple[str, bytes] | None:
    """What was uploaded under this name, or pasted into the box beside it."""
    got = files.get(name)
    if got and got[1].strip():
        if len(got[1]) > MAX_FILE:
            raise Asked(f"a file may have {MAX_FILE // 1024 // 1024} MB")
        return got
    pasted = fields.get(f"{name}_text", "")
    if pasted.strip():
        if len(pasted) > MAX_TEXT:
            raise Asked("that is a lot of text: upload it as a file")
        return "pasted.yaml", pasted.encode("utf-8", "replace")
    return None


def _needed(got: tuple[str, bytes] | None, what: str) -> tuple[str, bytes]:
    if got is None:
        raise Asked(f"choose {what}, or paste it")
    return got


def _change(fields: Mapping[str, str], files: Mapping[str, tuple[str, bytes]]) -> Call:
    label, body = _needed(_file(files, fields, "change"), "the file with your change")
    verb = {"apply": "apply", "delete": "delete"}.get(fields.get("do", "apply"))
    if verb is None:
        raise Asked("say whether you apply it or delete what it names")
    ns = fields.get("namespace", "").strip()
    if ns and not _NAMESPACE.match(ns):
        raise Asked("that is no name of a namespace: small letters, digits and dashes")
    command = f"kubectl {f'-n {ns} ' if ns else ''}apply -f change.yaml"
    if verb == "delete":
        command = _deletes(body, ns)
    args, held = ["plan", "-f", "cluster.yaml"], {"change.yaml": body}
    now = _file(files, fields, "cluster")
    if now is None and not fields.get("saved"):
        raise Asked("give what runs now: a cluster you saved, or an export. Without it nobody can say what would stop")
    if now is not None:
        held["cluster.yaml"] = now[1]
        if fields.get("whole") == "yes":
            args.append("--complete")
    return Call([*args, command], held, {"change.yaml": label, "cluster.yaml": now[0] if now else ""})


_NAME = re.compile(r"[a-z0-9]([-a-z0-9.:]{0,251}[a-z0-9])?\Z")
_KIND = re.compile(r"[A-Za-z][A-Za-z0-9]{0,62}\Z")


def _deletes(body: bytes, ns: str) -> str:
    """`kubectl delete -f` as the objects it names, which is what it does."""
    from kube_noob.yamlio import load_documents

    names, spaces = [], set()
    for d in load_documents(body.decode("utf-8", "replace")):
        o = d.data
        meta = o.get("metadata") if isinstance(o, dict) else None
        kind, name = (o.get("kind"), meta.get("name")) if isinstance(o, dict) and isinstance(meta, dict) else ("", "")
        if not _KIND.match(str(kind)) or not _NAME.match(str(name)):
            raise Asked(
                "I cannot read the kind and the name of everything in the file, so I cannot say what it deletes"
            )
        names.append(f"{str(kind).lower()}/{name}")
        if isinstance(meta, dict) and meta.get("namespace"):
            spaces.add(str(meta["namespace"]))
    if not names:
        raise Asked("the file names nothing to delete")
    if ns:
        spaces.add(ns)
    if len(spaces) > 1 or not all(_NAMESPACE.match(x) for x in spaces):
        raise Asked("the file names objects of more than one namespace: ask for one namespace at a time")
    return f"kubectl delete {''.join(f'-n {x} ' for x in spaces)}{' '.join(names)}"


def _manifest(fields: Mapping[str, str], files: Mapping[str, tuple[str, bytes]]) -> Call:
    label, body = _needed(_file(files, fields, "file"), "the file")
    args = ["audit", "-f", "file.yaml", "--platform", _pick(fields, "platform", ("kubernetes", "openshift"))]
    if version := fields.get("version", "").strip():
        if not _VERSION.match(version):
            raise Asked("give the version as two numbers, such as 1.35")
        args += ["--version", version]
    return Call(args, {"file.yaml": body}, {"file.yaml": label})


def _pick(fields: Mapping[str, str], name: str, allowed: tuple[str, ...]) -> str:
    got = fields.get(name) or allowed[0]
    if got not in allowed:
        raise Asked(f"{name} is one of {', '.join(allowed)}")
    return got


def _upgrade(fields: Mapping[str, str], files: Mapping[str, tuple[str, bytes]]) -> Call:
    now = _file(files, fields, "cluster")
    if now is None and not fields.get("saved"):
        raise Asked("give what runs now: a cluster you saved, or an export with the nodes in it")
    args = ["rehearse", "-f", "cluster.yaml"] + (["--complete"] if now and fields.get("whole") == "yes" else [])
    return Call(args, {"cluster.yaml": now[1]} if now else {}, {"cluster.yaml": now[0] if now else ""})


_CVE = re.compile(r"CVE-\d{4}-\d{4,19}\Z")
_IMAGE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,499}\Z")


def _fix(fields: Mapping[str, str], files: Mapping[str, tuple[str, bytes]]) -> Call:
    cve = fields.get("cve", "").strip().upper()
    if not _CVE.match(cve):
        raise Asked("give the number of the security hole, such as CVE-2026-1234")
    old, new = (fields.get(k, "").strip() for k in ("old", "new"))
    if not _IMAGE.match(old) or not _IMAGE.match(new):
        raise Asked("give both images by their whole name, such as registry.example.com/web:1.4")
    now = _file(files, fields, "cluster")
    if now is None and not fields.get("saved"):
        raise Asked("give what runs now: a cluster you saved, or an export")
    args = ["vuln", "patch", cve, "--to", f"{old}={new}", "-f", "cluster.yaml"]
    if now and fields.get("whole") == "yes":
        args.append("--complete")
    return Call(args, {"cluster.yaml": now[1]} if now else {}, {"cluster.yaml": now[0] if now else ""})


def _cve(fields: Mapping[str, str], files: Mapping[str, tuple[str, bytes]]) -> Call:
    label, body = _needed(_file(files, fields, "image"), "the image's SBOM or scan report")
    args = ["vuln", "early", "-r", "image.json", "--live"] + (["--fresh"] if fields.get("fresh") == "yes" else [])
    return Call(args, {"image.json": body}, {"image.json": label}, online=True)


def _error(fields: Mapping[str, str], _files: Mapping[str, tuple[str, bytes]]) -> Call:
    said = fields.get("error", "")
    if not said.strip():
        raise Asked("paste the error, the events or the log")
    if len(said) > MAX_TEXT:
        raise Asked("that is a lot of text: paste the part with the error")
    return Call(["diagnose", "-f", "error.txt"], {"error.txt": said.encode("utf-8", "replace")}, {"error.txt": ""})


def _packets(fields: Mapping[str, str], files: Mapping[str, tuple[str, bytes]]) -> Call:
    label, body = _needed(_file(files, fields, "capture"), "the capture")
    now = _file(files, fields, "cluster")
    args, held = ["posture", "packets", "capture.pcap"], {"capture.pcap": body}
    if now is not None:
        held["cluster.yaml"] = now[1]
    if now is not None or fields.get("saved"):
        args += ["-f", "cluster.yaml"]
    return Call(args, held, {"capture.pcap": label, "cluster.yaml": now[0] if now else ""})


def _breakin(fields: Mapping[str, str], files: Mapping[str, tuple[str, bytes]]) -> Call:
    label, body = _needed(_file(files, fields, "programs"), "the log of programs")
    return Call(["posture", "investigate", "--events", "programs.log"], {"programs.log": body}, {"programs.log": label})


# -- from a result to plain words ----------------------------------------------------------------------------------


def _item(level: str, what: str, why: str = "", where: str = "", do: str = "") -> Obj:
    return {"level": level, "what": what, "why": why, "where": where, "do": do}


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


_BAD = {
    "blocks": "This would be blocked",
    "destroys": "Data would be deleted",
    "breaks": "This would stop working",
    "interrupts": "This would be interrupted",
    "strands": "These pods would wait for a machine that takes them",
    "refuses": "These new pods would be refused",
    "pushes": "These pods would be pushed out",
    "later": "This could not be made again once lost",
    "loses": "This would lose access that it uses",
    "grants": "This would give a right that leads to more",
    "opens": "This would take away protection",
    "undoes": "This takes back what somebody changed by hand",
}
_ALSO = {
    "fights": "Something else would undo this",
    "reduces": "This gets smaller",
    "stops": "These pods stop",
    "ends": "This ends",
}


def _read_plan(d: Obj, code: int) -> Obj:
    items = [_item("high", str(x), why) for key, why in _BAD.items() for x in d.get(key) or []]
    also = [_item("info", str(x), why) for key, why in _ALSO.items() for x in d.get(key) or []]
    gaps = [str(x) for x in d.get("notDetermined") or []]
    gaps += [f"{x.get('what')}: {x.get('why')}" for x in d.get("notRead") or [] if isinstance(x, dict)]
    n = len(items)
    said = {
        0: "Nothing that is running stops.",
        1: f"Do not apply this yet. {_count(n, 'thing goes', 'things go')} wrong.",
    }.get(code, "I cannot tell you that this is safe.")
    return {
        "sentence": said,
        "items": items + also,
        "unknown": gaps,
        "notes": [*(d.get("notes") or []), *(d.get("limits") or [])],
    }


def _read_patch(d: Obj, code: int) -> Obj:
    items = [
        _item(
            "high", f"{x.get('fixedImage') or x.get('image')} has the hole as well", "The new image does not close it"
        )
        if isinstance(x, dict)
        else _item("high", str(x), "The new image does not close it")
        for x in d.get("stillAffected") or []
    ]
    gaps = [str(x) for x in d.get("notDetermined") or []]
    fine = 0
    for w in d.get("workloads") or []:
        who = str(w.get("workload"))
        items += [
            _item("high", str(b), "This goes wrong while the new image rolls out", who) for b in w.get("breaks") or []
        ]
        gaps += [f"{who}: {x}" for x in w.get("notDetermined") or []]
        if w.get("managedBy"):
            items.append(_item("info", f"{w['managedBy']} sets {who} back", "Change the image in its repository", who))
        fine += w.get("verdict") == ALLOW
    n = len(d.get("workloads") or [])
    steps = [str(c) for k in ("commands", "commandsWithAGap") for c in d.get(k) or []]
    if steps:
        items.append(_item("info", "The commands, in the order that risks the least", "", "", " ; ".join(steps)))
    said = {
        0: f"The fix rolls out. {_count(n, 'workload gets', 'workloads get')} it, and nothing stops meanwhile."
        if n
        else "Nothing here runs that image.",
        1: f"Do not roll this fix out yet. {fine} of {_count(n, 'workload gets', 'workloads get')} through.",
    }
    return {
        "sentence": said.get(code, "I cannot tell you that the fix gets through."),
        "items": items,
        "unknown": gaps,
        "notes": [*(d.get("notes") or []), *(d.get("limits") or [])],
    }


def _read_rehearse(d: Obj, code: int) -> Obj:
    items = [
        _item(
            "high",
            f"PodDisruptionBudget {x.get('budget')} lets no pod go",
            "The upgrade would stop here",
            ", ".join(map(str, x.get("nodes") or [])),
            "Run one more copy of it, or let the budget spare one",
        )
        for x in d.get("never") or []
        if isinstance(x, dict)
    ]
    for key, level, why in (
        ("waits", "high", "The upgrade would wait here"),
        ("may", "medium", "This may hold it up"),
        ("interrupted", "medium", "This is away for a while"),
        ("slow", "low", "This is slow"),
    ):
        items += [_item(level, x if isinstance(x, str) else _flat(x), why) for x in d.get(key) or []]
    gaps = [str(x) for x in d.get("notDetermined") or []]
    gaps += [f"{x.get('what')}: {x.get('why')}" for x in d.get("notRead") or [] if isinstance(x, dict)]
    said = {0: "The upgrade gets to the end.", 1: "The upgrade would not get to the end as things are."}
    return {
        "sentence": said.get(code, "I cannot tell you that the upgrade gets through."),
        "items": items,
        "unknown": gaps,
        "notes": [*(d.get("notes") or []), *(d.get("limits") or [])],
    }


def _flat(x: Obj) -> str:
    return ", ".join(f"{k} {', '.join(map(str, v)) if isinstance(v, list) else v}" for k, v in x.items() if v)


_NO_SCHEMA = re.compile(r"No bundled schema for (\S+ \S+) \(([^)]+)\)")


def _read_audit(d: Obj, code: int) -> Obj:
    items = []
    for f in d.get("findings") or []:
        line = f", line {f['line']}" if f.get("line") else ""
        items.append(
            _item(
                str(f.get("severity")),
                str(f.get("title")),
                str(f.get("message") or ""),
                f"{f.get('resource')}{line}",
                str(f.get("remediation") or ""),
            )
        )
    bad = sum(i["level"] in ("high", "critical") for i in items)
    gaps = [
        f"{x.get('kind') or x.get('resource') or 'an object'} {x.get('name') or ''}: "
        f"{x.get('reason') or x.get('why') or 'no rule reads this kind'}".replace(" :", ":")
        if isinstance(x, dict)
        else str(x)
        for x in d.get("notAudited") or []
    ]
    gaps += [
        f"{m[2]}: no rule reads this kind ({m[1]})"
        for x in d.get("assumptions") or []
        if (m := _NO_SCHEMA.match(str(x)))
    ]
    if bad:
        verdict, said = DENY, f"Fix {_count(bad, 'serious problem', 'serious problems')} before you deploy this."
    elif gaps or code not in (0, 1) or not d.get("resources"):
        verdict, said = OPEN, "I cannot tell you that this file is fine: not all of it could be checked."
        gaps = gaps or ["the file holds nothing that the rules read"]
    else:
        few = f" {_count(len(items), 'smaller one is', 'smaller ones are')} below." if items else ""
        verdict, said = ALLOW, f"I found no serious problem in this file.{few}"
    return {
        "verdict": verdict,
        "sentence": said,
        "items": items,
        "unknown": gaps,
        "notes": ["This reads the file alone. Whether your change stops something that runs is the first question."],
    }


def _read_early(d: Obj, code: int) -> Obj:
    items = []
    for e in d.get("early") or []:
        where = "; ".join(_flat_where(w) for w in e.get("where") or e.get("rows") or [])
        level = str(e.get("severity") or "unknown")
        why = (
            "Used in attacks right now"
            if e.get("exploited")
            else "How to attack it is public"
            if e.get("exploitPublic")
            else ""
        )
        items.append(
            _item(
                "critical" if e.get("exploited") else level,
                f"{e.get('cve')}: {e.get('title') or ''}".strip(": "),
                why,
                where,
                "Check whether you have it" if e.get("answer") != "affected" else "Update it",
            )
        )
    s = d.get("summary") or {}
    said = {
        0: f"None of the {s.get('records', 0)} records published since yesterday touches this image.",
        1: f"{_count(int(s.get('affected') or 0), 'new hole touches', 'new holes touch')} this image.",
    }
    ages = [f"{f['name']}: fetched {f['ageMinutes']} minutes ago" for f in d.get("lists") or []]
    gaps = [str(x) for x in d.get("notDetermined") or []]
    if code not in (0, 1) and s.get("toCheck"):
        gaps.append(f"{s['toCheck']} records name a product and not a package: look at each of them")
    return {
        "sentence": said.get(code, "I cannot tell you that this image is free of the newest holes."),
        "items": items,
        "unknown": gaps,
        "notes": [
            *ages,
            "This looks at what was published since yesterday. Your scanner looks at the rest.",
            *(d.get("limits") or []),
        ],
    }


def _flat_where(w: Any) -> str:
    if not isinstance(w, dict):
        return str(w)
    fixed = f", fixed in {w['fixed']}" if w.get("fixed") else f", fixed in {w['fixedIn']}" if w.get("fixedIn") else ""
    return f"{w.get('package') or w.get('name') or ''} {w.get('version') or ''}".strip() + fixed


def _read_diagnose(d: Obj, _code: int) -> Obj:
    found = d.get("diagnoses") or []
    items = []
    for x in found:
        steps = [str(s.get("command")) for s in x.get("readOnlyNextSteps") or [] if isinstance(s, dict)][:3]
        items.append(
            _item(
                "info",
                str(x.get("title")),
                str(x.get("likelyCause") or ""),
                "",
                "Look first, this changes nothing: " + " ; ".join(steps) if steps else "",
            )
        )
    if not found:
        return {
            "verdict": OPEN,
            "sentence": "I do not know this error.",
            "items": [],
            "notes": [],
            "unknown": ["nothing in the text matches what I know: paste more of it, with the events of the pod"],
        }
    return {
        "verdict": TOLD,
        "sentence": f"Most likely: {found[0].get('title')}.",
        "items": items,
        "unknown": [],
        "notes": ["These are the likely causes, the likeliest first. Nothing was looked at in your cluster."],
    }


def _read_packets(d: Obj, code: int) -> Obj:
    items = [
        _item(
            str(f.get("level")),
            str(f.get("what")),
            str(f.get("why") or ""),
            " to ".join(x for x in (f.get("from"), f.get("to")) if x),
            str(f.get("do") or ""),
        )
        for f in d.get("findings") or []
    ]
    said = {
        0: "Nothing here went past your rules.",
        1: f"{_count(len(items), 'thing', 'things')} to look at in this capture.",
    }
    return {
        "sentence": said.get(code, "I cannot tell you that your rules held."),
        "items": items,
        "unknown": [str(x) for x in d.get("notDetermined") or []],
        "notes": [*(d.get("notes") or []), *(d.get("limits") or [])],
    }


def _read_investigate(d: Obj, code: int) -> Obj:
    items, gaps = [], [str(x) for x in d.get("notDetermined") or []]
    for i in d.get("incidents") or []:
        where = f"{i.get('namespace')}/{i.get('pod')}"
        items += [
            _item(str(s.get("level")), str(s.get("what")), f"at {s.get('at')}", where, str(i.get("next") or ""))
            for s in i.get("signals") or []
        ]
        gaps += [str(x) for x in i.get("open") or []]
    said = {
        0: "Nothing in this log looks like a break-in.",
        1: f"{_count(len(d.get('incidents') or []), 'container', 'containers')} may have been broken into.",
    }
    return {
        "sentence": said.get(code, "I cannot tell you that nobody was in."),
        "items": items,
        "unknown": gaps,
        "notes": list(d.get("limits") or []),
    }


# -- the questions -------------------------------------------------------------------------------------------------

_SAVED = Field("saved", "A cluster saved here", "cluster", "So you upload it once and not each time")
_NOW = Field("cluster", "An export of what runs now", "file", "The command that makes it is on the page Clusters")
_WHOLE = Field("whole", "The export holds everything in its namespaces", "yes", "Leave it off when you are not sure")

CHECKS: dict[str, Check] = {
    c.id: c
    for c in (
        Check(
            "change",
            "Will this change break anything?",
            "Give me the file before you apply it. I tell you what would stop working.",
            "Tell me what happens",
            (
                Field("change", "Your file", "file", "YAML, as you would give it to kubectl", True),
                Field(
                    "do",
                    "What will you do with it?",
                    "choice",
                    "",
                    True,
                    (("apply", "Apply it"), ("delete", "Delete what it names")),
                ),
                _SAVED,
                _NOW,
                _WHOLE,
                Field("namespace", "Namespace", "text", "Only when your file does not name one"),
            ),
            _change,
            _read_plan,
        ),
        Check(
            "file",
            "What is wrong with this file?",
            "I look for passwords in plain text, containers that may do too much and what makes an outage likely.",
            "Check the file",
            (
                Field("file", "Your file", "file", "YAML", True),
                Field(
                    "platform",
                    "Where does it run?",
                    "choice",
                    "",
                    False,
                    (("kubernetes", "Kubernetes"), ("openshift", "OpenShift")),
                ),
                Field("version", "Version", "text", "Such as 1.35. Leave it empty for the newest"),
            ),
            _manifest,
            _read_audit,
        ),
        Check(
            "upgrade",
            "Will an upgrade of the machines get through?",
            "An upgrade empties one machine after the other. I tell you where that would get stuck.",
            "Rehearse it",
            (_SAVED, _NOW, _WHOLE),
            _upgrade,
            _read_rehearse,
        ),
        Check(
            "cve",
            "Does a new security hole touch my image?",
            "I fetch what was published since yesterday and what is used in attacks, and hold it to your image.",
            "Look it up",
            (
                Field(
                    "image",
                    "The image's parts list",
                    "file",
                    "An SBOM, such as `syft IMAGE -o cyclonedx-json`, or a report of Trivy or Grype (JSON)",
                    True,
                ),
            ),
            _cve,
            _read_early,
        ),
        Check(
            "fix",
            "Will a security fix break anything?",
            "You have a new image that closes a hole. I tell you what stops meanwhile, and the order to do it in.",
            "Try the fix",
            (
                Field("cve", "The security hole", "text", "Its number, such as CVE-2026-1234", True),
                Field("old", "The image that runs now", "text", "As it stands in the workload", True),
                Field("new", "The image that closes it", "text", "", True),
                _SAVED,
                _NOW,
                _WHOLE,
            ),
            _fix,
            _read_patch,
        ),
        Check(
            "error",
            "What does this error mean?",
            "Paste what you see. I tell you the likely cause and what to look at.",
            "Explain it",
            (Field("error", "The error, events or log", "long", "", True),),
            _error,
            _read_diagnose,
        ),
        Check(
            "packets",
            "Did my network rules hold?",
            "A rule can be there and do nothing. A capture shows what went through.",
            "Hold them to the capture",
            (Field("capture", "The capture", "file", "pcap or pcapng, from tcpdump", True), _SAVED, _NOW),
            _packets,
            _read_packets,
            more=True,
        ),
        Check(
            "breakin",
            "Was somebody in this container?",
            "Give me the log of the programs that started.",
            "Look into it",
            (Field("programs", "The log", "file", "From `kube-noob posture sensor` or Tetragon", True),),
            _breakin,
            _read_investigate,
            more=True,
        ),
    )
}


# -- asking --------------------------------------------------------------------------------------------------------

_SECRETISH = re.compile(rb"(?i)(pass(word|wd)?|secret|token|api[-_]?key|credential|private[-_]?key)")


def secrets_in(files: Mapping[str, bytes]) -> set[str]:
    """What must not be in an answer: the values of Secrets, as they are and decoded, and of settings with a telling
    name. The command line does not print them; this holds if it ever does."""
    from kube_noob.yamlio import load_documents

    out: set[str] = set()
    for name, body in files.items():
        if not name.endswith(".yaml") or not (b"Secret" in body or _SECRETISH.search(body)):
            continue
        try:
            docs = [d.data for d in load_documents(body.decode("utf-8", "replace"))]
        except (KubeNoobError, ValueError, RecursionError):
            continue
        stack: list[Any] = list(docs)
        while stack:
            at = stack.pop()
            if isinstance(at, dict):
                if at.get("kind") == "Secret":
                    for part in ("data", "stringData"):
                        for v in (at.get(part) or {}).values() if isinstance(at.get(part), dict) else ():
                            out.update(_spellings(str(v)))
                named = isinstance(at.get("name"), str) and _SECRETISH.search(at["name"].encode())
                if named and isinstance(at.get("value"), str):
                    out.add(at["value"])
                stack += at.values()
            elif isinstance(at, list):
                stack += at
    return {s for s in out if len(s) >= 6}


def _spellings(value: str) -> set[str]:
    out = {value}
    with contextlib.suppress(binascii.Error, ValueError):
        out.add(base64.b64decode(value, validate=True).decode("utf-8"))
    return out


def without(value: Any, hidden: set[str]) -> Any:
    """The same value with everything in ``hidden`` taken out of its texts."""
    if isinstance(value, str):
        for h in hidden:
            if h in value:
                value = value.replace(h, "[removed]")
        return value
    if isinstance(value, dict):
        return {without(k, hidden): without(v, hidden) for k, v in value.items()}
    if isinstance(value, list):
        return [without(v, hidden) for v in value]
    return value


def key_of(check: Check, call: Call, who: str) -> str:
    """The same question of the same person on the same bytes, with the same version: worked out here and never taken
    from a client. Without the person in it, the age of an answer would tell what somebody else asked."""
    h = hashlib.sha256(f"{__version__}\0{who}\0{check.id}\0{json.dumps(call.args)}".encode())
    for name in sorted(call.files):
        h.update(f"\0{name}\0{hashlib.sha256(call.files[name]).hexdigest()}".encode())
    return h.hexdigest()


def ask(
    store: Store,
    check: Check,
    fields: Mapping[str, str],
    files: Mapping[str, tuple[str, bytes]],
    *,
    who: str = "",
    fresh: bool = False,
) -> Obj:
    """The answer, from the kept ones when the very same was asked within the hour and ``fresh`` is not set."""
    given = {**fields, "fresh": "yes" if fresh else ""}
    call = check.call(given, files)
    takes_saved = any(f.name == "saved" for f in check.fields)
    if takes_saved and given.get("saved") and "cluster.yaml" not in call.files:
        held = store.cluster(given["saved"])
        if held is None:
            raise Asked("that saved cluster is not there any more")
        call.cluster = held
        call.files["cluster.yaml"] = bytes(held["body"])
        if held["whole"] and check.id in ("change", "upgrade", "fix"):
            call.args.insert(call.args.index("cluster.yaml") + 1, "--complete")
    short = _not_whole(call)
    key = key_of(check, call, who)
    kept = None if fresh else store.cached(key)
    if kept is not None:
        answer, made = kept
    else:
        answer, made = _run(store, check, call), store.clock()
        store.cache(key, answer)
    if short:
        answer = {**answer, "unknown": [*answer["unknown"], f"I did not take your export for everything: {short}"]}
    answer = _aged(store, answer, call)
    return {
        **answer,
        "fromCache": kept is not None,
        "workedOutAt": made,
        "given": [f"{call.shown.get(n) or n}" for n in call.files if n != "cluster.yaml" or not call.cluster]
        + ([f"the cluster {call.cluster['name']} as {call.cluster['by']} saved it"] if call.cluster else []),
    }


def _not_whole(call: Call) -> str:
    """Somebody ticked that the export holds everything. Where the export itself says that it does not, it is not
    believed: what is missing would be taken as not there, and the answer would be a false all-clear."""
    if call.cluster is not None or "--complete" not in call.args:
        return ""
    from kube_noob.yamlio import load_documents

    try:
        docs = [d.data for d in load_documents(call.files["cluster.yaml"].decode("utf-8", "replace"))]
    except (KubeNoobError, ValueError, RecursionError):
        return ""  # the command line says what is wrong with it
    short = scrub.partial(docs)
    if short:
        call.args.remove("--complete")
    return short


def _run(store: Store, check: Check, call: Call) -> Obj:
    cache = store.folder / "cache"
    got = runner.run(call.args, call.files, cache, online=call.online)
    try:
        raw = sanitize.loads_bounded(got.out, sanitize.MAX_JSON_DEPTH_FILE)
    except ValueError:
        raw = None
    if not isinstance(raw, dict):
        said = [x for x in got.err.strip().splitlines() if x.strip() and not x.startswith("usage:")]
        raise Asked(without((said[-1] if said else "it gave no answer")[:600], secrets_in(call.files)))
    text = runner.run(call.args, call.files, cache, online=call.online, form="text")
    verdict = {0: ALLOW, 1: DENY}.get(got.code, OPEN)
    read = {"verdict": verdict, **check.read(raw, got.code)}
    if read["verdict"] == ALLOW and got.code not in (0, 1):
        read["verdict"] = OPEN
    dropped = len(read["items"]) - MAX_ITEMS
    if dropped > 0:
        read["items"] = read["items"][:MAX_ITEMS]
        read["notes"].append(f"{dropped} more are in the JSON")
    out = {
        "question": check.id,
        "title": check.title,
        **read,
        "safe": None if check.id in LOOKS and read["verdict"] == ALLOW else SAFE[read["verdict"]],
        "version": __version__,
        "exitCode": got.code,
        "command": "kube-noob " + shlex.join(call.args),
        "text": text.out,
        "raw": raw,
    }
    return dict(without(out, secrets_in(call.files)))


def _aged(store: Store, answer: Obj, call: Call) -> Obj:
    """A picture of a cluster that is old cannot say that something is safe today."""
    if call.cluster is None:
        return answer
    days = int((store.clock() - call.cluster["taken"]) // 86400)
    told = {**answer, "cluster": {"name": call.cluster["name"], "days": days}}
    if days > STALE_DAYS and answer["verdict"] == ALLOW:
        told |= {
            "verdict": OPEN,
            "safe": None,
            "sentence": "I cannot tell you that this is safe: what I know of the cluster is old.",
            "unknown": [
                f"the saved cluster {call.cluster['name']} is {days} days old: save it again",
                *answer["unknown"],
            ],
        }
    return told


# -- the answer as a file ------------------------------------------------------------------------------------------

FORMATS = {
    "json": "application/json",
    "csv": "text/csv; charset=utf-8",
    "text": "text/plain; charset=utf-8",
    "html": "text/html; charset=utf-8",
}


def _cell(value: Any) -> str:
    """A spreadsheet runs what begins like a formula."""
    text = str(value).replace("\r", " ").replace("\n", " ").replace("\0", "")
    return f"'{text}" if text.lstrip()[:1] in ("=", "+", "-", "@", "\t", "|", "%") else text


def as_csv(a: Obj) -> str:
    out = io.StringIO()
    w = csv.writer(out, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(["verdict", "level", "what", "why", "where", "what to do"])
    w.writerow([a["verdict"], "", _cell(a["sentence"]), "", "", ""])
    for i in a["items"]:
        w.writerow([a["verdict"], *(_cell(i[k]) for k in ("level", "what", "why", "where", "do"))])
    for u in a["unknown"]:
        w.writerow([a["verdict"], "not checked", _cell(u), "", "", ""])
    return out.getvalue()


def as_text(a: Obj) -> str:
    return f"{a['verdict']}: {a['sentence']}\n\n$ {a['command']}\n{a['text'].rstrip()}\n"


def public(a: Obj) -> Obj:
    """The answer as the API gives it."""
    return {"apiVersion": "v1", **{k: v for k, v in a.items() if k != "text"}}
