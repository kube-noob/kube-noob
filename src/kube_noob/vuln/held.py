"""A threat model held to what was seen: ``kube-noob vuln threat --evidence`` (G707).

A threat model from manifests says what could happen and which setting is meant to stop it. It is right about the
paper. Whether the setting works, and whether it happened, is in other places: in packets, in the memory of running
programs, in logs. This reads what kube-noob's own commands found there and gives each threat one of six words:

- happened: the attack itself, or what it leaves, was seen on this element;
- contradicted: the manifest declares a control, and something went past it;
- shown: the weakness was seen at work, by nobody in particular;
- watched: somebody looked where it would show, for a stated time, and it did not. That is no control, and the threat
  stays as open or as closed as the manifest leaves it;
- not looked at: nothing that was given could have shown it. This is the word a report leaves out;
- a setting: it is about how something is set up, which the manifest itself answers.

Quiet evidence never makes a threat smaller. What was seen and is in no threat of the model is listed too, because a
model that has no word for what happens is the one to change.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

from kube_noob.sanitize import loads_bounded, many, one_line

Obj = dict[str, Any]
WORDS = ("happened", "contradicted", "shown", "watched", "not looked at", "a setting")
_COMMANDS = ("posture packets", "posture threads", "posture investigate", "posture detections")
#: What a pod's name has behind the name of its workload, in the letters that Kubernetes makes names of.
_OWN = "[bcdfghjklmnpqrstvwxz2456789]"
_TAILS = {
    "Deployment": re.compile(rf"-{_OWN}{{6,10}}-{_OWN}{{5}}\Z"),
    "StatefulSet": re.compile(r"-\d+\Z"),
    "CronJob": re.compile(rf"-\d+-{_OWN}{{5}}\Z"),
}
_TAIL = re.compile(rf"-{_OWN}{{5}}\Z")
#: What would show a threat, so that one that nobody looked at has a next step.
_NEXT = {
    "TM-S01": "posture packets on a capture taken at the entry point",
    "TM-S02": "posture tokens over the audit log, and posture packets for a token in clear",
    "TM-T02": "posture threads on the node",
    "TM-R01": "posture investigate over the audit log",
    "TM-I01": "posture packets on a capture taken at the data store, with -f",
    "TM-E01": "posture investigate and posture threads",
    "TM-E02": "posture applied and posture investigate",
    "TM-E03": "posture investigate, and posture rights over the audit log",
}
_CODE = (
    "a program runs from memory",
    "memory that can run",
    "code in memory is not",
    "a library that is loaded has no",
    "a program calls itself",
)
_FILES = ("the file of a running program is gone", "code was loaded from a folder")


class NotEvidence(ValueError):
    """The file is not one that kube-noob's own commands wrote."""


def _dict(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _rows(v: Any) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _strings(v: Any) -> set[str]:
    return {x for x in v if isinstance(x, str)} if isinstance(v, list) else set()


def _is(ref: str, seen: str) -> bool:
    """Whether what was seen (``namespace/pod`` or ``namespace/workload``) is of ``Kind/namespace/name``."""
    parts = ref.partition("[")[0].split("/")
    if len(parts) != 3:
        return False
    space, _, name = seen.partition("/")
    if space != parts[1]:
        return False
    tail = _TAILS.get(parts[0], _TAIL)
    return name == parts[2] or (
        parts[0] != "Pod" and name.startswith(parts[2]) and bool(tail.fullmatch(name[len(parts[2]) :]))
    )


def _pod(end: Any) -> str:
    text = str(end)
    return text.removeprefix("pod ").partition(":")[0] if text.startswith("pod ") else ""


def _facts(r: Obj, name: str) -> tuple[list[Obj], list[Obj]]:
    """What was seen, and what was looked at without seeing it: each with where, which threat, and in which words."""
    command, seen, quiet = r["command"], list[Obj](), list[Obj]()
    if command == "posture packets":
        span = ", ".join(f"{c.get('from')} to {c.get('to')}" for c in _rows(r.get("captures")))
        for x in _rows(r.get("findings")):
            what, client, server = str(x.get("what")), _pod(x.get("from")), _pod(x.get("to"))
            row = {
                "by": command,
                "file": name,
                "id": x.get("id"),
                "what": what,
                "why": x.get("why"),
                "at": x.get("first"),
            }
            if x.get("accepted"):
                continue
            if "NetworkPolicies deny" in what:
                seen.append({**row, "of": server, "threat": "TM-I01", "word": "contradicted"})
            elif "service account token was sent" in what:
                seen.append({**row, "of": client, "threat": "TM-S02", "word": "shown"})
            elif "miner" in what:
                seen.append({**row, "of": client, "threat": "TM-E01", "word": "happened"})
            elif x.get("level") != "look":
                seen.append({**row, "of": server or client, "threat": "", "word": "shown"})
        for who, n in _dict(r.get("asked")).items():
            if (pod := _pod(who)) and not _dict(n).get("denied") and _dict(n).get("allowed"):
                text = f"{n['allowed']} connections to it, all of which the policies allow"
                quiet.append({"by": command, "file": name, "of": pod, "threat": "TM-I01", "what": text, "during": span})
    elif command == "posture threads":
        for x in _rows(r.get("findings")):
            what = str(x.get("what"))
            if x.get("accepted") or x.get("level") == "look":
                continue
            row = {
                "by": command,
                "file": name,
                "id": x.get("id"),
                "what": what,
                "why": x.get("why"),
                "of": x.get("workload"),
            }
            if what.startswith(_CODE) and x.get("level") == "high":
                seen.append({**row, "threat": "TM-E01", "word": "happened"})
            elif what.startswith(_FILES):
                seen.append({**row, "threat": "TM-T02", "word": "shown"})
            else:
                seen.append({**row, "threat": "", "word": "shown"})
        for work, copies in _dict(r.get("looked")).items():
            text = f"the programs of {many(copies, 'container')} run from their files"
            quiet.append(
                {"by": command, "file": name, "of": work, "threat": "TM-T02", "what": text, "during": "one moment"}
            )
    elif command == "posture investigate":
        for i in _rows(r.get("incidents")):
            row = {
                "by": command,
                "file": name,
                "id": i.get("id"),
                "at": i.get("opened"),
                "of": f"{i.get('namespace')}/{i.get('pod')}",
            }
            also = f"{i.get('namespace')}/{i.get('workload')}"
            kinds = {str(s.get("kind")): str(s.get("what")) for s in reversed(_rows(i.get("signals")))}
            told = [
                ("TM-R01", "entered"),
                ("TM-E03", "token"),
                ("TM-T02", "writable"),
                ("TM-T02", "dropped"),
                ("TM-E02", "sensor"),
            ]
            for tid, kind in told:
                if kind in kinds:
                    seen.append({**row, "also": also, "threat": tid, "word": "happened", "what": kinds[kind]})
            if set(kinds) & {"server-shell", "fileless", "policy", "writable", "dropped"} or not i.get("entered"):
                first = str(next((s.get("what") for s in _rows(i.get("signals"))), ""))
                seen.append({**row, "also": also, "threat": "TM-E01", "word": "happened", "what": first})
    return seen, quiet


def hold(model: Obj, files: Iterable[tuple[str, str]]) -> None:
    """Adds ``seen`` to each threat of ``model``, and what no threat has a word for."""
    seen, quiet, gaps, sources, attacks = list[Obj](), list[Obj](), list[str](), list[Obj](), list[Obj]()
    for name, text in files:
        try:
            r = loads_bounded(text)
        except (ValueError, RecursionError):
            r = None
        if isinstance(r, dict) and "recordedOn" in r and isinstance(r.get("attacks"), list):
            # What rules fire on, by the attack that was recorded. It has no word of the cluster itself.
            attacks += _rows(r["attacks"])
            sources.append({"file": name, "command": "posture detections"})
            continue
        if not isinstance(r, dict) or r.get("command") not in _COMMANDS:
            raise NotEvidence(f"{name}: not what {', '.join(_COMMANDS)} writes with --format json")
        a, b = _facts(r, name)
        seen, quiet = seen + a, quiet + b
        gaps += [f"{name}: {one_line(str(x))}" for x in (r.get("notDetermined") or []) if isinstance(x, str)][:20]
        sources.append({"file": name, "command": r["command"]})
    used: set[int] = set()
    count = dict.fromkeys(WORDS, 0)
    for app in model["applications"]:
        for t in app["threats"]:
            tid, ref = t["threat"], t["element"]["ref"]
            # An identity is of each workload that mounts it, and the threat says which.
            refs = [ref, *(w for w in app["workloads"] if t["element"]["kind"] == "identity")]
            mine = [
                (n, f) for n, f in enumerate(seen)
                if f["threat"] == tid and any(_is(x, str(f["of"])) or _is(x, str(f.get("also", ""))) for x in refs)
            ]  # fmt: skip
            used |= {n for n, _ in mine}
            calm = [f for f in quiet if f["threat"] == tid and any(_is(x, str(f["of"])) for x in refs)]
            word = min(
                (f["word"] for _, f in mine),
                key=WORDS.index,
                default="watched" if calm else "not looked at" if tid in _NEXT else "a setting",
            )
            if word == "contradicted" and t["status"] == "open":
                word = "shown"
            elif word == "shown" and t["status"] == "mitigated":
                word = "contradicted"
            count[word] += 1
            facts = [
                {k: v for k, v in f.items() if k not in ("threat", "word", "also")}
                for f in ([f for _, f in mine] or calm)
            ]
            t["seen"] = {"word": word, "facts": facts}
            ids = {str(a.get("id")) for a in t["attack"]}
            tried = [a for a in attacks if ids & _strings(a.get("techniques"))]
            if tried:
                fires = sorted({str(x) for a in tried for x in _strings(a.get("seenBy"))})
                blind = sorted(str(a.get("id")) for a in tried if not _strings(a.get("seenBy")))
                t["seen"]["detection"] = {"recordings": len(tried), "rules": fires, "notSeen": blind}
            if word == "not looked at":
                t["seen"]["next"] = "kube-noob " + _NEXT[tid]
    model["evidence"] = {
        "from": sources,
        "counts": count,
        "inNoThreat": [
            {k: v for k, v in f.items() if k not in ("threat", "also")}
            for n, f in sorted(enumerate(seen), key=lambda x: (WORDS.index(x[1]["word"]), x[0]))
            if n not in used
        ],
        "notDetermined": gaps,
        "words": {
            "happened": "the attack, or what it leaves, was seen",
            "contradicted": "a control is declared, and something went past it",
            "shown": "the weakness was seen at work",
            "watched": "somebody looked where it would show, and it did not; that is no control",
            "not looked at": "nothing that was given could have shown it",
            "a setting": "the manifest itself answers it, and nothing at run time would",
        },
    }


def exit_code(model: Obj) -> int:
    n = model["evidence"]["counts"]
    if n["happened"] or n["contradicted"] or any(f["word"] == "happened" for f in model["evidence"]["inNoThreat"]):
        return 1
    return 5 if n["not looked at"] or model["evidence"]["notDetermined"] or not model["applications"] else 0


def text(model: Obj) -> str:
    e = model["evidence"]
    n, every = e["counts"], sum(e["counts"].values())
    out = [
        f"{many(n['happened'], 'threat')} happened, {n['contradicted']} went past a control that is declared, and "
        f"{n['shown']} were seen at work.",
        f"Of {every} threats, {n['not looked at']} were not looked at by anything that was given, and "
        f"{n['watched']} were watched and not seen.",
    ]
    for word in WORDS:
        rows = [(a["application"], t) for a in model["applications"] for t in a["threats"] if t["seen"]["word"] == word]
        if not rows:
            continue
        out += ["", f"{word.upper()}: {e['words'][word]}"]
        for app, t in rows:
            by = {"mitigated": "closed on paper", "open": "open on paper"}.get(t["status"], t["status"])
            out.append(f"  {t['threat']} {t['element']['ref']} ({one_line(app)}, {by}): {t['title']}")
            for f in t["seen"]["facts"][:3]:
                when = f.get("at") or f.get("during") or ""
                out.append(
                    f"      {f['by']}: {one_line(str(f['what']))}"
                    + (f" [{f['id']}]" if f.get("id") else "")
                    + (f", {when}" if when else "")
                )
            if d := t["seen"].get("detection"):
                n_ = d["recordings"] - len(d["notSeen"])
                out.append(
                    f"      your rules fire on {n_} of {many(d['recordings'], 'recording')} of such an attack"
                    + (f"; none sees {', '.join(d['notSeen'][:3])}" if d["notSeen"] else "")
                )
            if t["seen"].get("next"):
                out.append(f"      {t['seen']['next']}")
    if e["inNoThreat"]:
        out += ["", "SEEN, AND NO THREAT OF THE MODEL IS ABOUT IT:"]
        bad = sum(f["word"] == "happened" for f in e["inNoThreat"])
        out += [f"  {many(bad, 'of them is an attack', 'of them are attacks')}, and come first"] if bad else []
        for f in e["inNoThreat"]:
            where = one_line(str(f["of"])) or "somebody outside the pods"
            out.append(f"  {where}: {one_line(str(f['what']))} [{f.get('id')}], from {f['by']}")
    if e["notDetermined"]:
        out += ["", "The evidence itself says that it is not whole:", *(f"  - {x}" for x in e["notDetermined"])]
    return "\n".join(out)
