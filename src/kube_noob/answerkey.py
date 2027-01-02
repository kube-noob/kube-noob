"""``posture detections --alerts``: what any tool saw of the recorded attacks, held to the answers (G771).

The recordings of ``posture detections`` are attacks that were really done on a throwaway cluster, as its API server
wrote them down, with the number (auditID) of each request that the attacker made. So whether a tool saw an attack is no
matter of opinion. This takes the alerts of a tool that read the exported logs, one JSON object in a line, and says for
each attack which of its requests the tool told of, which it did not, and how often it told of somebody's ordinary work.

- An alert belongs to the request whose auditID is anywhere in it. Falco's audit plugin has it as ``ka.auditid``, and
  most tools keep the event. One without is counted and placed nowhere: that is not determined, and no miss.
- An attack is seen with its first request that is told of. What had happened before that is said as well: a tool that
  tells of the last of nine requests saw the attack when it was over.
- A tool that tells of everything sees every attack. So the ordinary requests it told of stand beside each number.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any

from kube_noob import detections, sanitize

Obj = dict[str, Any]
MOST_ALERTS = 200_000
_DEEP, _WIDE = 12, 20_000
_ID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def numbers(alert: Any, known: Mapping[str, Any]) -> set[str]:
    """Each auditID of the recordings that is in an alert: as a value, or inside a text that quotes the event."""
    found: set[str] = set()
    left = _WIDE
    todo = [(alert, 0)]
    while todo and left > 0:
        at, deep = todo.pop()
        left -= 1
        if isinstance(at, dict):
            todo += [(v, deep + 1) for v in at.values()] if deep < _DEEP else []
        elif isinstance(at, list):
            todo += [(v, deep + 1) for v in at] if deep < _DEEP else []
        elif isinstance(at, str):
            if at in known:
                found.add(at)
            elif len(at) > 36:
                found |= {x for x in _ids(at) if x in known}
    return found


def _ids(text: str) -> Iterable[str]:
    return _ID.findall(text[:200_000])


def score(lines: Iterable[str], tapes: list[detections.Recording] | None = None, index: Obj | None = None) -> Obj:
    """What the alerts saw of each recording."""
    if tapes is None or index is None:
        index, tapes = detections.recordings()
    where = {str(e.get("auditID")): t for t in tapes for e in t.lines}
    told: set[str] = set()
    alerts = nowhere = unread = 0
    for n, line in enumerate(lines):
        if n >= MOST_ALERTS:
            unread += 1
            break
        if not line.strip():
            continue
        try:
            alert = sanitize.loads_bounded(line)
        except Exception:  # noqa: BLE001 - whatever is wrong with it, this line is no alert that can be judged
            unread += 1
            continue
        alerts += 1
        ids = numbers(alert, where)
        told |= ids
        nowhere += not ids
    attacks, ordinary, quiet = [], 0, 0
    for t in tapes:
        order = list(dict.fromkeys(str(e.get("auditID")) for e in t.lines))  # one line for each stage
        mine = [i for i in order if i in t.attack]
        seen = [i for i in mine if i in told]
        others = [i for i in order if i not in t.attack]
        loud = sum(i in told for i in others)
        ordinary += loud
        quiet += len(others)
        if mine:
            attacks.append({
                "id": t.id, "title": t.title, "techniques": t.techniques, "requests": len(mine), "told": len(seen),
                "seen": bool(seen), "doneBefore": mine.index(seen[0]) if seen else len(mine), "ordinaryTold": loud,
            })  # fmt: skip
    missed = [a["id"] for a in attacks if not a["seen"]]
    left = []
    if nowhere:
        left.append(f"{nowhere} of {alerts} alerts hold no auditID of the recordings, so which request they are about "
                    "is not known. Have the tool keep the event, or its auditID, in the alert")  # fmt: skip
    if unread:
        left.append(f"{unread} lines are no JSON object, or are beyond {MOST_ALERTS} alerts, and were not counted")
    if not alerts:
        left.append("there is no alert in the files. Whether the tool read the recordings and told of nothing, or never "
                    "read them, the files do not say")  # fmt: skip
    verdict = "not-determined" if left else "missed" if missed else "all-seen"
    return {"command": "posture detections", "verdict": verdict, "recordedOn": {"kubernetes": index["kubernetes"],
            "date": index["recorded"]}, "alerts": alerts, "attacks": attacks, "seen": len(attacks) - len(missed),
            "missed": missed, "ordinary": {"told": ordinary, "of": quiet}, "notDetermined": left}  # fmt: skip


def exit_code(r: Obj) -> int:
    return {"all-seen": 0, "missed": 1}.get(str(r["verdict"]), 5)


def text(r: Obj) -> str:
    on = r["recordedOn"]
    out = [f"kube-noob posture detections --alerts: {r['verdict']}",
           f"  {r['seen']} of {len(r['attacks'])} attacks seen by {r['alerts']} alerts, recorded on Kubernetes "
           f"{on['kubernetes']} on {on['date']}",
           f"  {r['ordinary']['told']} of {r['ordinary']['of']} ordinary requests told of as well"]  # fmt: skip
    for a in r["attacks"]:
        if not a["seen"]:
            out.append(f"missed {a['id']}: {a['title']}")
        else:
            late = f", when {a['doneBefore']} of them were over" if a["doneBefore"] else ""
            out.append(f"seen   {a['id']}: {a['told']} of {a['requests']} requests{late}")
    if r["notDetermined"]:
        out += ["not determined:", *(f"  - {x}" for x in r["notDetermined"])]
    return "\n".join(out)


__all__ = ["exit_code", "numbers", "score", "text"]
