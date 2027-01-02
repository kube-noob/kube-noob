"""The page and the table of ``kube-noob findings`` (G733): one to send around, one to sort and filter."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from kube_noob import report_html as page
from kube_noob import sanitize
from kube_noob.findings_read import OPEN
from kube_noob.rhacs_report import _CSS, _bar, _csv, _severity, _table, _tag

Obj = dict[str, Any]
_esc = page._esc

COLUMNS = (
    "state", "change", "severity", "id", "title", "on", "image tags", "package", "version", "fixed in", "fix since",
    "first seen", "last seen", "days open", "fix by", "late", "closed", "times back", "tools", "cluster or run",
    "not looked at this time", "not sure because", "accepted as", "accepted by", "ticket", "accepted until", "reason",
)  # fmt: skip


def table(r: Obj) -> str:
    """Every finding, open, accepted and closed, one to a row."""
    rows = []
    for x in r["findings"]:
        a = x.get("accepted", {})
        rows.append(
            [
                "accepted" if a else x["state"], x["change"], x["severity"], x["id"], x["title"], x["on"],
                ", ".join(x["in"]), x["package"], x["version"], x["fix"], x["fixSince"], x["firstSeen"], x["lastSeen"],
                x["days"], x.get("due", ""), x.get("late", ""), x["closed"], x["timesBack"], ", ".join(x["tools"]),
                x["scope"], x.get("notLookedAt", ""), "; ".join([*x.get("unsure", []), x.get("acceptanceEnded", "")]),
                a.get("as", ""), a.get("owner", ""), a.get("ticket", ""), a.get("expires", ""), a.get("reason", ""),
            ]
        )  # fmt: skip
    return _csv(COLUMNS, rows)


def _what(x: Obj) -> str:
    title = f"<br>{_esc(x['title'])}" if x["title"] else ""
    marks = "".join(
        f" {_tag(word, how)}"
        for word, how, yes in (
            ("new", "bad", x["change"] == "new"),
            ("back", "bad", x["change"] == "back"),
            ("late", "bad", x.get("late")),
            ("not looked at", "dim", x.get("notLookedAt")),
        )
        if yes
    )
    return f"<strong>{_esc(x['id'])}</strong>{marks}{title}"


def _rows(found: list[Obj]) -> list[list[str]]:
    return [
        [
            _severity(x["severity"]),
            _what(x),
            f"{_esc(x['on'])}{('<br>' + _esc(', '.join(x['in']))) if x['in'] else ''}",
            _esc(f"{x['package']} {x['version']}".strip()),
            _esc(x["fix"]) + (f"<br>since {_esc(x['fixSince'][:10])}" if x["fixSince"] else ""),
            f"{x['days']:,}",
            _esc("; ".join([*x.get("unsure", []), *([x["acceptanceEnded"]] if "acceptanceEnded" in x else [])])),
        ]
        for x in found
    ]


def html(r: Obj, version: str = "") -> str:
    c = r["counts"]
    still = [x for x in r["findings"] if x["state"] == OPEN]
    standing = [x for x in still if "accepted" not in x]
    taken = [x for x in still if "accepted" in x]
    closed = sorted((x for x in r["findings"] if x["state"] != OPEN), key=lambda x: x["closed"], reverse=True)
    by_place: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for x in standing:
        by_place[x["on"]][x["severity"]] += 1
    most = max((sum(v.values()) for v in by_place.values()), default=0)

    def tile(n: int, what: str, of: str, bad: bool = False) -> str:
        harm = " harm" if bad and n else ""
        return (
            f'<div><div class="big{harm}">{n:,}</div><div class="what">{_esc(what)}</div>'
            f'<div class="of">{_esc(of)}</div></div>'
        )

    heads = ["Severity", "Finding", "On", "Package", "Fixed in", "Days", "Not sure because"]
    gaps = [
        *((x["report"], f"not read: {x['why']}") for x in r["notRead"]),
        *((x["report"], f"closes nothing: {x['why']}") for x in r["closedNothing"]),
        *((f"{x['id']} on {x['on']}", x["why"]) for x in r["undetermined"]),
        *((x["id"], f"this acceptance does not count: {x['why']}") for x in r["acceptance"]["wrong"]),
        *((x, "nothing needs this acceptance any more") for x in r["acceptance"]["unused"]),
        *(("note", x) for x in r["notes"]),
    ]
    said = (
        f"{sanitize.many(c['open'], 'open finding')}. This time {c['new']} new, {c['back']} back after a fix and "
        f"{c['closedNow']} closed."
    )
    links = [("open", "Open"), ("places", "By place"), ("accepted", "Accepted"), ("closed", "Closed"), ("gaps", "Gaps")]
    worst = sorted(by_place.items(), key=lambda kv: (-sum(kv[1].values()), kv[0]))
    return "\n".join(
        [
            "<!doctype html>",
            '<html lang="en"><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            "<title>Findings over time</title>",
            f"<style>{page._CSS}{_CSS}</style></head><body>",
            '<a class="skip" href="#main">Skip to the report</a>',
            '<main id="main"><h1>Findings over time</h1>',
            f'<p class="sub">Made {_esc(r["at"])} by kube-noob {_esc(version)}.</p>',
            f'<p class="verdict">{_esc(said)}</p>',
            '<div class="tiles four">',
            tile(c["open"], "Open", f"{c['notLookedAt']:,} not looked at this time", True),
            tile(c["new"] + c["back"], "New or back", f"{c['back']:,} had been fixed before", True),
            tile(c["late"], "Late", "past the day they were to be fixed", True),
            tile(c["accepted"], "Accepted", "with an owner and an end"),
            "</div>",
            '<nav aria-label="Sections"><p>'
            + " · ".join(f'<a href="#{i}">{_esc(t)}</a>' for i, t in links)
            + "</p></nav>",
            '<h2 id="open">Open</h2>',
            _table("Open findings", heads, _rows(standing), [5]) if standing else "<p>None.</p>",
            '<h2 id="places">By place</h2>',
            _table("Open findings by place", ["On", "Findings"], [[_esc(k), _bar(v, most)] for k, v in worst])
            if worst
            else "<p>None.</p>",
            '<h2 id="accepted">Accepted</h2>',
            _table(
                "Accepted findings",
                ["Severity", "Finding", "On", "As", "Who", "Until", "Why"],
                [
                    [
                        _severity(x["severity"]), _what(x), _esc(x["on"]), _esc(x["accepted"]["as"]),
                        _esc(x["accepted"]["owner"]),
                        _esc(f"{x['accepted']['expires']} {x['accepted']['ticket']}".strip()),
                        _esc(x["accepted"]["reason"]),
                    ]
                    for x in taken
                ],
            )
            if taken
            else "<p>None.</p>",
            '<h2 id="closed">Closed</h2>',
            _table(
                "Closed findings",
                ["Severity", "Finding", "On", "How", "When", "Days open"],
                [
                    [
                        _severity(x["severity"]), _what(x), _esc(x["on"]),
                        _esc("not there when looked at again" if x["state"] == "fixed" else "what it was on is gone"),
                        _esc(x["closed"][:10]), f"{x['days']:,}",
                    ]
                    for x in closed
                ],
                [5],
            )
            if closed
            else "<p>None yet.</p>",
            '<h2 id="gaps">What is not known</h2>',
            _table("What is not known", ["About", "What"], [[_esc(a), _esc(b)] for a, b in gaps])
            if gaps
            else "<p>Every report was whole.</p>",
            "<details><summary>How this was counted</summary><ul>",
            *(f"<li>{_esc(x)}</li>" for x in r["limits"]),
            "</ul></details></main></body></html>",
            "",
        ]
    )  # fmt: skip
