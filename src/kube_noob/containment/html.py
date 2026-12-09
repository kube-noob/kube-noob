"""The containment report as one page a reviewer can read, print and attach (G492).

`posture contain --format html`. The text and JSON reports are the same dict; this is a third view of it, for the
person who has to say yes or no to a change: the verdict first, then each workload with the paths out of it drawn as
a seal around its name, then the work -- what to cut, what to accept, what to supply -- and what the audit log showed.

The rules of :mod:`kube_noob.learn.mechanism_html` hold here too, and `tests/test_containment_html.py` holds them:

- **It adds no judgement.** Every state on the page is one the report reached. A state this module has no word for
  is drawn as unrecognised, in the colour of a breach, never as contained.
- **A state is a word and a mark first and a colour second.** Each of the eight segments of a seal is drawn closed,
  broken, dashed, crossed or dotted, and every one is also written out in a table under it, so a monochrome print
  and a screen reader get the same answer. Green is used for one thing: an objective that is contained.
- **Nothing from the input is markup.** Workload names, reasons, paths and fields pass through :func:`_text` and
  :func:`_esc`.
- **The page fetches nothing, runs nothing and is the same bytes every time.** No URL, no script, no font file, no
  timestamp; a Content-Security-Policy that forbids all three. The output is ASCII.
"""

from __future__ import annotations

import html
import math
from typing import Any

from kube_noob import sanitize

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"

#: The objectives a seal draws, in order around it, with the question each one asks of the workload.
OBJECTIVES: tuple[tuple[str, str], ...] = (
    ("RC-1", "Can it take its node?"),
    ("RC-2", "Can it do more through the API?"),
    ("RC-3", "Can it become another identity?"),
    ("RC-4", "Can it reach the network or another pod?"),
    ("RC-5", "Can something rewrite it after review?"),
    ("RC-6", "Does other evidence show a path?"),
    ("RC-7", "What would its node give away?"),
    ("RC-8", "Does it hold a cloud role?"),
)

#: state -> (word, mark, css class). The mark is the shape a segment is drawn in; the word is what the page says.
STATES: dict[str, tuple[str, str, str]] = {
    "contained": ("contained", "closed", "ok"),
    "not-contained": ("not contained", "broken open", "open"),
    "undetermined": ("undetermined", "dashed", "unknown"),
    "contradicted": ("contradicted", "crossed", "conflict"),
}
NOT_EVALUATED = ("not evaluated", "dotted", "unread")
UNRECOGNISED = ("unrecognised", "broken open", "open")

HEADLINES = {
    "contained": "Contained",
    "not-contained": "Not contained",
    "undetermined": "Undetermined",
    "contradicted": "Contradicted",
}
WORK = {
    "contained": "Every path out was followed and none leads out, under the assumptions accepted below.",
    "not-contained": "At least one path out is proven. The configuration is the work: cut what the ledger lists.",
    "undetermined": "Some path out was not followed, or rests on an assumption nobody accepted. Evidence is the work.",
    "contradicted": "Two readings of one path disagree. Evidence is the work.",
}
_ORDER = ("not-contained", "contradicted", "undetermined", "contained")


def _text(value: object, cap: int = 240) -> str:
    """One line from the report: white space collapsed, invisible characters marked, capped and saying so."""
    out = sanitize.one_line("" if value is None else str(value))
    return out if len(out) <= cap else out[: cap - 3].rstrip() + "..."


def _esc(value: object) -> str:
    """Escaped for HTML text and a double-quoted attribute, ASCII, with no address a viewer would auto-link."""
    out = html.escape("" if value is None else str(value), quote=True)
    out = out.replace("[", "&#91;").replace("://", "&#58;//")
    return out.encode("ascii", "xmlcharrefreplace").decode("ascii")


def _dict(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _t(value: object, cap: int = 240) -> str:
    return _esc(_text(value, cap))


def _state(value: object) -> tuple[str, str, str]:
    return STATES.get(value, UNRECOGNISED) if isinstance(value, str) else UNRECOGNISED


def _seal(objectives: dict[str, Any], size: int = 132) -> str:
    """Eight arcs around a centre, one per objective. Closed when contained, a gap when a path out holds, dashed when
    undetermined, crossed when contradicted, dotted when not evaluated."""
    c, r, gap = size / 2, size / 2 - 10, 7.0
    parts = [
        f'<svg class="seal" viewBox="0 0 {size} {size}" width="{size}" height="{size}" role="img" '
        f'aria-label="{_esc(_seal_label(objectives))}">'
    ]
    step = 360 / len(OBJECTIVES)
    for i, (oid, _) in enumerate(OBJECTIVES):
        word, _, cls = _state(objectives[oid]) if oid in objectives else NOT_EVALUATED
        start, end = -90 + i * step + gap / 2, -90 + (i + 1) * step - gap / 2
        if cls == "open":
            # A breach: the arc stops short and its two ends turn outward.
            mid = (start + end) / 2
            parts.append(_arc(c, r, start, mid - 9, cls))
            parts.append(_arc(c, r, mid + 9, end, cls))
            for a, sign in ((mid - 9, -1), (mid + 9, 1)):
                x1, y1 = _pt(c, r, a)
                x2, y2 = _pt(c, r + 8, a + sign * 6)
                parts.append(f'<line class="{cls}" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}"/>')
        else:
            parts.append(_arc(c, r, start, end, cls))
            if cls == "conflict":
                mid = (start + end) / 2
                for d in (-6, 6):
                    x1, y1 = _pt(c, r - 6, mid + d)
                    x2, y2 = _pt(c, r + 6, mid - d)
                    parts.append(f'<line class="{cls}" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}"/>')
        lx, ly = _pt(c, r - 15, (start + end) / 2)
        parts.append(f'<text class="oid" x="{lx}" y="{ly}">{_esc(oid.removeprefix("RC-"))}</text>')
        del word
    parts.append("</svg>")
    return "".join(parts)


def _seal_label(objectives: dict[str, Any]) -> str:
    said = []
    for oid, _ in OBJECTIVES:
        word = (_state(objectives[oid]) if oid in objectives else NOT_EVALUATED)[0]
        said.append(f"{oid} {word}")
    return "Seal: " + ", ".join(said)


def _pt(c: float, r: float, degrees: float) -> tuple[float, float]:
    a = math.radians(degrees)
    return round(c + r * math.cos(a), 2), round(c + r * math.sin(a), 2)


def _arc(c: float, r: float, start: float, end: float, cls: str) -> str:
    x1, y1 = _pt(c, r, start)
    x2, y2 = _pt(c, r, end)
    large = 1 if end - start > 180 else 0
    return f'<path class="{cls}" d="M{x1} {y1} A{r} {r} 0 {large} 1 {x2} {y2}"/>'


def _rank(w: dict[str, Any]) -> tuple[int, str]:
    v = w.get("verdict")
    return (_ORDER.index(v) if v in _ORDER else -1, str(w.get("workload", "")))


def _ledger(ledger: dict[str, Any]) -> str:
    cols = []
    for key, title, explain in (
        ("cut", "Cut", "A path out that holds, and the field that opens it."),
        ("accept", "Accept", "An assumption the verdict would rest on, which nobody has accepted."),
        ("supply", "Supply", "A path nobody could follow from this input, and what would settle it."),
    ):
        items = ledger.get(key) or []
        withheld = int(ledger.get(f"{key}Withheld") or 0)
        rows = []
        for item in items:
            if isinstance(item, dict):
                rows.append(
                    f'<li><span class="path">{_t(item.get("path"))}</span>'
                    f"<code>{_t(item.get('field'), 160)}</code></li>"
                )
            else:
                rows.append(f"<li><code>{_t(item, 160)}</code></li>")
        if withheld:
            rows.append(f'<li class="more">and {withheld} more, in the JSON report</li>')
        body = f"<ul>{''.join(rows)}</ul>" if rows else '<p class="none">Nothing.</p>'
        cols.append(f'<section class="col {key}"><h4>{title}</h4><p class="explain">{explain}</p>{body}</section>')
    return f'<div class="ledger">{"".join(cols)}</div>'


def _workload(w: dict[str, Any], open_: bool) -> str:
    word, mark, cls = _state(w.get("verdict"))
    objectives = _dict(w.get("objectives"))
    rows = []
    for oid, question in OBJECTIVES:
        oword, _omark, ocls = _state(objectives[oid]) if oid in objectives else NOT_EVALUATED
        rows.append(
            f'<tr class="{ocls}"><th scope="row">{_esc(oid)}</th><td>{_esc(question)}</td>'
            f'<td class="st"><span class="mark {ocls}" aria-hidden="true"></span>{_esc(oword)}</td></tr>'
        )
    reasons = "".join(f"<li>{_t(r, 400)}</li>" for r in (w.get("reasons") or []))
    contradictions = "".join(f"<li>{_t(r, 400)}</li>" for r in (w.get("contradictions") or []))
    return (
        f'<details class="workload {cls}"{" open" if open_ else ""}>'
        f'<summary>{_seal(objectives)}<span class="who"><span class="name">{_t(w.get("workload"), 160)}</span>'
        f'<span class="verdict {cls}">{_esc(word)}</span></span></summary>'
        f'<div class="body"><table class="objectives"><caption>Each objective, and the seal segment that draws it '
        f"({_esc(mark)} for this workload's verdict)</caption>"
        f'<thead><tr><th scope="col">Objective</th><th scope="col">Asks</th><th scope="col">Answer</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table>"
        + (f'<h4>Why</h4><ul class="reasons">{reasons}</ul>' if reasons else "")
        + (f'<h4>Readings that disagree</h4><ul class="reasons">{contradictions}</ul>' if contradictions else "")
        + _ledger(_dict(w.get("ledger")))
        + "</div></details>"
    )


def _runtime(ran: dict[str, Any] | None) -> str:
    if not isinstance(ran, dict):
        return (
            '<section class="runtime"><h2>While it ran</h2><p>No audit log was given, so this report is about the '
            "objects alone. What somebody did to a running pod after they were collected is in the API server's "
            "audit log: <code>--audit-log</code>.</p></section>"
        )
    groups: list[str] = []

    def group(title: str, entries: list[Any], line: Any, withheld: int = 0) -> None:
        if not entries and not withheld:
            return
        items = "".join(f"<li>{line(e)}</li>" for e in entries if isinstance(e, dict))
        more = f'<li class="more">and {withheld} more, in the JSON report</li>' if withheld else ""
        groups.append(f"<h3>{title}</h3><ul>{items}{more}</ul>")

    group(
        "Somebody entered a pod",
        ran.get("entered") or [],
        lambda e: f"<b>{_t(e.get('by'))}</b> {_t(e.get('how'))}: {_t(e.get('pod'))} <time>{_t(e.get('at'))}</time>",
        int(ran.get("enteredWithheld") or 0),
    )
    group(
        "A pod's token was used away from it",
        ran.get("tokenAway") or [],
        lambda e: (
            f"the token of {_t(e.get('pod'))} from <code>{_t(e.get('from'))}</code> <time>{_t(e.get('at'))}</time>"
        ),
        int(ran.get("tokenAwayWithheld") or 0),
    )
    group(
        "Somebody reached a node",
        ran.get("kubelet") or [],
        lambda e: f"<b>{_t(e.get('by'))}</b> {_t(e.get('how'))} on {_t(e.get('node'))} <time>{_t(e.get('at'))}</time>",
        int(ran.get("kubeletWithheld") or 0),
    )
    group(
        "Changed since the review",
        ran.get("changed") or [],
        lambda e: (
            f"{_t(e.get('what'))}, {_t(e.get('verb'))} by <b>{_t(e.get('by'))}</b> <time>{_t(e.get('at'))}</time>"
        ),
        int(ran.get("changedWithheld") or 0),
    )
    reasons = "".join(f"<li>{_t(r, 400)}</li>" for r in (ran.get("reasons") or []))
    policy = _dict(ran.get("policy"))
    lead = (
        f"{_t(ran.get('events'))} events from {_t(ran.get('from'))} to {_t(ran.get('to'))}; the objects were collected "
        f"at {_t(ran.get('collectedAt'))}."
    )
    blind = ""
    if reasons:
        blind = f'<div class="blind"><h3>Why this log cannot support a verdict</h3><ul>{reasons}</ul></div>'
    elif not policy.get("given"):
        blind = f'<p class="caveat">{_t(policy.get("note"), 400)}</p>'
    shown = "".join(groups) or "<p>The log shows nothing that bears on the verdict.</p>"
    return (
        f'<section class="runtime"><h2>While it ran</h2><p class="lead">{lead}</p>{blind}{shown}'
        f'<p class="caveat">{_t(ran.get("note"))}.</p></section>'
    )


def render_html(report: dict[str, Any]) -> str:
    verdict = report.get("verdict")
    word, _, cls = _state(verdict)
    headline = HEADLINES.get(verdict, "Unrecognised") if isinstance(verdict, str) else "Unrecognised"
    work = (
        WORK.get(verdict, "This report has a verdict this page has no word for; read it as not contained.")
        if isinstance(verdict, str)
        else "This report has no verdict this page can read; read it as not contained."
    )
    workloads = [w for w in report.get("workloads") or [] if isinstance(w, dict)]
    counts: dict[str, int] = {}
    for w in workloads:
        counts[_state(w.get("verdict"))[0]] = counts.get(_state(w.get("verdict"))[0], 0) + 1
    tally = ", ".join(f"{n} {k}" for k, n in sorted(counts.items(), key=lambda kv: -kv[1])) or "no workloads"
    rows = "".join(_workload(w, open_=w.get("verdict") != "contained") for w in sorted(workloads, key=_rank))
    prof = _dict(report.get("profile"))
    accepted = "".join(f"<li><code>{_t(a, 160)}</code></li>" for a in prof.get("accepted") or [])
    inp = _dict(report.get("input"))
    unread = [*(inp.get("refused") or []), *(inp.get("notRead") or [])]
    unread_html = (
        '<div class="blind"><h3>Input that was not read</h3><ul>'
        + "".join(
            f"<li>{_t(u if not isinstance(u, dict) else ', '.join(f'{k}: {v}' for k, v in u.items()), 300)}</li>"
            for u in unread
        )
        + "</ul></div>"
        if unread
        else ""
    )
    not_evaluated = report.get("notEvaluated") or []
    ne = (
        f'<p class="caveat">Not evaluated for some workload: {", ".join(_t(o, 20) for o in not_evaluated)}.</p>'
        if not_evaluated
        else ""
    )
    legend = "".join(
        f'<li><span class="mark {c}" aria-hidden="true"></span><b>{_esc(wd)}</b>, drawn {_esc(mk)}</li>'
        for wd, mk, c in (*STATES.values(), NOT_EVALUATED)
    )
    body = (
        f'<header class="placard {cls}">'
        f'<h1>{_esc(headline)}</h1><p class="exit">Exit code {_t(report.get("exitCode"), 4)}. {_esc(tally)}.</p>'
        f'<p class="work">{_esc(work)}</p></header>'
        f"<main>{unread_html}{ne}"
        f'<section class="workloads"><h2>Workloads, the worst first</h2>'
        f'<ul class="legend" aria-label="How a seal is drawn">{legend}</ul>{rows}</section>'
        f"{_runtime(report.get('runtime'))}"
        f'<section class="profile"><h2>What this verdict rests on</h2>'
        + (
            f'<p>The assumptions accepted in the profile:</p><ul class="accepted">{accepted}</ul>'
            if accepted
            else "<p>No assumption was accepted, so every path that rests on one is undetermined.</p>"
        )
        + '<p class="digest">Written by <code>kube-noob posture contain --format html</code>. '
        f"Input digest <code>{_t(report.get('inputDigest'), 80)}</code>, report schema "
        f"<code>{_t(report.get('schema'), 80)}</code>. The verdict reads configuration, exported state and logs "
        "it was given; it is not runtime detection, and it says nothing about kernel or container-runtime flaws.</p>"
        "</section></main>"
    )
    del word
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{_esc(headline)}: containment report</title><style>{_CSS}</style></head>"
        f"<body>{body}</body></html>\n"
    )


_CSS = """
:root { --ground: #edf1ef; --sheet: #fbfcfb; --ink: #15242c; --muted: #52606a; --rule: #c9d2cf;
  --ok: #276749; --open: #b3261e; --unknown: #8a6a12; --conflict: #6b3f9e; --unread: #8b979e;
  --display: Bahnschrift, "DIN Alternate", "DIN Next", "Franklin Gothic Medium", "Arial Narrow", sans-serif;
  --body: Seravek, "Gill Sans Nova", Ubuntu, Calibri, "Source Sans 3", "DejaVu Sans", sans-serif;
  --code: ui-monospace, "Cascadia Mono", Menlo, Consolas, monospace; }
* { box-sizing: border-box; }
html { background: var(--ground); color: var(--ink); font: 17px/1.55 var(--body); }
body { margin: 0; }
.placard { padding: 3rem clamp(1.25rem, 6vw, 5rem) 2.5rem; border-bottom: 6px solid var(--state, var(--ink));
  background: var(--sheet); }
.placard.ok { --state: var(--ok); } .placard.open { --state: var(--open); }
.placard.unknown { --state: var(--unknown); } .placard.conflict { --state: var(--conflict); }
.placard h1 { margin: 0; font: 700 clamp(3rem, 11vw, 7.5rem)/.92 var(--display); letter-spacing: -.02em;
  color: var(--state, var(--ink)); }
.placard .exit { margin: .9rem 0 0; font: 600 1.15rem/1.3 var(--display); }
.placard .work { margin: .6rem 0 0; max-width: 60ch; }
main { padding: 1.5rem clamp(1.25rem, 6vw, 5rem) 4rem; max-width: 76rem; }
h2 { font: 700 1.6rem/1.2 var(--display); margin: 2.75rem 0 1rem; }
h3 { font: 700 1.1rem/1.3 var(--display); margin: 1.5rem 0 .4rem; }
h4 { font: 700 1rem/1.3 var(--display); margin: 1.1rem 0 .3rem; }
code { font: .86em/1.4 var(--code); overflow-wrap: anywhere; }
.legend { list-style: none; padding: 0; margin: 0 0 1.25rem; display: flex; flex-wrap: wrap; gap: .4rem 1.4rem;
  color: var(--muted); font-size: .92rem; }
.mark { display: inline-block; width: 1.8rem; height: 5px; vertical-align: middle; margin-right: .5rem; }
.mark.ok { background: var(--ok); }
.mark.open { background: linear-gradient(90deg, var(--open) 38%, transparent 38% 62%, var(--open) 62%); }
.mark.unknown { background: repeating-linear-gradient(90deg, var(--unknown) 0 5px, transparent 5px 9px); }
.mark.conflict { height: 7px; border-top: 2px solid var(--conflict); border-bottom: 2px solid var(--conflict); }
.mark.unread { height: 3px; background: repeating-linear-gradient(90deg, var(--unread) 0 2px, transparent 2px 6px); }
.workload { background: var(--sheet); border-left: 6px solid var(--state, var(--rule)); margin: 0 0 .9rem; }
.workload.ok { --state: var(--ok); } .workload.open { --state: var(--open); }
.workload.unknown { --state: var(--unknown); } .workload.conflict { --state: var(--conflict); }
.workload > summary { display: flex; align-items: center; gap: 1.25rem; padding: .9rem 1.25rem; cursor: pointer;
  list-style: none; }
.workload > summary::-webkit-details-marker { display: none; }
.workload > summary:focus-visible { outline: 3px solid var(--ink); outline-offset: 2px; }
.who { display: flex; flex-direction: column; gap: .15rem; min-width: 0; }
.name { font: 600 1.15rem/1.3 var(--display); overflow-wrap: anywhere; }
.verdict { font-weight: 700; color: var(--state); }
.seal { flex: none; }
.seal path, .seal line { fill: none; stroke-width: 7; stroke-linecap: butt; }
.seal .ok { stroke: var(--ok); } .seal .open { stroke: var(--open); stroke-linecap: round; }
.seal .unknown { stroke: var(--unknown); stroke-dasharray: 5 4; }
.seal .conflict { stroke: var(--conflict); } .seal line.conflict { stroke-width: 3; }
.seal .unread { stroke: var(--unread); stroke-width: 3; stroke-dasharray: 1 5; stroke-linecap: round; }
.seal line.open { stroke-width: 4; }
.seal .oid { font: 600 11px var(--display); fill: var(--muted); text-anchor: middle; dominant-baseline: central; }
.body { padding: 0 1.25rem 1.25rem; }
.objectives { border-collapse: collapse; width: 100%; max-width: 52rem; font-size: .95rem; }
.objectives caption { text-align: left; color: var(--muted); font-size: .85rem; padding-bottom: .4rem; }
.objectives th, .objectives td { text-align: left; padding: .3rem .8rem .3rem 0; border-bottom: 1px solid var(--rule);
  vertical-align: top; }
.objectives thead th { font-weight: 600; color: var(--muted); }
.objectives tr.open .st { color: var(--open); font-weight: 700; } .objectives tr.ok .st { color: var(--ok); }
.objectives tr.unknown .st { color: var(--unknown); font-weight: 600; }
.objectives tr.conflict .st { color: var(--conflict); font-weight: 600; }
.reasons { margin: .2rem 0; padding-left: 1.2rem; max-width: 70ch; }
.ledger { display: grid; grid-template-columns: repeat(auto-fit, minmax(15rem, 1fr)); gap: 1.25rem; margin-top: 1rem; }
.ledger .col { border-top: 3px solid var(--rule); padding-top: .2rem; }
.ledger .cut { border-top-color: var(--open); } .ledger .supply { border-top-color: var(--unknown); }
.ledger ul { list-style: none; padding: 0; margin: .3rem 0 0; }
.ledger li { margin: 0 0 .6rem; } .ledger .path { display: block; }
.ledger code { color: var(--muted); }
.explain, .none, .more, .caveat, .digest { color: var(--muted); font-size: .92rem; }
.explain { margin: .1rem 0 .3rem; }
.runtime ul, .accepted { padding-left: 1.2rem; }
.runtime li { margin: .2rem 0; }
.runtime time { color: var(--muted); font-size: .9rem; margin-left: .3rem; }
.blind { border-left: 6px solid var(--unknown); background: var(--sheet); padding: .6rem 1.1rem; margin: 1rem 0; }
.blind h3 { margin-top: .4rem; }
@media (max-width: 34rem) { .workload > summary { align-items: flex-start; } .seal { width: 84px; height: 84px; } }
@media print { html { background: #fff; } .placard, .workload, .blind { background: #fff; }
  .workload { break-inside: avoid; } details:not([open]) > .body { display: block; } }
@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
"""
