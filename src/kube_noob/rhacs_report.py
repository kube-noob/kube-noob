"""One page and plain tables of what `rhacs check`, `rhacs bypasses` and `vuln layers` found (G695).

Whoever opens it has a minute. So it begins with what is wrong in one sentence, then the few things to do first with
who does them, and then the evidence: who went around the guard, what each workload breaks, and each image by the line
that brought its holes. What was not checked has a section of its own, and no count hides it. The page loads nothing.

The tables are for whoever has to work through all of it: one row for each finding, one file for each kind.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

from kube_noob import report_html as page
from kube_noob import rhacs_bypass, rhacs_run, sanitize
from kube_noob.vuln import layers

Obj = dict[str, Any]

_SEVERITIES = ("critical", "high", "medium", "low")
_esc = page._esc

_CSS = """
.skip { position: absolute; left: -999rem; }
.skip:focus { left: 1rem; top: 1rem; background: var(--bg); padding: .6rem; border: 2px solid var(--link); }
:focus-visible { outline: 3px solid var(--link); outline-offset: 2px; }
.tiles.four { grid-template-columns: repeat(4, minmax(0, 1fr)); }
table.cards th { white-space: normal; } table.cards td { overflow-wrap: break-word; }
table.cards td.n, .tag { overflow-wrap: normal; }
.hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
nav a { display: inline-block; padding: .3rem .1rem; }
:target { scroll-margin-top: 1rem; outline: 2px solid var(--link); outline-offset: 4px; }
ol.first { padding-left: 1.4rem; margin: .4rem 0 1rem; }
ol.first li { margin: .55rem 0; max-width: 80ch; }
ol.first .who { color: var(--dim); display: block; font-size: .88rem; }
.tag { display: inline-block; border: 1px solid currentColor; border-radius: 3px; padding: 0 .4rem; font-size: .8rem;
       font-weight: 600; white-space: nowrap; }
.tag.bad { color: var(--bad); } .tag.ok { color: var(--ok); } .tag.dim { color: var(--dim); }
details { border-top: 1px solid var(--line); padding: .55rem 0; }
summary { cursor: pointer; min-height: 1.75rem; }
summary .count { color: var(--dim); }
.bar { display: flex; height: .8rem; min-width: 8rem; }
.bar i { display: block; height: 100%; border-right: 1px solid var(--bg); }
.bar .critical { background: #8f1d23; } .bar .high { background: #c2410c; }
.bar .medium { background: #8a6100; } .bar .low { background: #5b6b80; } .bar .rest { background: #70757f; }
@media (prefers-color-scheme: dark) { .bar .critical { background: #ff8a8f; } .bar .high { background: #f08a4b; }
  .bar .medium { background: #d9b13b; } .bar .low { background: #9fb0c6; } .bar .rest { background: #8e95a1; } }
.key { font-size: .85rem; color: var(--dim); } .key .bar { display: inline-flex; min-width: 1.1rem; width: 1.1rem;
       vertical-align: middle; margin: 0 .25rem 0 .8rem; }
code.line { word-break: break-word; }
dl.facts { display: grid; grid-template-columns: max-content 1fr; gap: .15rem 1rem; margin: .5rem 0; }
dl.facts dt { color: var(--dim); } dl.facts dd { margin: 0; }
@media (max-width: 40rem) { .tiles.four { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .tiles.four > div { padding: .7rem .6rem; border-right: 0; }
  table.cards thead { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
  table.cards, table.cards tbody, table.cards tr { display: block; }
  table.cards tr { border: 1px solid var(--line); border-radius: 3px; margin: 0 0 .7rem; padding: .3rem .6rem; }
  table.cards td, table.cards td.n { display: grid; grid-template-columns: 7.5rem 1fr; gap: .6rem; border: 0;
    text-align: left; white-space: normal; padding: .2rem 0; }
  table.cards td::before { content: attr(data-label); color: var(--dim); }
  table.cards td:has(> div:empty) { display: none; }
  dl.facts { grid-template-columns: 1fr; } dl.facts dd { margin-bottom: .4rem; } }
@media print { body { background: #fff; } table.cards td { overflow-wrap: anywhere; }
  details::details-content { content-visibility: visible; display: block; height: auto; }
  .bar i { print-color-adjust: exact; -webkit-print-color-adjust: exact; } a { color: inherit; } }
"""


def build(
    ps: rhacs_run.Policies,
    objects: Sequence[Any],
    images: Sequence[Obj],
    log: Iterable[str] | None,
    *,
    ticket: str = "",
    complete: bool = False,
    cluster: str = "",
    now: dt.datetime | None = None,
) -> Obj:
    """All three answers, and what to do first."""
    now = now or dt.datetime.now(dt.UTC)
    checked = rhacs_run.check(ps, objects, complete=complete, cluster=cluster, image=False, now=now)
    passed = rhacs_bypass.report(ps, objects, log, ticket=ticket, cluster=cluster, now=now)
    fixes = {p.name: " ".join(str(p.raw.get("remediation") or "").split()) for p in ps.held}
    for row in checked["results"]:
        if fixes.get(row["policy"]):
            row["fix"] = fixes[row["policy"]]
    out: Obj = {
        "command": "rhacs report",
        "made": now.strftime("%Y-%m-%d %H:%M UTC"),
        "policies": checked,
        "breakGlass": passed,
        "images": list(images),
    }
    out["summary"] = _summary(out)
    out["doFirst"] = _first(out)
    return out


def _summary(r: Obj) -> Obj:
    broken = [x for x in r["policies"]["results"] if x["result"] == "violated"]
    return {
        "workloads": r["policies"]["summary"]["workloads"],
        "policiesAsked": r["policies"]["summary"]["policies"],
        "violations": len(broken),
        "workloadsWithViolations": len({x["about"] for x in broken}),
        "violationsBySeverity": {s: sum(x["severity"] == s for x in broken) for s in _SEVERITIES},
        "breakGlassOpen": r["breakGlass"]["summary"]["open"],
        "images": len(r["images"]),
        "vulnerabilities": sum(i["summary"]["vulnerabilities"] for i in r["images"]),
        "fixableVulnerabilities": sum(i["summary"]["fixable"] for i in r["images"]),
        "secrets": sum(i["summary"]["secrets"] for i in r["images"]),
    }


def _many(n: int, one: str, many: str = "") -> str:
    return f"{n:,} {one if n == 1 else many or one + 's'}"


def _short(image: str) -> str:
    """An image without its registry and path, as people say it. The full name stands in its own section."""
    return image.rpartition("/")[2] or image


def _steps(rows: Sequence[Obj]) -> str:
    known = [str(x["step"]) for x in rows if x["step"]]
    if not known:
        return "a step the scan does not name"
    return ("step " if len(known) == 1 else "steps ") + ", ".join(known[:4]) + (" and more" if len(known) > 4 else "")


def _first(r: Obj) -> list[Obj]:
    """What to do first: what is open to everybody now, then what one change ends the most of. At most two of a kind,
    so that a long list of one does not hide the others, and each with where its evidence is on the page."""
    vulnerable = ("vulnerability", "vulnerabilities")
    kinds: list[list[Obj]] = [[], [], [], []]
    for n, b in enumerate(r["breakGlass"]["bypasses"], 1):
        if b["open"]:
            hard = [p["policy"] for p in b.get("past", []) if p["wouldHaveBlocked"]]
            why = f"Open for at least {_long(b['hours'])}. " if b.get("hours") else ""
            why += (
                f"RHACS would block it for {hard[0]}" + (f" and {len(hard) - 1} more" if len(hard) > 1 else "") + "."
                if hard
                else "RHACS lets every change to it through."
            )
            kinds[0].append(
                {
                    "do": f"Take break-glass off {b['workload']} in {b['namespace']}",
                    "why": why,
                    "at": f"b{n}",
                    "who": f"set by {b['by']}" if b["by"] else "nobody on record set it",
                }
            )
    for n, i in enumerate(r["images"], 1):
        name, at = _short(i["image"]), f"i{n}"
        held = [x for x in i["layers"] if x["secrets"]]
        if held:
            many = sum(len(x["secrets"]) for x in held)
            kinds[1].append(
                {
                    "do": f"Replace {_many(many, 'secret')} in {name}",
                    "at": at,
                    "who": "whoever owns the image",
                    "why": f"Everybody who can pull the image can read {'it' if many == 1 else 'them'}. "
                    f"See {_steps(held)}.",
                }
            )
        base = [x for x in i["layers"] if x["of"] == layers.BASE]
        if many := sum(x["fixable"] for x in base):
            bad = sum(h["severity"] == "critical" and bool(h["fixedBy"]) for x in base for h in x["findings"])
            kinds[2].append(
                {
                    "do": f"Use a newer base image for {name}",
                    "at": at,
                    "who": "whoever owns the image",
                    "n": many,
                    "why": f"It fixes up to {_many(many, *vulnerable)}"
                    + (f", {bad} critical." if bad else ".")
                    + (" Where the base image ends is a guess." if i["baseEnds"] == "guessed" else ""),
                }
            )
        mine = [x for x in i["layers"] if x["of"] != layers.BASE and x["fixable"] and x["step"]]
        mine.sort(key=lambda x: (-x["bySeverity"]["critical"], -x["bySeverity"]["high"], -x["fixable"]))
        for x in mine[:1]:
            kinds[2].append(
                {
                    "do": f"Update what step {x['step']} of {name} installs",
                    "at": at,
                    "who": _who(x),
                    "n": x["fixable"],
                    "why": f"It fixes {_many(x['fixable'], *vulnerable)}.",
                }
            )
    kinds[2].sort(key=lambda x: -x.pop("n"))
    by: dict[str, set[str]] = {}
    rank: dict[str, int] = {}
    for x in r["policies"]["results"]:
        if x["result"] == "violated" and x["policy"] != rhacs_bypass.ITS_OWN:
            by.setdefault(x["policy"], set()).add(x["about"])
            rank[x["policy"]] = _SEVERITIES.index(x["severity"]) if x["severity"] in _SEVERITIES else 9
    for policy in sorted(by, key=lambda p: (rank[p], -len(by[p]), p)):
        where = sorted(by[policy])
        kinds[3].append(
            {
                "do": f"Fix “{policy}” on {_many(len(where), 'workload')}",
                "at": "workloads",
                "who": "whoever owns the workload",
                "why": f"{'First: ' if len(where) > 1 else ''}{where[0]}.",
            }
        )
    out = []
    for held in kinds:
        out += held[:2]
        if len(held) > 2 and held is kinds[0]:
            out[-1] = {
                **held[1],
                "do": f"Take break-glass off {len(held) - 1} more workloads",
                "at": "break-glass",
                "why": "Each is past every policy.",
                "who": "listed under Break-glass",
            }
    return out


def _when(text: Any) -> str:
    """A time as people read it. What is no time is told as it stands."""
    try:
        at = dt.datetime.fromisoformat(str(text).replace("Z", "+00:00")).astimezone(dt.UTC)
    except ValueError:
        return str(text)
    return f"{at.day} {at:%b %Y, %H:%M} UTC"


def _who(x: Obj) -> str:
    return {layers.BASE: "whoever makes the base image", layers.YOURS: "whoever owns the image"}.get(
        x["of"], "not known: the report of the base image was not given"
    )


def _long(hours: float) -> str:
    return f"{hours:g} hours" if hours < 48 else f"{hours / 24:.0f} days"


def _headline(r: Obj) -> str:
    s = r["summary"]
    parts = []
    if n := s["breakGlassOpen"]:
        parts.append(f"{_many(n, 'workload')} {'is' if n == 1 else 'are'} past every RHACS policy right now")
    if s["violations"]:
        n = s["workloadsWithViolations"]
        parts.append(f"{n:,} of {_many(s['workloads'], 'workload')} {'breaks' if n == 1 else 'break'} a policy")
    if s["secrets"]:
        parts.append(f"{_many(s['secrets'], 'secret')} {'is' if s['secrets'] == 1 else 'are'} in images")
    if s["vulnerabilities"] and len(parts) < 3:
        parts.append(
            f"{s['fixableVulnerabilities']:,} of {_many(s['vulnerabilities'], 'vulnerability', 'vulnerabilities')} "
            "can be fixed today"
        )
    if not parts:
        return "Nothing was found, but not everything was checked." if _gaps(r) else "Nothing was found."
    return ". ".join(parts[:3]) + "."


def _gaps(r: Obj) -> list[tuple[str, str]]:
    out = [("Policies", f"{x['object']}: {x['why']}") for x in r["policies"]["notRead"]]
    n = r["policies"]["summary"]["undetermined"]
    if n:
        out.append(
            (
                "Policies",
                f"{_many(n, 'answer')} not determined, because the files do not hold what the policy asks "
                "about. They are marked in the table of each workload",
            )
        )
    left = r["policies"]["leftOut"]["needOnlyTheImage"]
    if left:
        out.append(
            (
                "Policies",
                f"{_many(len(left), 'policy', 'policies')} ask only what is in an image, and were not asked: "
                + ", ".join(left[:6])
                + (f" and {len(left) - 6} more" if len(left) > 6 else ""),
            )
        )
    out += [("Policies", f"{x['policy']}: guards nothing. {x['why']}") for x in r["policies"].get("guardsNothing", [])]
    out += [
        ("Policies", f"{x['policy']}: RHACS would not run it. {x['why']}") for x in r["policies"].get("refused", [])
    ]
    out += [("Break-glass", x) for x in r["breakGlass"]["notDetermined"]]
    if r["breakGlass"]["log"] is None:
        out.append(
            ("Break-glass", "No audit log was given, so who set it, and what was taken away again, is not known")
        )
    out += [("Images", f"{i['image']}: {g}") for i in r["images"] for g in i["notDetermined"]]
    if not r["images"]:
        out.append(("Images", "No scan was given, so nothing is said about vulnerabilities and secrets in images"))
    return out


# -- the page ----------------------------------------------------------------------------------------------------------


def _table(caption: str, headers: Sequence[str], rows: Sequence[Sequence[str]], numeric: Iterable[int] = ()) -> str:
    """A table whose cells are markup already. On a narrow screen each row is a card and each cell says what it is,
    and the roles say to a screen reader that it is a table all the same."""
    num = set(numeric)
    shown = rows[: page.MAX_ROWS]
    names = [_esc(h) for h in headers]
    head = "".join(
        f'<th scope="col" role="columnheader"{" class=n" if i in num else ""}>{h}</th>' for i, h in enumerate(names)
    )
    body = "".join(
        '<tr role="row">'
        + "".join(
            f'<td role="cell" data-label="{names[i]}"{" class=n" if i in num else ""}><div>{c}</div></td>'
            for i, c in enumerate(row)
        )
        + "</tr>"
        for row in shown
    )
    more = ""
    if len(rows) > len(shown):
        more = f'<p class="note">{len(rows) - len(shown):,} more rows are in the CSV files and the JSON output.</p>'
    return (
        f'<table class="cards" role="table"><caption class="hidden">{_esc(caption)}</caption>'
        f'<thead role="rowgroup"><tr role="row">{head}</tr></thead><tbody role="rowgroup">{body}</tbody></table>'
        f"{more}"
    )


def _tag(word: str, how: str = "dim") -> str:
    return f'<span class="tag {how}">{_esc(word)}</span>'


def _severity(word: str) -> str:
    return _tag(word or "none", "bad" if word in ("critical", "high") else "dim")


def _bar(by: Obj, most: int) -> str:
    total = sum(by.values())
    if not total or not most:
        return ""
    parts = [(k, by.get(k, 0)) for k in _SEVERITIES]
    parts.append(("rest", total - sum(n for _, n in parts)))
    held = "".join(f'<i class="{k}" style="width:{100 * n / most:.2f}%"></i>' for k, n in parts if n)
    said = ", ".join(f"{n} {k if k != 'rest' else 'other'}" for k, n in parts if n)
    return f'<div class="bar" role="img" aria-label="{_esc(said)}">{held}</div>{_esc(said)}'


def _bypasses(r: Obj) -> list[str]:
    b = r["breakGlass"]
    rows = b["bypasses"]
    out = ['<h2 id="break-glass">Break-glass: who went around RHACS</h2>']
    if not rows:
        known = b["log"] is not None and not b["notDetermined"]
        out.append(
            "<p>No workload has the break-glass annotation"
            + (", and nobody set it in the time of the audit log.</p>" if known else " in these files.</p>")
        )
        return out
    out.append(
        "<p>The annotation <code>admission.stackrox.io/break-glass</code> lets a workload past every policy, "
        "and every later change of it too. RHACS can alert that it is there. It does not keep who set it, "
        "for how long, or what it went past.</p>"
    )
    cells = []
    for n, x in enumerate(rows, 1):
        hard = [p["policy"] for p in x.get("past", []) if p["wouldHaveBlocked"]]
        soft = [p["policy"] for p in x.get("past", []) if not p["wouldHaveBlocked"]]
        past = f"Not known: {_esc(x['pastUnknown'])}" if "past" not in x else ""
        if hard:
            past += "<strong>Would have been blocked:</strong> " + _esc(", ".join(hard)) + "<br>"
        if soft:
            past += _esc(f"Alert only: {', '.join(soft[:4])}" + (f" and {len(soft) - 4} more" if len(soft) > 4 else ""))
        who = _esc(x["by"] or "Not on record") + (f"<br>acting as {_esc(x['actingAs'])}" if x["actingAs"] else "")
        since = _esc(_when(x["since"]) if x["since"] else "Not known")
        if x.get("hours"):
            since += f"<br><span class=note>for {'at least ' if x['atLeast'] else ''}{_long(x['hours'])}</span>"
        ticket = _esc(x["text"] or "Nothing") + ("" if x.get("accountedFor", True) else " " + _tag("no ticket", "bad"))
        cells.append(
            [
                f'<span id="b{n}">' + (_tag("open", "bad") if x["open"] else _tag("ended", "ok")) + "</span>",
                f"{_esc(x['workload'])}<br><span class=note>{_esc(x['namespace'])}</span>",
                who,
                since,
                ticket,
                f"{x['changesLetThrough']:,}" if x["changesLetThrough"] else "Not known",
                past or "No policy is broken",
            ]
        )
    out.append(
        _table(
            "Each use of break-glass",
            ["State", "Workload", "Set by", "Since", "Reason given", "Changes let through", "Policies not applied"],
            cells,
            {5},
        )
    )
    if b["neverAsked"]:
        listed = "; ".join(
            f"{x['who']} ({_many(x['changes'], 'change')}, because of {x['because']})" for x in b["neverAsked"][:8]
        )
        out.append(f'<p class="note">RHACS also never asks about: {_esc(listed)}.</p>')
    if b["namespacesNeverBlocked"]:
        out.append(
            f'<p class="note">RHACS never blocks in these namespaces, by their name alone: '
            f"{_esc(', '.join(b['namespacesNeverBlocked'][:20]))}.</p>"
        )
    return out


def _workloads(r: Obj) -> list[str]:
    out = ['<h2 id="workloads">Workloads that break a policy</h2>']
    by: dict[str, list[Obj]] = {}
    for x in r["policies"]["results"]:
        by.setdefault(x["about"], []).append(x)
    s = r["summary"]
    out.append(
        f"<p>{_many(s['policiesAsked'], 'policy', 'policies')} were asked about each of "
        f"{_many(s['workloads'], 'workload')}.</p>"
    )
    if not s["violations"]:
        out.append("<p>No workload breaks a policy that could be decided.</p>")

    def worst(rows: list[Obj]) -> tuple[Any, ...]:
        hit = [x for x in rows if x["result"] == "violated"]
        return tuple(-sum(x["severity"] == k for x in hit) for k in _SEVERITIES)

    clean = {a for a, rows in by.items() if not any(x["result"] == "violated" for x in rows)}
    listed = sorted((kv for kv in by.items() if kv[0] not in clean), key=lambda kv: (worst(kv[1]), kv[0]))
    for i, (about, rows) in enumerate(listed[: page.MAX_ROWS]):
        hit = [x for x in rows if x["result"] == "violated"]
        dark = len(rows) - len(hit)
        said = ", ".join(f"{n} {k}" for k in _SEVERITIES if (n := sum(x["severity"] == k for x in hit)))
        said = said or ("no violation" if hit == [] else f"{len(hit)} without a severity")
        cells = []
        for x in rows:
            sure = x["result"] == "violated"
            what = (
                "<br>".join(_esc(m) for m in x.get("matched", [])[:3])
                if sure
                else "The files do not hold "
                + _esc("; ".join(dict.fromkeys(m.partition(": ")[2] or m for m in x.get("missing", []))))
            )
            cells.append(
                [
                    _severity(x["severity"]) if sure else _tag("not determined"),
                    _esc(x["policy"]),
                    what,
                    _esc(x.get("fix", "")) if sure else "",
                ]
            )
        out.append(
            f"<details{' open' if i == 0 and hit else ''}><summary><strong>{_esc(about)}</strong> "
            f'<span class="count">{_esc(said)}{f"; {dark} not determined" if dark else ""}</span></summary>'
            + _table(f"Policies of {about}", ["Severity", "Policy", "What matched", "How to fix it"], cells)
            + "</details>"
        )
    if clean:
        out.append(
            f"<p>No violation, but some policies not determined: {_esc(', '.join(sorted(clean)[:20]))}"
            + (f" and {len(clean) - 20} more" if len(clean) > 20 else "")
            + ".</p>"
        )
    if len(listed) > page.MAX_ROWS:
        out.append(f'<p class="note">{len(listed) - page.MAX_ROWS:,} more workloads are in the CSV files.</p>')
    return out


_ENDS = {
    "known": "Known, from the base image's own report",
    "guessed": "Guessed, from the last CMD before your steps",
    "unknown": "Not known. Give the base image's report to tell its vulnerabilities from yours",
}
_WHOSE = {layers.BASE: "Base image", layers.YOURS: "Your steps", layers.UNKNOWN: "Not known"}


def _images(r: Obj) -> list[str]:
    out = ['<h2 id="images">Images, by the build step that brought each vulnerability</h2>']
    if not r["images"]:
        out.append("<p>No scan was given. Add one with <code>-r</code> to see what each build step brought.</p>")
        return out
    out.append(
        '<p class="key" aria-hidden="true">Colours:'
        + "".join(f'<span class="bar"><i class="{k}" style="width:100%"></i></span>{k}' for k in _SEVERITIES)
        + "</p>"
    )
    for n, i in enumerate(r["images"], 1):
        s = i["summary"]
        held = [x for x in i["layers"] if x["vulnerabilities"] or x["secrets"]]
        most = max((x["vulnerabilities"] for x in held), default=0)
        out.append(f'<h3 id="i{n}">{_esc(i["image"])}</h3>')
        whose = f"{s['base']:,} from the base image, {s['yours']:,} from your steps"
        if dark := s["ownerUnknown"] + s["unplaced"]:
            whose += f", {dark:,} not known whose"
        out.append(
            f'<dl class="facts"><dt>Vulnerabilities</dt><dd>{s["vulnerabilities"]:,}, '
            f"of which {s['fixable']:,} have a fixed version</dd>"
            f"<dt>Come from</dt><dd>{_esc(whose)}</dd><dt>Secrets</dt><dd>{s['secrets']:,}</dd>"
            f"<dt>Where the base ends</dt><dd>{_esc(_ENDS[i['baseEnds']])}</dd></dl>"
        )
        if not held:
            out.append(
                "<p>No vulnerability and no secret was found.</p>"
                if i["looked"]
                else "<p>Not known: this scan does not say that it looked at any package.</p>"
            )
            continue
        out.append(
            _table(
                f"Steps of {i['image']} that brought something",
                ["Step", "Comes from", "Instruction", "Vulnerabilities", "Fixable", "Secrets", "What to do"],
                [
                    [
                        _esc(x["step"] or "none"),
                        _esc(_WHOSE[x["of"]]),
                        f'<code class="line">{_esc(x["instruction"][:160])}</code>',
                        _bar(x["bySeverity"], most),
                        f"{x['fixable']:,}",
                        f"{len(x['secrets']):,}",
                        _esc(x["next"]),
                    ]
                    for x in held
                ],
                {4, 5},
            )
        )
        for x in held:
            if x["secrets"]:
                out.append(
                    f"<details open><summary>Secrets of step {_esc(x['step'] or 'unknown')} "
                    f'<span class="count">{len(x["secrets"])}, values are never shown</span></summary>'
                    + _table(
                        f"Secrets of step {x['step']}",
                        ["Severity", "Kind", "Where"],
                        [[_severity(z["severity"]), _esc(z["rule"]), _esc(z["where"])] for z in x["secrets"]],
                    )
                    + "</details>"
                )
            if x["findings"]:
                out.append(
                    f"<details><summary>Vulnerabilities of step {_esc(x['step'] or 'unknown')} "
                    f'<span class="count">{x["vulnerabilities"]:,}</span></summary>'
                    + _table(
                        f"Vulnerabilities of step {x['step']}",
                        ["Severity", "Vulnerability", "Package", "Installed", "Fixed by"],
                        [
                            [
                                _severity(h["severity"]),
                                _esc(h["cve"]) + (" " + _tag("used in attacks", "bad") if h["knownExploited"] else ""),
                                _esc(h["package"]),
                                _esc(h["installed"]),
                                _esc(h["fixedBy"] or "No fix yet"),
                            ]
                            for h in x["findings"]
                        ],
                    )
                    + "</details>"
                )
    return out


def html(r: Obj, version: str = "") -> str:
    s = r["summary"]
    title = "RHACS policy report"
    head = _headline(r)
    gaps = _gaps(r)

    def tile(n: int, what: str, of: str, bad: bool) -> str:
        return (
            f'<div><div class="big{" harm" if bad and n else ""}">{n:,}</div><div class="what">{_esc(what)}</div>'
            f'<div class="of">{_esc(of)}</div></div>'
        )

    tiles = [
        tile(s["breakGlassOpen"], "Break-glass open", "workloads past every policy", True),
        tile(
            s["workloadsWithViolations"],
            "Workloads to fix",
            f"of {s['workloads']:,} read, {s['violations']:,} violations"
            + (f"; {unread:,} not read" if (unread := len(r["policies"]["notRead"])) else ""),
            True,
        ),
        tile(
            s["fixableVulnerabilities"],
            "Fixable vulnerabilities",
            f"of {s['vulnerabilities']:,} in {_many(s['images'], 'image')}",
            False,
        ),
        tile(s["secrets"], "Secrets in images", f"in {_many(s['images'], 'image')}", True),
    ]
    if not any(i["looked"] for i in r["images"]):
        tiles[2:] = [
            '<div><div class="big">—</div><div class="what">Vulnerabilities and secrets</div>'
            '<div class="of">no scan '
            "that says what it looked at</div></div>"
        ] * 1
    first = "".join(
        f'<li><a href="#{_esc(x["at"])}"><strong>{_esc(x["do"])}</strong></a>. '
        f'{_esc(x["why"])}<span class="who">Who: {_esc(x["who"])}</span></li>'
        for x in r["doFirst"]
    )
    links = [("first", "Do these first")] * bool(first) + [
        ("break-glass", "Break-glass"),
        ("workloads", "Workloads"),
        ("images", "Images"),
        ("gaps", f"Not checked ({len(gaps)})"),
    ]
    log = r["breakGlass"]["log"]
    span = f"The audit log covers {_when(log['from'])} to {_when(log['to'])}." if log and log["from"] else ""
    return "\n".join(
        [
            "<!doctype html>",
            '<html lang="en"><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f"<title>{_esc(title)}</title>",
            f"<style>{page._CSS}{_CSS}</style></head><body>",
            '<a class="skip" href="#main">Skip to the report</a>',
            f'<main id="main"><h1>{_esc(title)}</h1>',
            f'<p class="sub">Made {_esc(r["made"])} by kube-noob {_esc(version)}. {_esc(span)}</p>',
            f'<p class="verdict">{_esc(head)}</p>',
            f'<div class="tiles four">{"".join(tiles)}</div>',
            '<nav aria-label="Sections"><p>'
            + " · ".join(f'<a href="#{i}">{_esc(t)}</a>' for i, t in links)
            + "</p></nav>",
            *([f'<h2 id="first">Do these first</h2><ol class="first">{first}</ol>'] if first else []),
            *_bypasses(r),
            *_workloads(r),
            *_images(r),
            '<h2 id="gaps">What was not checked</h2>',
            _table("What this report does not know", ["About", "What"], [[_esc(a), _esc(b)] for a, b in gaps])
            if gaps
            else "<p>Everything that was asked has an answer.</p>",
            "<details><summary>How this was counted</summary><ul>",
            *(
                f"<li>{_esc(x[0].upper() + x[1:])}.</li>"
                for x in dict.fromkeys(
                    [
                        *r["policies"]["limits"],
                        *r["breakGlass"]["limits"],
                        *(x for i in r["images"] for x in i["limits"]),
                    ]
                )
            ),
            "<li>A vulnerability is counted once for each place of a package it is in.</li>",
            "</ul></details></main></body></html>",
            "",
        ]
    )


# -- the tables --------------------------------------------------------------------------------------------------------


def _cell(v: Any) -> str:
    """Text that a spreadsheet does not run: one that begins like a formula gets a quote in front."""
    said = sanitize.one_line("" if v is None else "yes" if v is True else "no" if v is False else str(v))
    return "'" + said if said[:1] in "=+-@\t" and said else said


def _csv(headers: Sequence[str], rows: Iterable[Sequence[Any]]) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\r\n")
    w.writerow(headers)
    w.writerows([_cell(v) for v in row] for row in rows)
    return out.getvalue()


def tables(r: Obj) -> dict[str, str]:
    """File name -> text. Every row of every kind, and an empty table where nothing was found."""
    each = [(i, x) for i in r["images"] for x in i["layers"]]
    return {
        "policies.csv": _csv(
            ["result", "severity", "policy", "workload", "what matched", "not in the input", "how to fix it"],
            (
                [
                    x["result"],
                    x["severity"],
                    x["policy"],
                    x["about"],
                    " | ".join(x.get("matched", [])),
                    " | ".join(x.get("missing", [])),
                    x.get("fix"),
                ]
                for x in r["policies"]["results"]
            ),
        ),
        "break-glass.csv": _csv(
            [
                "open",
                "workload",
                "namespace",
                "set by",
                "acting as",
                "how",
                "since",
                "hours",
                "still open after that",
                "reason given",
                "ticket ok",
                "changes let through",
                "changed by",
                "ended",
                "ended by",
                "why ended",
                "would have been blocked by",
                "alert only",
            ],
            (
                [
                    b["open"],
                    b["workload"],
                    b["namespace"],
                    b["by"],
                    b["actingAs"],
                    b["how"],
                    b["since"],
                    b.get("hours"),
                    b.get("atLeast"),
                    b["text"],
                    b.get("accountedFor"),
                    b["changesLetThrough"],
                    " | ".join(b["changedBy"]),
                    b["ended"],
                    b["endedBy"],
                    b["whyEnded"],
                    " | ".join(p["policy"] for p in b.get("past", []) if p["wouldHaveBlocked"]),
                    " | ".join(p["policy"] for p in b.get("past", []) if not p["wouldHaveBlocked"]),
                ]
                for b in r["breakGlass"]["bypasses"]
            ),
        ),
        "vulnerabilities.csv": _csv(
            [
                "image",
                "severity",
                "vulnerability",
                "package",
                "installed",
                "fixed by",
                "used in attacks",
                "build step",
                "whose",
                "instruction",
            ],
            (
                [
                    i["image"],
                    h["severity"],
                    h["cve"],
                    h["package"],
                    h["installed"],
                    h["fixedBy"],
                    h["knownExploited"],
                    x["step"],
                    _WHOSE[x["of"]].lower(),
                    x["instruction"],
                ]
                for i, x in each
                for h in x["findings"]
            ),
        ),
        "secrets.csv": _csv(
            ["image", "severity", "kind", "where", "build step", "whose", "instruction"],
            (
                [i["image"], z["severity"], z["rule"], z["where"], x["step"], _WHOSE[x["of"]].lower(), x["instruction"]]
                for i, x in each
                for z in x["secrets"]
            ),
        ),
        "not-checked.csv": _csv(["about", "what"], _gaps(r)),
    }


def write_tables(r: Obj, folder: str) -> list[str]:
    at = Path(folder)
    at.mkdir(parents=True, exist_ok=True)
    made = tables(r)
    if there := [n for n in made if (at / n).exists()]:
        raise FileExistsError(f"{at / there[0]} is there already: nothing is overwritten, give another folder")
    for name, text in made.items():
        (at / name).write_bytes(text.encode("utf-8"))
    return list(made)


def exit_code(r: Obj) -> int:
    codes = {
        rhacs_run.exit_code(r["policies"]),
        rhacs_bypass.exit_code(r["breakGlass"]),
        *(layers.exit_code(i) for i in r["images"]),
    }
    return 1 if 1 in codes else 5 if 5 in codes else 0


def text(r: Obj) -> str:
    out = [_headline(r)]
    out += [f"{n}. {x['do']}. {x['why']} Who: {x['who']}" for n, x in enumerate(r["doFirst"], 1)]
    out.append(f"not checked: {_many(len(_gaps(r)), 'thing')}, listed in the report")
    return "\n".join(sanitize.one_line(x) for x in out)
