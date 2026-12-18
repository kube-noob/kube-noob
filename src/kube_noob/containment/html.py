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
    if value == "not evaluated":
        return NOT_EVALUATED
    return STATES.get(value, UNRECOGNISED) if isinstance(value, str) else UNRECOGNISED


#: How bad each drawn state is, worst first; "not evaluated" weighs as undetermined, unrecognised as the worst.
_WEIGHT = {
    "unrecognised": 0,
    "not contained": 1,
    "contradicted": 2,
    "undetermined": 3,
    "not evaluated": 3,
    "contained": 4,
}


def _worst(states: list[tuple[str, str, str]]) -> tuple[str, str, str]:
    return min(states, key=lambda s: _WEIGHT[s[0]]) if states else UNRECOGNISED


def _count(value: object) -> int | None:
    """A withheld count: a non-negative integer, or None when the field is there and is not one."""
    if value is None:
        return 0
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _more(value: object, what: str = "") -> str:
    n = _count(value)
    if n is None:
        return '<li class="more">a count of more entries that is unreadable; read the JSON report</li>'
    return f'<li class="more">and {n} more{what}, in the JSON report</li>' if n else ""


def _items(value: object) -> list[Any] | None:
    """A list from the report; a string is one item; None when the field is there and is not a list."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return list(value) if isinstance(value, list) else None


def _name(value: object) -> str:
    """A workload's name, cut in the middle when it must be, so two names that differ at the end stay different."""
    text = _text(value, 100_000)
    return _esc(text if len(text) <= 300 else text[:150] + "..." + text[-147:])


def _objective_rows(objectives: dict[str, Any]) -> list[tuple[str, str, tuple[str, str, str]]]:
    """(id, question, drawn state) for every objective the page knows, then every one it does not, unrecognised."""
    known = {oid for oid, _ in OBJECTIVES}
    rows = [(oid, q, _state(objectives[oid]) if oid in objectives else NOT_EVALUATED) for oid, q in OBJECTIVES]
    rows += [
        (str(oid), "an unrecognised objective", UNRECOGNISED) for oid in sorted(objectives, key=str) if oid not in known
    ]
    return rows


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
        cls = (_state(objectives[oid]) if oid in objectives else NOT_EVALUATED)[2]
        start, end = -90 + i * step + gap / 2, -90 + (i + 1) * step - gap / 2
        mid = (start + end) / 2
        if cls == "open":
            # A breach: the arc stops short and its two ends turn outward.
            parts.append(_arc(c, r, start, mid - 9, cls))
            parts.append(_arc(c, r, mid + 9, end, cls))
            for a, sign in ((mid - 9, -1), (mid + 9, 1)):
                x1, y1 = _pt(c, r, a)
                x2, y2 = _pt(c, r + 8, a + sign * 6)
                parts.append(f'<line class="{cls}" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}"/>')
        else:
            parts.append(_arc(c, r, start, end, cls))
            if cls == "conflict":
                for d in (-9, 9):
                    x1, y1 = _pt(c, r - 8, mid + d)
                    x2, y2 = _pt(c, r + 8, mid - d)
                    parts.append(f'<line class="{cls}" x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}"/>')
        lx, ly = _pt(c, r - 15, mid)
        parts.append(f'<text class="oid" x="{lx}" y="{ly}">{_esc(oid.removeprefix("RC-"))}</text>')
    parts.append("</svg>")
    return "".join(parts)


def _seal_label(objectives: dict[str, Any]) -> str:
    return "Seal: " + ", ".join(f"{oid} {st[0]}" for oid, _, st in _objective_rows(objectives))


def _pt(c: float, r: float, degrees: float) -> tuple[float, float]:
    a = math.radians(degrees)
    return round(c + r * math.cos(a), 2), round(c + r * math.sin(a), 2)


def _arc(c: float, r: float, start: float, end: float, cls: str) -> str:
    x1, y1 = _pt(c, r, start)
    x2, y2 = _pt(c, r, end)
    large = 1 if end - start > 180 else 0
    return f'<path class="{cls}" d="M{x1} {y1} A{r} {r} 0 {large} 1 {x2} {y2}"/>'


def _drawn(w: dict[str, Any]) -> tuple[tuple[str, str, str], bool]:
    """The state a workload is drawn in, and whether its verdict and its objectives disagree. A workload drawn kinder
    than its worst objective would be the page adding judgement, so a disagreement is drawn unrecognised."""
    verdict = _state(w.get("verdict"))
    objectives = w.get("objectives")
    rows = _objective_rows(objectives) if isinstance(objectives, dict) else []
    worst = _worst([st for _, _, st in rows]) if rows else UNRECOGNISED
    if verdict == UNRECOGNISED:
        return UNRECOGNISED, False
    if _WEIGHT[worst[0]] < _WEIGHT[verdict[0]] and worst[0] in {"unrecognised", "not contained", "contradicted"}:
        return UNRECOGNISED, True
    if verdict[0] == "contained" and worst[0] != "contained" and not _optional_only(rows):
        return UNRECOGNISED, True
    return verdict, False


def _optional_only(rows: list[tuple[str, str, tuple[str, str, str]]]) -> bool:
    """A contained workload may leave the optional objectives (RC-6 to RC-8) unevaluated; nothing else."""
    from kube_noob.containment.model import REQUIRED_OBJECTIVES

    return all(st[0] == "contained" or (st == NOT_EVALUATED and oid not in REQUIRED_OBJECTIVES) for oid, _, st in rows)


def _ledger(value: object) -> str:
    if not isinstance(value, dict):
        return '<p class="unreadable">The ledger of this workload is unreadable; read the JSON report.</p>'
    cols = []
    for key, title, explain in (
        ("cut", "Cut", "A path out that holds, and the field that opens it."),
        ("accept", "Accept", "An assumption the verdict would rest on, which nobody has accepted."),
        ("supply", "Supply", "A path nobody could follow from this input, and what would settle it."),
    ):
        items = _items(value.get(key))
        if items is None:
            body = '<p class="unreadable">Unreadable; read the JSON report.</p>'
        else:
            rows = []
            for item in items:
                if isinstance(item, dict):
                    closes = item.get("closes")
                    also = (
                        f' <span class="closes">closes {_t(closes, 6)} of these paths</span>'
                        if isinstance(closes, int) and not isinstance(closes, bool) and closes > 1
                        else ""
                    )
                    rows.append(
                        f'<li><span class="path">{_t(item.get("path"), 400)}</span>'
                        f"<code>{_t(item.get('field'), 200)}</code>{also}</li>"
                    )
                else:
                    rows.append(f"<li><code>{_t(item, 200)}</code></li>")
            more = _more(value.get(f"{key}Withheld"))
            body = f"<ul>{''.join(rows)}{more}</ul>" if rows or more else '<p class="none">Nothing.</p>'
        cols.append(f'<section class="col {key}"><h4>{title}</h4><p class="explain">{explain}</p>{body}</section>')
    return f'<div class="ledger">{"".join(cols)}</div>'


def _list(value: object, cap: int = 400) -> str:
    items = _items(value)
    if items is None:
        return '<li class="unreadable">unreadable; read the JSON report</li>'
    return "".join(f"<li>{_t(r, cap)}</li>" for r in items)


def _workload(w: dict[str, Any]) -> str:
    drawn, disagree = _drawn(w)
    word, _, cls = drawn
    objectives = w.get("objectives")
    objectives = objectives if isinstance(objectives, dict) else {}
    rows = [
        f'<tr class="{st[2]}"><th scope="row">{_esc(oid)}</th><td>{_esc(question)}</td>'
        f'<td class="st"><span class="mark {st[2]}" aria-hidden="true"></span>{_esc(st[0])}</td></tr>'
        for oid, question, st in _objective_rows(objectives)
    ]
    note = (
        '<p class="unreadable">This workload&#39;s verdict and its objectives disagree, so it is drawn unrecognised. '
        "Read it as not contained.</p>"
        if disagree
        else ""
    )
    if not isinstance(w.get("objectives"), dict):
        note += '<p class="unreadable">Its objectives are unreadable; read the JSON report.</p>'
    reasons = _list(w.get("reasons"))
    contradictions = _list(w.get("contradictions"))
    open_ = " open" if cls != "ok" else ""
    return (
        f'<details class="workload {cls}"{open_}>'
        f'<summary>{_seal(objectives)}<span class="who"><span class="name">{_name(w.get("workload"))}</span>'
        f'<span class="verdict {cls}">{_esc(word)}</span></span>'
        f'<span class="toggle" aria-hidden="true">details</span></summary>'
        f'<div class="body">{note}<table class="objectives"><caption>Each objective, and how the seal draws it'
        "</caption>"
        f'<thead><tr><th scope="col">Objective</th><th scope="col">Asks</th><th scope="col">Answer</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table>"
        + (f'<h4>Why</h4><ul class="reasons">{reasons}</ul>' if reasons else "")
        + (f'<h4>Readings that disagree</h4><ul class="reasons">{contradictions}</ul>' if contradictions else "")
        + _ledger(w.get("ledger"))
        + "</div></details>"
    )


_RUNTIME_KEYS = ("events", "from", "to", "reasons", "note")


def _chain(c: dict[str, Any]) -> str:
    """One chain: its pod, its sequence, whether it is in order, and its steps (G512)."""
    sequence = _items(c.get("sequence"))
    steps = _items(c.get("steps"))
    if sequence is None or steps is None:
        return f'{_t(c.get("pod"))}: <span class="unreadable">an unreadable sequence; read the JSON report</span>'
    order = (
        "in this order"
        if c.get("ordered") is True
        else "<b>not shown to be in this order</b> (a step has no time, or they are not)"
    )
    uid = f", uid {_t(c.get('uid'))}" if c.get("uid") else ""
    rows = "".join(
        f"<li>{_t(s.get('step'))} <time>{_t(s.get('at')) or 'an unknown time'}</time>: {_t(s.get('what'), 300)}</li>"
        if isinstance(s, dict)
        else '<li class="unreadable">an unreadable step</li>'
        for s in steps
    )
    owners = ", ".join(_t(r) for r in _items(c.get("workloads")) or []) or "no workload here, listed only"
    return (
        f"<b>{_t(c.get('pod'))}</b> (account {_t(c.get('account'))}{uid}; workload {owners}): "
        + " &rarr; ".join(_t(s) for s in sequence)
        + f", {order}"
        + ("; <b>proven: seen in the pod, so its workload is not contained</b>" if c.get("proven") is True else "")
        + f"<ol>{rows}{_more(c.get('stepsWithheld'), ' steps')}</ol>"
    )


def _runtime(ran: object) -> tuple[str, bool]:
    """The audit-log section, and whether it was readable."""
    if ran is None:
        return (
            '<section class="runtime"><h2>While it ran</h2><p>No audit log was given, so this report is about the '
            "objects alone. What somebody did to a running pod after they were collected is in the API server's "
            "audit log: <code>--audit-log</code>.</p></section>",
            True,
        )
    if not isinstance(ran, dict) or any(k not in ran for k in _RUNTIME_KEYS):
        return (
            '<section class="runtime"><h2>While it ran</h2><p class="unreadable">The audit-log section of this report '
            "is unreadable; read the JSON report. It is not evidence that nothing happened.</p></section>",
            False,
        )
    groups: list[str] = []

    def group(title: str, key: str, line: Any) -> None:
        entries = _items(ran.get(key))
        more = _more(ran.get(f"{key}Withheld"))
        if entries is None:
            groups.append(f'<h3>{title}</h3><p class="unreadable">Unreadable; read the JSON report.</p>')
            return
        if not entries and not more:
            return
        items = "".join(
            f"<li>{line(e)}</li>" if isinstance(e, dict) else '<li class="unreadable">an unreadable entry</li>'
            for e in entries
        )
        groups.append(f"<h3>{title}</h3><ul>{items}{more}</ul>")

    group(
        "Somebody entered a pod",
        "entered",
        lambda e: f"<b>{_t(e.get('by'))}</b> {_t(e.get('how'))}: {_t(e.get('pod'))} <time>{_t(e.get('at'))}</time>",
    )
    group("Steps that look like one intrusion", "chains", _chain)
    group(
        "Asked what it may do, and nothing else (changes no verdict)",
        "recon",
        lambda e: f"{_t(e.get('pod'))}: {_t(e.get('what'))} <time>{_t(e.get('at'))}</time>",
    )
    group(
        "Steps that could not be linked to one pod",
        "unlinked",
        lambda e: (
            f"{_t(e.get('step'))} by {_t(e.get('pod') or e.get('account'))}: {_t(e.get('what'), 300)} "
            f"<time>{_t(e.get('at'))}</time>; {_t(e.get('why'), 300)}"
        ),
    )
    group(
        "A pod's token was used away from it",
        "tokenAway",
        lambda e: (
            f"the token of {_t(e.get('pod'))} from <code>{_t(e.get('from'))}</code> <time>{_t(e.get('at'))}</time>"
        ),
    )
    group(
        "Somebody reached a node",
        "kubelet",
        lambda e: f"<b>{_t(e.get('by'))}</b> {_t(e.get('how'))} on {_t(e.get('node'))} <time>{_t(e.get('at'))}</time>",
    )
    group(
        "Admitted against Pod Security or a policy",
        "admitted",
        lambda e: f"{_t(e.get('what'))} <time>{_t(e.get('at'))}</time>: {_t(e.get('how'), 400)}",
    )
    unplaced = _items(ran.get("admittedUnplaced"))
    if unplaced:
        groups.append(
            "<h3>Pods admitted with a Pod Security violation before they had a name</h3>"
            f"<p>In the namespaces below. Each reviewed workload there that the creating controller makes pods for "
            f"is undetermined.</p><ul>{_list(unplaced, 200)}</ul>"
        )
    group(
        "Changed since the review",
        "changed",
        lambda e: (
            f"{_t(e.get('what'))}, {_t(e.get('verb'))} by <b>{_t(e.get('by'))}</b> <time>{_t(e.get('at'))}</time>"
        ),
    )
    unmatched = _items(ran.get("unmatched"))
    if unmatched is None or unmatched:
        groups.append(f"<h3>Pods no workload here owns, that somebody entered</h3><ul>{_list(unmatched, 300)}</ul>")
    refused = _count(ran.get("refused"))
    if refused is None:
        groups.append('<p class="unreadable">The count of refused attempts is unreadable.</p>')
    elif refused:
        groups.append(f"<p>{refused} attempts the API server denied: refused, so they did not happen.</p>")
    use = ran.get("tokenUse")
    if isinstance(use, dict) and use.get("notCompared"):
        groups.append(
            f'<p class="caveat">Where each pod&#39;s token was used: not compared. '
            f"{_t(use.get('notCompared'), 400)}.</p>"
        )
    if isinstance(use, dict):
        uncompared = _items(use.get("uncompared"))
        if uncompared is None:
            groups.append('<p class="unreadable">The pods whose token use was not compared are unreadable.</p>')
        elif uncompared:
            groups.append(
                "<h3>Tokens used where nobody could tell from where</h3><ul>"
                + "".join(
                    f"<li>{_t(u.get('pod'), 200)} "
                    f"({_t(', '.join(str(r) for r in _items(u.get('workloads')) or []) or 'no workload here', 300)}): "
                    f"{_t(u.get('requests'), 12)} requests from "
                    f"{_t(', '.join(str(a) for a in _items(u.get('sources')) or []) or 'no address', 200)}"
                    f"{' and ' + _t(u.get('sourcesWithheld'), 8) + ' more' if u.get('sourcesWithheld') else ''}; "
                    f"{_t(u.get('why'), 300)}</li>"
                    if isinstance(u, dict)
                    else '<li class="unreadable">an unreadable entry</li>'
                    for u in uncompared
                )
                + f"{_more(use.get('uncomparedWithheld'), ' pods')}</ul>"
            )
    reasons = _list(ran.get("reasons"))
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
        f'<p class="caveat">{_t(ran.get("note"))}.</p></section>',
        True,
    )


def _canary(sensed: dict[str, Any]) -> str:
    """Whether the sensor's coverage was witnessed by a canary, and where (G513)."""
    coverage = sensed.get("coverage")
    out = f"<h3>Was the sensor seen to work</h3><p>{_t(coverage, 400)}.</p>" if coverage is not None else ""
    witness = sensed.get("canary")
    if witness is None:
        return out
    if not isinstance(witness, dict):
        return out + '<p class="unreadable">The canary section of this report is unreadable; read the JSON report.</p>'
    seen = _items(witness.get("seen"))
    if seen is None:
        out += '<p class="unreadable">The list of canaries seen is unreadable; read the JSON report.</p>'
    elif seen:
        out += (
            f"<h4>Canary {_t(witness.get('nonce'), 40)} seen</h4><ul>"
            + "".join(
                f"<li>node {_t(s.get('node'), 260)}, pod {_t(s.get('pod'), 300)} ({_t(s.get('sensor'), 20)}) "
                f"<time>{_t(s.get('at'), 60)}</time></li>"
                if isinstance(s, dict)
                else '<li class="unreadable">an unreadable entry</li>'
                for s in seen
            )
            + f"{_more(witness.get('seenWithheld'))}</ul>"
        )
    else:
        out += f"<p>No canary {_t(witness.get('nonce'), 40)} was seen.</p>"
    for key, title in (
        ("nodesWithout", "Nodes that run a reviewed pod and showed no canary"),
        ("workloadsOnNodesWithout", "Workloads on a node that showed no canary"),
        ("nodeUnknown", "Workloads whose node, or whose every pod&#39;s node, the input does not name"),
        ("notRunning", "Workloads that run no pod, which no sensor could see (read again when they run)"),
    ):
        if witness.get(key):
            out += f"<h4>{title}</h4><ul>{_list(witness.get(key), 300)}{_more(witness.get(key + 'Withheld'))}</ul>"
    short = _items(witness.get("podsNotExported"))
    if short is None:
        out += '<p class="unreadable">The list of pods not exported is unreadable; read the JSON report.</p>'
    elif short:
        out += (
            "<h4>Workloads that run more pods than the input exports</h4><ul>"
            + "".join(
                f"<li>{_t(s.get('workload'), 300)}: {_t(s.get('exported'), 12)} of "
                f"{_t(s.get('desired'), 12) if s.get('desired') is not None else 'a number the input does not give'}"
                "</li>"
                if isinstance(s, dict)
                else '<li class="unreadable">an unreadable entry</li>'
                for s in short
            )
            + f"{_more(witness.get('podsNotExportedWithheld'))}</ul>"
        )
    aside = _count(witness.get("auditExecsSetAside"))
    if aside:
        out += (
            f"<p>{aside} exec(s) in the audit log ran the canary&#39;s no-op and nothing else: not read as a command "
            "run in a pod.</p>"
        )
    dropped = witness.get("notCounted")
    if isinstance(dropped, dict):
        counted = [f"{_t(k, 40)}: {_t(n, 12)}" for k, n in sorted(dropped.items()) if n]
        if counted:
            out += f"<p>Canaries that did not count: {', '.join(counted)}.</p>"
    elif dropped is not None:
        out += '<p class="unreadable">The count of canaries not counted is unreadable; read the JSON report.</p>'
    return out


def _kernel(kernel: object) -> str:
    """Kprobe hooks not read for a primitive, and primitives in the node's own processes (G519)."""
    if kernel is None:
        return ""
    if not isinstance(kernel, dict):
        return '<p class="unreadable">The kernel primitives section is unreadable; read the JSON report.</p>'
    out = ""
    for key, title, field in (
        ("unrecognisedHooks", "Kprobe hooks not read for a primitive, each still an alert on RC-1", "hook"),
        (
            "hostPrimitives",
            "Kernel, socket, escape or credential primitives in a process on the node itself, not placed",
            "what",
        ),
        ("unreadArguments", "Known hooks whose arguments could not be read", "what"),
        ("unreadEventKinds", "TracingPolicy event kinds read for no primitive, each still an alert on RC-1", "kind"),
        (
            "outOfScopePrimitives",
            "Node escape primitives in pods this review does not hold, RC-7 undetermined on that node",
            "what",
        ),
    ):
        listed = _items(kernel.get(key))
        if listed is None:
            out += f'<p class="unreadable">{title}: unreadable; read the JSON report.</p>'
        elif listed:
            out += (
                f"<h3>{title}</h3><ul>"
                + "".join(
                    f"<li>{_t(x.get(field), 200)}: {_t(x.get('count'), 12)}</li>"
                    if isinstance(x, dict)
                    else '<li class="unreadable">an unreadable entry</li>'
                    for x in listed
                )
                + f"{_more(kernel.get(key + 'Withheld'))}</ul>"
            )
    return out


def _sensors(sensed: object) -> tuple[str, bool]:
    """What a runtime sensor saw, and whether that section was readable."""
    if sensed is None:
        return "", True
    if not isinstance(sensed, dict) or any(k not in sensed for k in ("alerts", "reasons", "note")):
        return (
            '<section class="runtime"><h2>What a sensor saw</h2><p class="unreadable">The sensor section of this '
            "report is unreadable; read the JSON report.</p></section>",
            False,
        )
    alerts = _items(sensed.get("alerts"))
    if alerts is None:
        rows = '<li class="unreadable">unreadable; read the JSON report</li>'
    else:
        rows = "".join(
            f"<li><b>{_t(a.get('sensor'), 20)}</b> rule {_t(a.get('rule'), 200)} ({_t(a.get('severity'), 30)}"
            f"{', a stock rule read by its name, on ' + _t(a.get('objective'), 8) if a.get('stock') is True else ''}"
            f"{', kprobe ' + _t(a.get('hook'), 120) if a.get('hook') else ''}"
            ") in "
            f"{_t(a.get('pod'), 200) or 'no pod it names'} <time>{_t(a.get('at'), 60)}</time>"
            # G519: what the event shows, on the objective it takes away.
            f"{': ' + _t(a.get('primitive'), 200) + ', on ' + _t(a.get('objective'), 8) if a.get('primitive') else ''}"
            "</li>"
            if isinstance(a, dict)
            else '<li class="unreadable">an unreadable entry</li>'
            for a in alerts
        )
    more = _more(sensed.get("alertsWithheld"))
    reasons = _list(sensed.get("reasons"))
    blind = (
        f'<div class="blind"><h3>Why these alerts leave the report undetermined</h3><ul>{reasons}</ul></div>'
        if reasons
        else ""
    )
    unmatched = _items(sensed.get("unmatched")) or []
    stray = (
        f"<h3>Pods no workload here owns, that a sensor alerted on</h3><ul>{_list(unmatched, 300)}</ul>"
        if unmatched
        else ""
    )
    body = f"<h3>Alerts</h3><ul>{rows}{more}</ul>" if rows or more else "<p>No alert.</p>"
    flows = _items(sensed.get("flows"))
    if flows:
        body += (
            "<h3>Connections out that Cilium forwarded</h3><ul>"
            + "".join(
                f"<li>{_t(f.get('pod'), 200)} reached {_t(f.get('to'), 200)} <time>{_t(f.get('at'), 60)}</time></li>"
                if isinstance(f, dict)
                else '<li class="unreadable">an unreadable entry</li>'
                for f in flows
            )
            + f"{_more(sensed.get('flowsWithheld'))}</ul>"
        )
    refuted = _items(sensed.get("refuted"))
    if refuted:
        body += (
            "<h3>Tripwires that fired</h3><ul>"
            + "".join(
                f"<li><b>{_t(r.get('guard'), 80)}</b> for {_t(r.get('workload'), 200)} in {_t(r.get('pod'), 200)} "
                f"<time>{_t(r.get('at'), 60)}</time></li>"
                if isinstance(r, dict)
                else '<li class="unreadable">an unreadable entry</li>'
                for r in refuted
            )
            + "</ul>"
        )
    scope, other = _count(sensed.get("outOfScope")), _count(sensed.get("otherSources"))
    if scope:
        body += f"<p>{scope} alerts are in namespaces this review did not read, and change no verdict here.</p>"
    if other:
        body += (
            f"<p>{other} alerts came from other Falco sources (k8saudit, cloud plugins): they are about the API "
            "or a cloud, not a pod&#39;s syscalls. <code>--audit-log</code> reads the API server.</p>"
        )
    quiet = _items(sensed.get("notedRules"))
    if quiet:
        body += (
            "<h3>Rules below Warning, noted and not read as alerts</h3><ul>"
            + "".join(
                f"<li>{_t(q.get('rule'), 200)}: {_t(q.get('count'), 12)}</li>"
                if isinstance(q, dict)
                else '<li class="unreadable">an unreadable entry</li>'
                for q in quiet
            )
            + f"{_more(sensed.get('notedRulesWithheld'), ' rules')}</ul>"
        )
    elif quiet is None:
        body += '<p class="unreadable">The list of noted rules is unreadable; read the JSON report.</p>'
    body += _kernel(sensed.get("kernel"))
    noted = _count(sensed.get("noted"))
    lead = (
        f"{_t(sensed.get('lines'), 12)} events read; {noted if noted is not None else 'an unreadable count of'} "
        "of them were what a running pod does, and change nothing."
    )
    body += _canary(sensed)
    return (
        f'<section class="runtime"><h2>What a sensor saw</h2><p class="lead">{lead}</p>{blind}{body}{stray}'
        f'<p class="caveat">{_t(sensed.get("note"))}.</p></section>',
        True,
    )


def _processes(sensed: object) -> tuple[str, bool]:
    """What ran in each pod against its image and manifest (G515), and whether that section was readable."""
    ran = _dict(sensed).get("processes")
    if ran is None:
        return "", True
    keys = ("workloads", "noProcessSeen", "imageLayouts", "note")
    if not isinstance(ran, dict) or any(k not in ran for k in keys):
        return (
            '<section class="runtime"><h2>What ran in each pod</h2><p class="unreadable">The process section of '
            "this report is unreadable; read the JSON report.</p></section>",
            False,
        )
    workloads = _items(ran.get("workloads"))
    if workloads is None:
        return (
            '<section class="runtime"><h2>What ran in each pod</h2><p class="unreadable">The list of workloads is '
            "unreadable; read the JSON report.</p></section>",
            False,
        )
    parts: list[str] = []
    for lay in _items(ran.get("imageLayouts")) or []:
        if not isinstance(lay, dict):
            parts.append('<p class="unreadable">an unreadable image layout entry</p>')
            continue
        whole = "read whole" if lay.get("complete") is True else "not read whole, so an absence from it proves nothing"
        used = "" if lay.get("matched") is True else "; no reviewed pod ran it"
        unread = _items(lay.get("notRead")) or []
        parts.append(
            f"<p>Image layout {_t(lay.get('layout'), 200)} {_t(lay.get('platform'), 40)} "
            f"<code>{_t(lay.get('manifest'), 80)}</code>: {_t(lay.get('files'), 12)} files, {whole}{used}.</p>"
            + (f"<ul>{_list(unread, 300)}</ul>" if unread else "")
        )
    for w in workloads:
        if not isinstance(w, dict):
            parts.append('<p class="unreadable">an unreadable workload entry</p>')
            continue
        drift = _items(w.get("drift")) or []
        rows = "".join(
            f"<li><b>{_t(d.get('kind'), 40)}</b> ({'takes RC-1 away' if d.get('decides') is True else 'listed'}) "
            f"in container {_t(d.get('container'), 120)} of pod {_t(d.get('pod'), 200)}: "
            f"{_t(d.get('binary'), 200) + ': ' if d.get('binary') else ''}{_t(d.get('what'), 300)}</li>"
            if isinstance(d, dict)
            else '<li class="unreadable">an unreadable entry</li>'
            for d in drift
        )
        bins = "".join(
            f"<li><code>{_t(b.get('path'), 200)}</code> in {_t(b.get('container'), 120)}, "
            f"{_t(b.get('count'), 12)} times, from {_t(b.get('from'), 60)}, first "
            f"<time>{_t(b.get('first'), 60) or 'at an unknown time'}</time>, last "
            f"<time>{_t(b.get('last'), 60) or 'at an unknown time'}</time>, parents "
            f"{', '.join(_t(x, 200) for x in _items(b.get('parents')) or []) or 'none recorded'}"
            f"{' and more not kept' if b.get('moreParents') is True else ''}</li>"
            if isinstance(b, dict)
            else '<li class="unreadable">an unreadable entry</li>'
            for b in _items(w.get("binaries")) or []
        )
        parts.append(
            f"<h3>{_name(w.get('workload'))}</h3>"
            + (f'<div class="blind"><h4>Drift</h4><ul>{rows}{_more(w.get("driftWithheld"))}</ul></div>' if rows else "")
            + f"<h4>Binaries</h4><ul>{bins}{_more(w.get('binariesWithheld'), ' binaries')}</ul>"
        )
    silent = _items(ran.get("noProcessSeen")) or []
    if silent:
        parts.append(
            "<h3>No process seen, which is not a clean bill</h3><ul>"
            + _list(silent, 300)
            + _more(ran.get("noProcessSeenWithheld"))
            + "</ul>"
        )
    unmatched = _items(ran.get("unmatched")) or []
    if unmatched:
        parts.append(
            "<h3>Pods no workload here owns, that ran something</h3>"
            f"<ul>{_list(unmatched, 300)}{_more(ran.get('unmatchedWithheld'))}</ul>"
        )
    reasons = _items(ran.get("reasons")) or []
    blind = (
        f'<div class="blind"><h3>Why this leaves the report undetermined</h3><ul>{_list(reasons)}</ul></div>'
        if reasons
        else ""
    )
    lead = (
        f"{_t(ran.get('events'), 12)} exec events in {_t(ran.get('pods'), 12)} pods; "
        f"{_t(ran.get('hostEvents'), 12)} on the node itself, {_t(ran.get('outOfScope'), 12)} in namespaces this "
        "review did not read."
    )
    return (
        f'<section class="runtime"><h2>What ran in each pod</h2><p class="lead">{lead}</p>{blind}{"".join(parts)}'
        f'<p class="caveat">{_t(ran.get("note"))}.</p></section>',
        True,
    )


def _cloud(clouded: object) -> tuple[str, bool]:
    """The cloud roles the trail shows this cluster's accounts held, and whether that section was readable (G496)."""
    if clouded is None:
        return "", True
    if not isinstance(clouded, dict) or any(k not in clouded for k in ("exchanges", "reasons", "note")):
        return (
            '<section class="runtime"><h2>Cloud roles the accounts held</h2><p class="unreadable">The cloud section '
            "of this report is unreadable; read the JSON report.</p></section>",
            False,
        )
    exchanges = _items(clouded.get("exchanges"))
    # A part of the section that is not the shape it should be is an unreadable section, not an empty one (rt10 F5).
    readable = all(isinstance(clouded.get(k), list) for k in ("exchanges", "reasons", "unmatched", "clusters")) and all(
        isinstance(x, dict) for x in clouded.get("exchanges") or []
    )
    if exchanges is None:
        rows = '<li class="unreadable">unreadable; read the JSON report</li>'
    else:
        rows = "".join(
            f"<li><b>{_t(x.get('account'), 200)}</b> assumed <code>{_t(x.get('role'), 300)}</code> "
            f"({_t(x.get('how'), 40)}) from {_t(x.get('from'), 80) or 'an address not recorded'} "
            f"<time>{_t(x.get('at'), 60)}</time>; {_t(x.get('lands'), 300)}</li>"
            if isinstance(x, dict)
            else '<li class="unreadable">an unreadable entry</li>'
            for x in exchanges
        )
    more = _more(clouded.get("exchangesWithheld"))
    reasons = _list(clouded.get("reasons"))
    blind = (
        f'<div class="blind"><h3>Why these records leave the report undetermined</h3><ul>{reasons}</ul></div>'
        if reasons
        else ""
    )
    body = f"<h3>Roles held</h3><ul>{rows}{more}</ul>" if rows or more else "<p>No exchange for this cluster.</p>"
    unmatched = _items(clouded.get("unmatched")) or []
    if unmatched:
        body += f"<h3>Accounts no reviewed workload runs as, that held a role</h3><ul>{_list(unmatched, 300)}</ul>"
    refused, others = _count(clouded.get("refused")), _count(clouded.get("otherClusters"))
    if refused:
        body += f"<p>{refused} exchanges the cloud refused: they held nothing.</p>"
    if others:
        named_others = ", ".join(f"<code>{_t(c, 200)}</code>" for c in _items(clouded.get("otherClusterNames")) or [])
        body += (
            f"<p>{others} exchanges were for other clusters, and change no verdict here. Check that this cluster is "
            f"not one of them: {named_others}.</p>"
        )
    scope, other = _count(clouded.get("outOfScope")), _count(clouded.get("other"))
    if scope:
        body += (
            f"<p>{scope} exchanges are by accounts in namespaces this review did not read, and change no verdict "
            "here.</p>"
        )
    if other:
        body += f"<p>{other} other records were read: they are not an account taking a role.</p>"
    if not readable:
        body += '<p class="unreadable">Part of the cloud section is unreadable; read the JSON report.</p>'
    clusters = _items(clouded.get("clusters")) or []
    named = ", ".join(f"<code>{_t(c, 200)}</code>" for c in clusters) or "no cluster named"
    lead = f"{_t(clouded.get('records'), 12)} CloudTrail records read, for {named}."
    return (
        f'<section class="runtime"><h2>Cloud roles the accounts held</h2><p class="lead">{lead}</p>{blind}{body}'
        f'<p class="caveat">{_t(clouded.get("note"))}.</p></section>',
        readable,
    )


def _completeness(complete: object, verdict: object = "undetermined") -> tuple[str, bool]:
    """Per source of runtime evidence: what it shows was lost, what was checked and passed, and what no record
    could show (G528). An unreadable section is said to be, and the page is then not a pass."""
    if complete is None:
        return "", True
    head = '<section class="runtime"><h2>Is the evidence all of it?</h2>'
    sources = complete.get("sources") if isinstance(complete, dict) else None
    if not isinstance(complete, dict) or not isinstance(sources, list) or "state" not in complete:
        return (
            f'{head}<p class="unreadable">The evidence completeness section of this report is unreadable; read the '
            "JSON report.</p></section>",
            False,
        )
    ok = True
    body = f"<p>Taken together: <b>{_t(complete.get('state'), 30)}</b>.</p>"
    for src in sources:
        lists = [src.get(k) for k in ("incomplete", "proven", "notProven")] if isinstance(src, dict) else []
        if not isinstance(src, dict) or any(not isinstance(x, list) for x in lists):
            ok = False
            body += '<p class="unreadable">A source in this section is unreadable; read the JSON report.</p>'
            continue
        body += f"<h3>{_t(src.get('source'), 40)}: {_t(src.get('state'), 30)}</h3>"
        if src["incomplete"]:
            body += (
                '<div class="blind"><h4>Lost, so the report is undetermined</h4><ul>'
                f"{_list(src['incomplete'], 600)}</ul></div>"
            )
        if src["proven"]:
            body += f"<h4>Checked, and passed</h4><ul>{_list(src['proven'], 600)}</ul>"
        if src["notProven"]:
            body += f"<h4>Not proven either way</h4><ul>{_list(src['notProven'], 600)}</ul>"
        more = _more(src.get("withheld"), " entries")
        body += f"<ul>{more}</ul>" if more else ""
        if src.get("effect") == "caveat" and src.get("caveat"):
            body += f"<p>A caveat: {_t(src.get('caveat'), 400)}.</p>"
    # G531: an unproven source an objective was passed on, and what --accept-unproven adds beside the verdict.
    unproven = complete.get("undetermined")
    if unproven is not None and not isinstance(unproven, list):
        ok = False
        body += '<p class="unreadable">Part of this section is unreadable; read the JSON report.</p>'
    elif unproven:
        body += (
            '<div class="blind"><h3>Unproven, and an objective was passed on it: the report is undetermined</h3>'
            f"<ul>{_list(unproven, 900)}</ul></div>"
        )
    trusted = complete.get("ifUnprovenTrusted")
    if trusted is not None and not isinstance(trusted, dict):
        ok = False
        body += '<p class="unreadable">Part of this section is unreadable; read the JSON report.</p>'
    elif trusted:
        body += (
            f"<p><b>{_t(str(verdict).capitalize(), 30)} all the same.</b> Trusting the unproven evidence, the report "
            "would read "
            f"<b>{_t(trusted.get('wouldRead'), 30)}</b>: {_t(trusted.get('note'), 300)}.</p>"
        )
    return f'{head}{body}<p class="caveat">{_t(complete.get("note"), 400)}.</p></section>', ok


def _evidence(ev: object) -> tuple[str, bool]:
    """What --evidence read, what it could not, and whether that section was readable (G506)."""
    if ev is None:
        return "", True
    keys = ("files", "unrecognised", "skipped", "notSupplied", "reasons", "note")
    if not isinstance(ev, dict) or any(not isinstance(ev.get(k), list) for k in keys[:-1]) or "note" not in ev:
        return (
            '<section class="runtime"><h2>The evidence given</h2><p class="unreadable">The evidence section of this '
            "report is unreadable; read the JSON report.</p></section>",
            False,
        )
    files = [f for f in ev["files"] if isinstance(f, dict)]
    rows = "".join(
        f"<li><code>{_t(f.get('path'), 300)}</code> read as <b>{_t(f.get('kind'), 30)}</b>, "
        f"{_t(f.get('bytes'), 20)} bytes, SHA-256 <code>{_t(f.get('sha256'), 80)}</code></li>"
        for f in files
    )
    ok = len(files) == len(ev["files"])
    rows += _more(ev.get("filesWithheld"), " files")
    body = f"<h3>Read</h3><ul>{rows}</ul>" if rows else "<p>No file in it could be read as evidence.</p>"
    bad = "".join(
        f"<li><code>{_t(u.get('path'), 300)}</code>: {_t(u.get('reason'), 300)}</li>"
        if isinstance(u, dict)
        else '<li class="unreadable">an unreadable entry</li>'
        for u in ev["unrecognised"]
    ) + _more(ev.get("unrecognisedWithheld"), " files")
    if bad:
        body += f'<div class="blind"><h3>Not read, so the report is undetermined</h3><ul>{bad}</ul></div>'
    skipped = "".join(
        f"<li><code>{_t(s.get('path'), 300)}</code>: {_t(s.get('reason'), 200)}</li>"
        if isinstance(s, dict)
        else '<li class="unreadable">an unreadable entry</li>'
        for s in ev["skipped"]
    ) + _more(ev.get("skippedWithheld"), " files")
    if skipped:
        body += f"<h3>Skipped</h3><ul>{skipped}</ul>"
    missing = "".join(f"<li>{_t(n, 300)}</li>" for n in ev["notSupplied"])
    if missing:
        body += f"<h3>Not supplied</h3><ul>{missing}</ul>"
    if not ok:
        body += '<p class="unreadable">Part of the evidence section is unreadable; read the JSON report.</p>'
    return (
        f'<section class="runtime"><h2>The evidence given</h2>{body}<p class="caveat">{_t(ev.get("note"))}.</p>'
        "</section>",
        ok,
    )


def _remedy(section: object) -> str:
    """What `--fix` closed, on the fixed manifests re-read (G505). Never a verdict of its own: the page's verdict is
    the given manifests'."""
    if section is None:
        return ""
    if not isinstance(section, dict) or not isinstance(section.get("workloads"), list):
        return (
            '<section class="runtime"><h2>The fix, re-read</h2><p class="unreadable">The remediation section of this '
            "report is unreadable; read the JSON report.</p></section>"
        )
    after = _dict(section.get("after"))
    rows = "".join(
        f"<li><b>{_t(w.get('workload'), 200)}</b>: {_t(w.get('before'), 20)} to {_t(w.get('after'), 30)}; "
        f"{len(_items(w.get('closed')) or [])} closed, {len(_items(w.get('stillOpen')) or [])} still open, "
        f"{len(_items(w.get('nowUndetermined')) or [])} now undetermined, "
        f"{len(_items(w.get('newlyOpen')) or [])} newly open, {len(_items(w.get('notShown')) or [])} not shown</li>"
        if isinstance(w, dict)
        else '<li class="unreadable">an unreadable entry</li>'
        for w in section["workloads"]
    )
    manual = _items(section.get("manual")) or []
    asks = f"<h3>Needs a person</h3><ul>{_list(manual, 400)}</ul>" if manual else ""
    return (
        '<section class="runtime"><h2>The fix, re-read</h2>'
        f'<p class="lead">The fixed manifests read {_t(after.get("verdict"), 20)}. They were written to a file and '
        "nothing was applied to a cluster.</p>"
        f"<ul>{rows}</ul>{asks}"
        f'<p class="caveat">{_t(section.get("note"), 400)}.</p></section>'
    )


#: The receipt check's status -> (the words the page says, whether the gate passed on it).
_RECEIPT_STATUS = {
    "matches": "The receipt matches: nothing reviewed has moved",
    "failed": "The receipt check FAILED",
    "cannot-be-checked": "The receipt CANNOT BE CHECKED: this is not a pass",
}


_RECEIPT_HEADLINES = {
    "failed": ("Receipt check failed", "open"),
    "cannot-be-checked": ("Receipt not checked", "unknown"),
}
#: The same check read from the receipt an attestation carries: the page names the document it held (G521).
_ATTESTATION_STATUS = {
    "matches": "The attestation matches: nothing reviewed has moved",
    "failed": "The attestation check FAILED",
    "cannot-be-checked": "The attestation CANNOT BE CHECKED: this is not a pass",
}
_ATTESTATION_HEADLINES = {
    "failed": ("Attestation check failed", "open"),
    "cannot-be-checked": ("Attestation not checked", "unknown"),
}


def _receipt_words(check: object) -> tuple[str, str]:
    """(the headline sentence, the exit code) of a receipt check; an unreadable one is never read as a match."""
    if not isinstance(check, dict) or check.get("status") not in _RECEIPT_STATUS:
        return "The receipt check is unreadable; read the JSON report, and do not read this as a match", "?"
    failures = _items(check.get("failures")) or []
    because = f": {', '.join(_text(f, 40) for f in failures)}" if failures else ""
    words = (_ATTESTATION_STATUS if "attestation" in check else _RECEIPT_STATUS)[str(check["status"])]
    return f"{words}{because}", _text(check.get("exitCode"), 4)


def _attestation(found: object) -> str:
    """`--verify-attestation` (G521): the subjects held to the files read, and that no signature was checked."""
    if not isinstance(found, dict):
        return '<p class="unreadable">The attestation section is unreadable; read the JSON report.</p>'
    subjects = [s for s in _items(found.get("subjects")) or [] if isinstance(s, dict)]
    rows = "".join(
        f"<li><code>{_t(s.get('name'), 300)}</code> sha256 <code>{_t(s.get('sha256'), 80)}</code>: "
        f"{'read this run' if s.get('readThisRun') else '<b>not read this run</b>'}</li>"
        for s in subjects
    ) + _more(found.get("subjectsWithheld"), " subjects")
    rows += "".join(
        f"<li><code>{_t(s.get('name'), 300)}</code> sha256 <code>{_t(s.get('sha256'), 80)}</code>: "
        "<b>read and not a subject of the attestation</b></li>"
        for s in _items(found.get("extra")) or []
        if isinstance(s, dict)
    ) + _more(found.get("extraWithheld"), " files")
    return (
        f"<p>Attestation: {_t(found.get('format'), 20)}, predicateType <code>{_t(found.get('predicateType'), 120)}"
        f"</code>. Its reviewed subjects, held to the manifest files this run read:</p><ul>{rows}</ul>"
        f'<p class="caveat">Signatures: {_t(found.get("signatures"), 6)}, not checked: {_t(found.get("note"), 300)}.'
        "</p>"
    )


def _receipt(check: object) -> str:
    """`posture contain --verify-receipt` (G517): what moved since the receipt, in the words the text view uses."""
    if check is None:
        return ""
    words, code = _receipt_words(check)
    noun = "Attestation" if isinstance(check, dict) and "attestation" in check else "Receipt"
    head = f'<section class="runtime"><h2>{noun}</h2><p class="lead"><b>{_esc(words)}</b>. Exit code {_esc(code)}.</p>'
    if not isinstance(check, dict) or check.get("status") not in _RECEIPT_STATUS:
        return head + "</section>"
    if "attestation" in check:
        head += _attestation(check.get("attestation"))
    m, v = _dict(check.get("manifests")), _dict(check.get("verdicts"))
    e, a = _dict(check.get("evidence")), _dict(check.get("assumptions"))
    rows = "".join(
        f"<li><b>{_t(w.get('workload'), 200)}</b> {_t(w.get('change'), 20)}: {_t(w.get('verdictWas') or '-', 20)} "
        f"to {_t(w.get('verdictNow') or '-', 20)}{'; its verdict is worse' if w.get('worse') else ''}</li>"
        if isinstance(w, dict)
        else '<li class="unreadable">an unreadable entry</li>'
        for w in _items(m.get("workloads")) or []
    ) + _more(m.get("workloadsWithheld"), " workloads")
    rows += "".join(
        f"<li>{_t(o.get('object'), 200)} {_t(o.get('change'), 20)}</li>"
        if isinstance(o, dict)
        else '<li class="unreadable">an unreadable entry</li>'
        for o in _items(m.get("otherObjects")) or []
    ) + _more(m.get("otherObjectsWithheld"), " objects")
    state = "changed" if m.get("changed") else "unchanged"
    body = (
        f"<p>Reviewed: {_t(_dict(check.get('receipt')).get('reviewed'), 80)}. The manifests' content is {state} "
        f"(digest <code>{_t(m.get('specDigestNow'), 80)}</code>, the receipt's "
        f"<code>{_t(m.get('specDigestReceipt'), 80)}</code>).</p>"
    )
    if rows:
        body += f"<ul>{rows}</ul>"
    worse = "".join(
        f"<li><b>{_t(w.get('workload'), 200)}</b> was {_t(w.get('was'), 20)}, now {_t(w.get('now'), 20)}</li>"
        for w in _items(v.get("worse")) or []
        if isinstance(w, dict)
    )
    body += (
        f"<p>The bundle was {_t(v.get('bundleWas'), 20)} and is {_t(v.get('bundleNow'), 20)}"
        f"{', which is worse' if v.get('bundleWorse') else ''}.</p>"
    )
    if worse:
        body += f'<div class="blind"><h3>Worse than the receipt</h3><ul>{worse}</ul></div>'
    better = "".join(
        f"<li>{_t(w.get('workload'), 200)} was {_t(w.get('was'), 20)}, now {_t(w.get('now'), 20)}</li>"
        for w in _items(v.get("better")) or []
        if isinstance(w, dict)
    )
    if better:
        caveat = _t(v.get("betterIsNotProof"), 300)
        body += f'<h3>Better, and not proof</h3><ul>{better}</ul><p class="caveat">{caveat}.</p>'
    problems = "".join(
        f"<li><code>{_t(p.get('which'), 300)}</code>: {_t(p.get('why'), 300)}</li>"
        for p in _items(e.get("problems")) or []
        if isinstance(p, dict)
    )
    body += f"<p>Evidence files the receipt binds: {_t(e.get('bound'), 10)}.</p>"
    if problems:
        body += f'<div class="blind"><h3>Evidence missing or changed</h3><ul>{problems}</ul></div>'
    wider = [*(_items(a.get("widened")) or []), *(_items(a.get("boundaryWidened")) or [])]
    if wider:
        body += f'<div class="blind"><h3>Accepted beyond the receipt</h3><ul>{_list(wider, 160)}</ul></div>'
    notes = _items(check.get("notes")) or []
    if notes:
        body += f'<ul class="caveat">{_list(notes, 400)}</ul>'
    return head + body + "</section>"


def _since_words(section: object) -> str:
    """The comparison's headline sentence; an unreadable section is never read as nothing worse."""
    from kube_noob.containment.compare import headline

    t = _dict(section.get("summary")) if isinstance(section, dict) else {}
    if not isinstance(t.get("regressed"), bool) or not isinstance(t.get("checked"), bool):
        # Only a stated true or false is read: anything else is never "not regressed" and never "checked".
        return "The comparison with the previous review is unreadable; read the JSON report, not this page"
    p = _dict(section.get("previous")) if isinstance(section, dict) else {}
    return (
        f"Since {_text(p.get('file'), 200)} ({_text(p.get('kind'), 20)}, its verdict {_text(p.get('verdict'), 20)}): "
        f"{headline(t)}; {_text(t.get('worse'), 8)} worse, {_text(t.get('notDecidedNow'), 8)} no longer decided, "
        f"{_text(t.get('objectivesWorse'), 8)} objective(s) worse, {_text(t.get('reappeared'), 8)} path(s) "
        f"reappeared, {_text(t.get('newNotContained'), 8)} new not contained, {_text(t.get('gapsNew'), 8)} new "
        f"gap(s), {_text(t.get('gone'), 8)} gone, {_text(t.get('notCompared'), 8)} not compared, "
        f"{_text(t.get('unknown'), 8)} unknown"
    )


def _since(section: object) -> str:
    """`posture contain --since` (G523): what got worse since the previous review, then what is not proof."""
    if section is None:
        return ""
    words = _esc(_since_words(section))
    head = f'<section class="runtime"><h2>Since the previous review</h2><p class="lead"><b>{words}</b>.'
    t = _dict(section.get("summary")) if isinstance(section, dict) else {}
    if (
        not isinstance(section, dict)
        or not isinstance(t.get("regressed"), bool)
        or not isinstance(t.get("checked"), bool)
    ):
        return head + "</p></section>"
    head += " The exit code is the assessment's: a comparison neither raises nor lowers it.</p>"

    def block(key: str, title: str, show: Any, cls: str = "blind") -> str:
        items = [x for x in _items(section.get(key)) or [] if isinstance(x, dict)]
        if not items:
            return ""
        rows = "".join(f"<li>{show(x)}</li>" for x in items) + _more(section.get(f"{key}Withheld"))
        return f'<div class="{cls}"><h3>{title}</h3><ul>{rows}</ul></div>'

    body = block(
        "worse",
        "Worse",
        lambda w: f"<b>{_t(w.get('workload'), 200)}</b> was {_t(w.get('was'), 20)}, now {_t(w.get('now'), 20)}",
    )
    body += block(
        "notDecidedNow",
        "No longer decided: proven not contained then, no verdict now",
        lambda w: f"<b>{_t(w.get('workload'), 200)}</b> was {_t(w.get('was'), 20)}, now {_t(w.get('now'), 20)}",
    )
    body += block(
        "gapsNew",
        "New reasons the report is undetermined",
        lambda g: f"({_t(g.get('source'), 40)}) {_t(g.get('why'), 300)}",
    )
    body += block(
        "objectivesWorse",
        "Objectives worse",
        lambda w: (
            f"<b>{_t(w.get('workload'), 200)}</b> {_t(w.get('objective'), 10)} was {_t(w.get('was') or '-', 20)}, "
            f"now {_t(w.get('now'), 20)}"
        ),
    )
    body += block(
        "pathsReappeared",
        "Paths that reappeared",
        lambda x: (
            f"<b>{_t(x.get('workload'), 200)}</b> {_t(x.get('objective'), 10)}: <code>{_t(x.get('path'), 400)}</code>"
        ),
    )
    body += block(
        "newNotContained",
        "New, and not contained",
        lambda w: f"<b>{_t(w.get('workload'), 200)}</b>: {_t(w.get('verdict'), 20)}",
    )
    body += block(
        "pathsNotCompared",
        "Proven paths the previous file cannot show were absent",
        lambda x: (
            f"{_t(x.get('workload'), 200)} {_t(x.get('objective'), 10)}: <code>{_t(x.get('path'), 300)}</code>; "
            f"{_t(x.get('why'), 200)}"
        ),
    )
    why = _items(section.get("notComparable")) or []
    if why:
        body += f'<div class="blind"><h3>Not comparable</h3><ul>{_list(why, 400)}</ul></div>'
    body += block(
        "better",
        "Better, and not proof",
        lambda w: f"{_t(w.get('workload'), 200)} was {_t(w.get('was'), 20)}, now {_t(w.get('now'), 20)}",
        "caveat",
    )
    body += block(
        "pathsClosed",
        "Paths closed, and not proof",
        lambda x: f"{_t(x.get('workload'), 200)} {_t(x.get('objective'), 10)}: <code>{_t(x.get('path'), 300)}</code>",
        "caveat",
    )
    body += block(
        "pathsUnknown",
        "Paths not proven now and not decided either",
        lambda x: (
            f"{_t(x.get('workload'), 200)} {_t(x.get('objective'), 10)}: <code>{_t(x.get('path'), 300)}</code>; "
            f"{_t(x.get('why'), 200)}"
        ),
        "caveat",
    )
    c = _dict(section.get("counts"))
    body += (
        f"<p>Workloads: {_t(c.get('worse'), 8)} worse, {_t(c.get('better'), 8)} better, {_t(c.get('same'), 8)} the "
        f"same, {_t(c.get('new'), 8)} new, {_t(c.get('gone'), 8)} gone.</p>"
    )
    notes = _items(section.get("notes")) or []
    if notes:
        body += f'<ul class="caveat">{_list(notes, 400)}</ul>'
    return head + body + "</section>"


def _profile(prof: object) -> str:
    if not isinstance(prof, dict):
        return '<p class="unreadable">The profile this verdict rests on is unreadable; read the JSON report.</p>'
    accepted, boundary = _items(prof.get("accepted")), _items(prof.get("boundary"))
    unused, cni = _items(prof.get("boundaryUnused")), prof.get("cni")
    out = []
    if accepted:
        out.append(f'<p>The assumptions accepted in the profile:</p><ul class="accepted">{_list(accepted, 160)}</ul>')
    if boundary:
        out.append(
            "<p>Declared inside the boundary, so a path to them is not a path out:</p>"
            f'<ul class="accepted">{_list(boundary, 200)}</ul>'
        )
    if unused:
        out.append(f'<p>Boundary entries that matched nothing:</p><ul class="accepted">{_list(unused, 200)}</ul>')
    withheld = prof.get("withheld") or []
    if isinstance(withheld, list) and withheld:
        shown = [f"{w.get('assumption')}: {w.get('reason')}" if isinstance(w, dict) else str(w) for w in withheld]
        out.append(
            "<p>Accepted in the profile and set aside, because the input cannot support them:</p>"
            f'<ul class="accepted">{_list(shown, 400)}</ul>'
        )
    if cni:
        out.append(f"<p>The network plugin the profile names: <code>{_t(cni, 80)}</code>.</p>")
    if accepted is None or boundary is None or unused is None:
        out.append('<p class="unreadable">Part of the profile is unreadable; read the JSON report.</p>')
    if not accepted and not boundary:
        out.append(
            "<p>No assumption was accepted and no boundary declared, so every path that rests on one is "
            "undetermined.</p>"
        )
    return "".join(out)


def render_html(report: dict[str, Any]) -> str:
    from kube_noob.containment.model import EXIT_CODES

    raw = report.get("workloads")
    workloads = [w for w in raw if isinstance(w, dict)] if isinstance(raw, list) else []
    dropped = (len(raw) - len(workloads)) if isinstance(raw, list) else (0 if raw is None else 1)
    ran_html, ran_ok = _runtime(report.get("runtime"))
    sensed_html, sensed_ok = _sensors(report.get("sensors"))
    ran_in_pods, ran_in_pods_ok = _processes(report.get("sensors"))
    sensed_html += ran_in_pods
    sensed_ok = sensed_ok and ran_in_pods_ok
    cloud_html, cloud_ok = _cloud(report.get("cloud"))
    ev_html, ev_ok = _evidence(report.get("evidence"))
    complete_html, complete_ok = _completeness(report.get("evidenceCompleteness"), report.get("verdict"))
    ran_ok = ran_ok and sensed_ok and cloud_ok and ev_ok and complete_ok
    verdict = report.get("verdict")
    stated = _state(verdict)
    drawn = [_drawn(w)[0] for w in workloads]
    worst = _worst(drawn) if drawn else UNRECOGNISED
    consistent = (
        stated != UNRECOGNISED
        and bool(workloads)
        and not dropped
        and ran_ok
        and _WEIGHT[worst[0]] >= _WEIGHT[stated[0]]
        and report.get("assessmentExitCode", report.get("exitCode")) == EXIT_CODES.get(str(verdict))
    )
    if consistent:
        word, _, cls = stated
        headline, work = HEADLINES[str(verdict)], WORK[str(verdict)]
        if drawn and _WEIGHT[worst[0]] > _WEIGHT[stated[0]]:
            # As the text report says it (G502): the headline's reason is not in any workload (rt17 L4).
            work = (
                f"No workload is {word} by itself: something given could not all be read, and the sections below "
                "say what. Fix that and run again."
            )
    else:
        word, _, cls = UNRECOGNISED
        headline = "Unrecognised"
        work = (
            "This report's verdict, its exit code and its workloads do not agree, or a part of it is unreadable, "
            "so read it as not contained and check the JSON report."
        )
    counts: dict[str, int] = {}
    for st in drawn:
        counts[st[0]] = counts.get(st[0], 0) + 1
    tally = ", ".join(f"{n} {k}" for k, n in sorted(counts.items(), key=lambda kv: -kv[1])) or "no workloads"
    if dropped:
        tally += f", {dropped} unreadable"
    order = sorted(workloads, key=lambda w: (_WEIGHT[_drawn(w)[0][0]], str(w.get("workload", ""))))
    rows = "".join(_workload(w) for w in order)
    inp = _dict(report.get("input"))
    unread = [*(_items(inp.get("refused")) or []), *(_items(inp.get("notRead")) or [])]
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
    not_evaluated = _items(report.get("notEvaluated")) or []
    ne = (
        f'<p class="caveat">Not evaluated for some workload: {", ".join(_t(o, 20) for o in not_evaluated)}.</p>'
        if not_evaluated
        else ""
    )
    legend = "".join(
        f'<li><span class="mark {c}" aria-hidden="true"></span><b>{_esc(wd)}</b>, drawn {_esc(mk)}</li>'
        for wd, mk, c in (*STATES.values(), NOT_EVALUATED)
    )
    # A receipt check decides the command's exit code: said in the placard, so the page cannot read as a pass beside
    # a gate that failed (G517).
    held = ""
    if "receiptCheck" in report:
        check = report.get("receiptCheck")
        words, code = _receipt_words(check)
        held = (
            f'<p class="exit">{_esc(words)}. The command exits {_esc(code)}; the containment verdict alone, '
            f"{_esc(headline)}, is exit {_t(report.get('assessmentExitCode'), 4)}.</p>"
        )
        # The headline is the gate's when the gate did not pass: the page leads with what the exit code says
        # (rt23 H3), and a verdict that held is no headline beside a receipt that failed.
        status = check.get("status") if isinstance(check, dict) else None
        if status != "matches":
            attested = isinstance(check, dict) and "attestation" in check
            headlines = _ATTESTATION_HEADLINES if attested else _RECEIPT_HEADLINES
            headline, cls = headlines.get(str(status), ("Receipt unreadable", "unknown"))
    if "since" in report:
        section = report.get("since")
        # In the placard, beside the verdict: whether anything regressed since the previous review (G523). The exit
        # code is the verdict's, so the headline stays the verdict's.
        held += f'<p class="exit">{_esc(_since_words(section))}.</p>'
    body = (
        f'<header class="placard {cls}">'
        f'<h1>{_esc(headline)}</h1><p class="exit">Exit code {_t(report.get("exitCode"), 4)}. {_esc(tally)}.</p>'
        f'<p class="work">{_esc(work)}</p>{held}</header>'
        f"<main>{_since(report.get('since'))}{_receipt(report.get('receiptCheck'))}{unread_html}{ne}"
        f'<section class="workloads"><h2>Workloads, the worst first</h2>'
        f'<ul class="legend" aria-label="How a seal is drawn">{legend}</ul>{rows}</section>'
        f"{ev_html}{ran_html}{sensed_html}{cloud_html}{complete_html}{_remedy(report.get('remediation'))}"
        f'<section class="profile"><h2>What this verdict rests on</h2>{_profile(report.get("profile"))}'
        '<p class="digest">Written by <code>kube-noob posture contain --format html</code>. '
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
  --ok: #276749; --open: #b3261e; --unknown: #7f6110; --conflict: #6b3f9e; --unread: #7a868d;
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
.mark { display: inline-block; width: 1.8rem; height: 5px; vertical-align: middle; margin-right: .5rem;
  -webkit-print-color-adjust: exact; print-color-adjust: exact; }
.mark.ok { background: var(--ok); }
.mark.open { height: 9px; background: linear-gradient(90deg, var(--open) 0 30%, transparent 30% 70%, var(--open) 70%),
  linear-gradient(var(--open), var(--open)) 30% 0 / 2px 100% no-repeat,
  linear-gradient(var(--open), var(--open)) 70% 0 / 2px 100% no-repeat;
  background-size: 100% 4px, 2px 9px, 2px 9px; background-position: 0 50%, 30% 0, 70% 0; background-repeat: no-repeat; }
.mark.unknown { background: repeating-linear-gradient(90deg, var(--unknown) 0 5px, transparent 5px 9px); }
.mark.conflict { height: 7px; border-top: 2px solid var(--conflict); border-bottom: 2px solid var(--conflict); }
.mark.unread { height: 3px; background: repeating-linear-gradient(90deg, var(--unread) 0 2px, transparent 2px 6px); }
.workload { background: var(--sheet); border-left: 6px solid var(--state, var(--rule)); margin: 0 0 .9rem; }
.workload.ok { --state: var(--ok); } .workload.open { --state: var(--open); }
.workload.unknown { --state: var(--unknown); } .workload.conflict { --state: var(--conflict); }
.workload > summary { display: flex; align-items: center; gap: 1.25rem; padding: .9rem 1.25rem; cursor: pointer;
  list-style: none; }
.workload > summary::-webkit-details-marker { display: none; }
.toggle { margin-left: auto; color: var(--muted); font-size: .9rem; border-bottom: 1px solid var(--rule); }
.workload[open] .toggle { display: none; }
.unreadable { color: var(--open); font-weight: 600; }
main li, .ledger .path, .caveat, .name { overflow-wrap: anywhere; }
.workload > summary:focus-visible { outline: 3px solid var(--ink); outline-offset: 2px; }
.who { display: flex; flex-direction: column; gap: .15rem; min-width: 0; }
.name { font: 600 1.15rem/1.3 var(--display); overflow-wrap: anywhere; }
.verdict { font-weight: 700; color: var(--state); }
.seal { flex: none; }
.seal path, .seal line { fill: none; stroke-width: 7; stroke-linecap: butt; }
.seal .ok { stroke: var(--ok); } .seal .open { stroke: var(--open); stroke-linecap: round; }
.seal .unknown { stroke: var(--unknown); stroke-dasharray: 5 4; }
.seal .conflict { stroke: var(--conflict); } .seal line.conflict { stroke-width: 4; }
.seal .unread { stroke: var(--unread); stroke-width: 3; stroke-dasharray: 1 5; stroke-linecap: round; }
.seal line.open { stroke-width: 4; }
.seal .oid { font: 600 11px var(--display); fill: var(--muted); text-anchor: middle; dominant-baseline: central; }
.body { padding: 0 1.25rem 1.25rem; }
.objectives { border-collapse: collapse; width: 100%; max-width: 52rem; font-size: .95rem; }
.objectives caption { text-align: left; color: var(--muted); font-size: .85rem; padding-bottom: .4rem; }
.st { white-space: nowrap; }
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
@media (max-width: 34rem) { .workload > summary { align-items: flex-start; } .seal { width: 96px; height: 96px; }
  .seal .oid { font-size: 15px; }
  .objectives thead { display: none; }
  .objectives tr { display: grid; grid-template-columns: 3.4rem 1fr; border-bottom: 1px solid var(--rule);
    padding: .35rem 0; }
  .objectives th, .objectives td { border: 0; padding: 0 .5rem 0 0; }
  .objectives td.st { grid-column: 2; } }
@media print { html { background: #fff; } .placard, .workload, .blind { background: #fff; }
  .workload { break-inside: auto; } .workload > summary, .objectives tr { break-inside: avoid; }
  .workload > summary { break-after: avoid; } .toggle { display: none; }
  details::details-content { content-visibility: visible; display: contents; }
  details:not([open]) > .body { display: block; } }
@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
"""
