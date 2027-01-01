"""The portal's pages (G721). Every value goes through ``esc``; there is no script in a page, and a page is whole without
the one small script file. Words are for somebody who does not know Kubernetes well."""

from __future__ import annotations

import datetime as dt
import html
import shlex
from collections.abc import Mapping, Sequence
from typing import Any

from kube_noob import __version__, sanitize
from kube_noob.portal.checks import ALLOW, CHECKS, DENY, LOOKS, OPEN, STALE_DAYS, TOLD, Check, Field
from kube_noob.portal.store import LONGEST, MAX_TOKEN_DAYS, MIN_PASSWORD, Session

Obj = dict[str, Any]
MARK = {ALLOW: "✓", DENY: "✕", OPEN: "?", TOLD: "i"}
WORD = {ALLOW: "Safe", DENY: "Stop", OPEN: "Not known", TOLD: "Explained"}
EXPORT = (
    "kubectl get deploy,rs,sts,ds,jobs,cronjobs,pods,svc,ing,pvc,pdb,hpa,netpol,quota,limits,cm,sa -A -o yaml > now.yaml"
    " && kubectl get ns,nodes,pv,priorityclasses,storageclasses,validatingwebhookconfigurations,"
    "mutatingwebhookconfigurations -o yaml | sed '1s/^/---\\n/' >> now.yaml"
)


def esc(value: Any) -> str:
    return html.escape(sanitize.visible_lines(str(value)), quote=True)


def when(at: float, now: float) -> str:
    s = max(0, int(now - at))
    for size, name in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if s >= size:
            n = s // size
            return f"{n} {name}{'' if n == 1 else 's'} ago"
    return "just now"


def day(at: float) -> str:
    return dt.datetime.fromtimestamp(at, dt.UTC).strftime("%Y-%m-%d")


def page(title: str, body: str, session: Session | None = None, here: str = "") -> str:
    nav = ""
    if session is not None:
        links = [
            ("/", "Ask", "ask"),
            ("/answers", "Past answers", "answers"),
            ("/clusters", "Clusters", "clusters"),
            ("/tokens", "Tokens and API", "tokens"),
        ]
        if session.user.role == "admin":
            links.append(("/people", "People", "people"))
        items = "".join(
            f'<li><a href="{u}"{" aria-current=page" if here == k else ""}>{esc(t)}</a></li>' for u, t, k in links
        )
        nav = (
            f'<nav aria-label="Pages"><ul>{items}</ul></nav><form method="post" action="/logout" class="who">'
            f'{hidden(session)}<a href="/account">{esc(session.user.name)}</a><button class="link">Sign out</button></form>'
        )
    return (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{esc(title)} - kube-noob</title>'
        '<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark">'
        '<link rel="stylesheet" href="/static/portal.css"><link rel="icon" href="/static/icon.svg" type="image/svg+xml">'
        '<script src="/static/portal.js" defer></script></head><body><a class="skip" href="#main">Go to the content</a>'
        f'<header><a class="brand" href="/"><img src="/static/icon.svg" alt="" width="30" height="30">kube-noob</a>{nav}'
        f'</header><main id="main">{body}</main><footer>kube-noob {esc(__version__)}. It changes nothing in your cluster. '
        '<a href="/api">API</a></footer></body></html>'
    )


def hidden(session: Session) -> str:
    return f'<input type="hidden" name="form" value="{esc(session.form)}">'


def trouble(message: str) -> str:
    return f'<p class="trouble" role="alert">{esc(message)}</p>' if message else ""


# -- getting in ----------------------------------------------------------------------------------------------------


def _secret(name: str, label: str, new: bool, more: str = "") -> str:
    auto = "new-password" if new else "current-password"
    note = f'<small id="{name}-h">{MIN_PASSWORD} characters or more.</small>' if new else ""
    return (
        f'<label for="{name}">{esc(label)}</label>{note}<input id="{name}" name="{name}" type="password" required '
        f'autocomplete="{auto}"{f" minlength={MIN_PASSWORD} aria-describedby={name}-h" if new else ""}{more}>'
    )


def login(message: str = "") -> str:
    return page(
        "Sign in",
        f'<section class="narrow card"><h1>Sign in</h1>{trouble(message)}<form method="post" action="/login">'
        '<label for="name">Name</label><input id="name" name="name" required autocomplete="username" autofocus>'
        f'{_secret("password", "Password", False)}<button class="go">Sign in</button></form></section>',
    )


def setup(message: str = "") -> str:
    return page(
        "Set up",
        f'<section class="narrow card"><h1>Make the first account</h1><p>It can add other people later.</p>{trouble(message)}'
        '<form method="post" action="/setup"><label for="code">Setup code</label><small id="code-h">It is in the terminal '
        'where the portal was started.</small><input id="code" name="code" required autocomplete="off" autofocus '
        'aria-describedby="code-h"><label for="name">Your name</label><input id="name" name="name" required '
        f'autocomplete="username">{_secret("password", "Password", True)}<button class="go">Make the account</button></form>'
        "</section>",
    )


# -- asking --------------------------------------------------------------------------------------------------------


def _control(f: Field, held: Mapping[str, str], clusters: Sequence[Obj], now: float) -> str:
    need = ' <span class="need">needed</span>' if f.required else ""
    tip = f'<small id="{f.name}-h">{esc(f.help)}</small>' if f.help else ""
    by = f' aria-describedby="{f.name}-h"' if f.help else ""
    value = held.get(f.name, "")
    if f.kind == "file":
        return (
            f'<div class="field drop"><label for="{f.name}">{esc(f.label)}{need}</label>{tip}'
            f'<input id="{f.name}" name="{f.name}" type="file"{by}><details{" open" if held.get(f"{f.name}_text") else ""}><summary>Or paste it</summary>'
            f'<textarea name="{f.name}_text" rows="8" spellcheck="false" aria-label="{esc(f.label)}, pasted">'
            f"{esc(held.get(f'{f.name}_text', ''))}</textarea></details></div>"
        )
    if f.kind == "long":
        return (
            f'<div class="field"><label for="{f.name}">{esc(f.label)}{need}</label>{tip}<textarea id="{f.name}" '
            f'name="{f.name}" rows="10" spellcheck="false" required{by}>{esc(value)}</textarea></div>'
        )
    if f.kind == "choice":
        options = "".join(
            f'<label class="pick"><input type="radio" name="{f.name}" value="{esc(v)}"'
            f"{' checked' if (value or f.options[0][0]) == v else ''}>{esc(t)}</label>"
            for v, t in f.options
        )
        return f'<fieldset class="field"><legend>{esc(f.label)}</legend>{options}</fieldset>'
    if f.kind == "yes":
        return (
            f'<div class="field"><label class="pick"><input type="checkbox" name="{f.name}" value="yes"'
            f"{' checked' if value == 'yes' else ''}{by}>{esc(f.label)}</label>{tip}</div>"
        )
    if f.kind == "cluster":
        if not clusters:
            return (
                '<div class="field"><p class="quiet">No cluster is saved yet. <a href="/clusters">Save one</a> and you '
                "need not upload it each time.</p></div>"
            )
        options = '<option value="">None, I upload one</option>' + "".join(
            f'<option value="{esc(c["id"])}"{" selected" if value == c["id"] or (not value and len(clusters) == 1) else ""}>'
            f"{esc(c['name'])}, saved {when(c['taken'], now)} by {esc(c['by'])}</option>"
            for c in clusters
        )
        return (
            f'<div class="field"><label for="{f.name}">{esc(f.label)}</label>{tip}<select id="{f.name}" name="{f.name}"{by}>'
            f"{options}</select></div>"
        )
    return (
        f'<div class="field"><label for="{f.name}">{esc(f.label)}{need}</label>{tip}<input id="{f.name}" name="{f.name}" '
        f'value="{esc(value)}" autocomplete="off"{by}></div>'
    )


def ask(
    check: Check,
    session: Session,
    clusters: Sequence[Obj],
    recent: Sequence[Obj],
    now: float,
    message: str = "",
    held: Mapping[str, str] | None = None,
) -> str:
    def tab(c: Check) -> str:
        current = ' aria-current="page"' if c.id == check.id else ""
        return f'<li><a href="/ask/{c.id}"{current}>{esc(c.title)}</a></li>'

    tabs = "".join(tab(c) for c in CHECKS.values() if not c.more)
    more = "".join(tab(c) for c in CHECKS.values() if c.more)
    start = ""
    if check.id == "change" and not held:
        start = '<p class="try">First time here? <a href="/ask/change?example=yes">Try it with an example</a>.</p>'
    fields = "".join(_control(f, held or {}, clusters, now) for f in check.fields)
    past = f"<section><h2>Your last answers</h2>{_list(recent, now)}</section>" if recent else ""
    return page(
        check.title,
        f'<div class="split"><nav class="questions" aria-label="Questions"><h2>What do you want to know?</h2><ul>{tabs}</ul>'
        f"<details{' open' if check.more else ''}><summary>More questions</summary><ul>{more}</ul></details></nav>"
        f'<div><section class="card"><h1>{esc(check.title)}</h1><p class="lead">{esc(check.lead)}</p>{trouble(message)}{start}'
        f'<form method="post" action="/ask/{check.id}" enctype="multipart/form-data" data-wait="Working it out">'
        f'{hidden(session)}{fields}<label class="pick quiet"><input type="checkbox" name="fresh" value="yes">Work it out '
        f'again, even if I asked the same in the last hour</label><button class="go">{esc(check.button)}</button>'
        '<p class="quiet">Nothing is applied and nothing is changed. Your file is deleted when the answer is there.</p>'
        f"</form></section>{past}</div></div>",
        session,
        "ask",
    )


# -- the answer ----------------------------------------------------------------------------------------------------


def verdict_of(a: Obj) -> str:
    v = str(a["verdict"])
    word = "Nothing found" if v == ALLOW and a.get("question") in LOOKS else WORD[v]
    return f'<span class="mark {esc(v)}"><b aria-hidden="true">{MARK[v]}</b>{word}</span>'


_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _items(a: Obj) -> str:
    if not a["items"]:
        return ""

    def one(i: Obj) -> str:
        where = f'<p class="where">{esc(i["where"])}</p>' if i["where"] else ""
        why = f"<p>{esc(i['why'])}</p>" if i["why"] else ""
        do = f'<p class="do"><b>What to do:</b> {esc(i["do"])}</p>' if i["do"] else ""
        return f'<li class="{esc(i["level"])}"><span class="level">{esc(i["level"])}</span><h3>{esc(i["what"])}</h3>{where}{why}{do}</li>'

    rows = sorted(a["items"], key=lambda i: _RANK.get(i["level"], 4))
    shown, rest = rows[:12], rows[12:]
    out = f'<ol class="items">{"".join(map(one, shown))}</ol>'
    if rest:
        out += f'<details><summary>{len(rest)} more</summary><ol class="items">{"".join(map(one, rest))}</ol></details>'
    return f"<h2>{'What I found' if a['verdict'] != TOLD else 'What it can be'}</h2>{out}"


def answer_body(a: Obj, now: float, links: str = "", again: str = "") -> str:
    """The answer, for the page and for the file that is downloaded."""
    unknown = "".join(f"<li>{esc(u)}</li>" for u in a["unknown"])
    gaps = ""
    if unknown:
        head = "What I could not check" if a["verdict"] != OPEN else "Why I cannot tell you"
        gaps = f'<section class="gaps"><h2>{head}</h2><p>Treat each of these as not checked.</p><ul>{unknown}</ul></section>'
    notes = "".join(f"<li>{esc(n)}</li>" for n in a["notes"])
    given = ", ".join(a.get("given") or [])
    age = (
        f" This is the answer worked out {when(a['workedOutAt'], now)}, for the same files."
        if a.get("fromCache")
        else ""
    )
    return (
        f'<section class="card answer {esc(a["verdict"])}"><p class="asked">{esc(a["title"])}</p>{verdict_of(a)}'
        f'<h1>{esc(a["sentence"])}</h1><p class="quiet">{f"I read {esc(given)}." if given else ""}{age}</p>{links}</section>'
        f"{gaps if a['verdict'] == OPEN else ''}{_items(a)}{gaps if a['verdict'] != OPEN else ''}{again}"
        f"<details><summary>What to keep in mind</summary><ul>{notes}</ul></details>"
        f"<details><summary>The same on the command line</summary><pre><code>{esc(a['command'])}</code></pre>"
        f'<pre class="out">{esc(a["text"])}</pre></details>'
    )


def answer(a: Obj, session: Session, now: float, origin: str) -> str:
    links = "".join(
        f'<a class="get" href="/answers/{esc(a["id"])}/file?format={f}" download>{t}</a>'
        for f, t in (("html", "Report"), ("csv", "CSV"), ("json", "JSON"), ("text", "Text"))
    )
    url = shlex.quote(f"{origin}/api/v1/answers/{a['id']}?format=json")
    curl = f'curl -H "Authorization: Bearer $KUBE_NOOB_TOKEN" {url}'
    again = (
        f'<p class="next"><a class="go" href="/ask/{esc(a["question"])}">Ask again</a>'
        '<span class="quiet">Ask again after you changed something: files that changed are always read anew.</span></p>'
    )
    return page(
        f"{a['verdict']}: {a['title']}",
        answer_body(a, now, f'<p class="files" aria-label="Save this answer">{links}</p>', again)
        + f"<details><summary>The same from a script</summary><pre><code>{esc(curl)}</code></pre></details>"
        + f'<form method="post" action="/answers/{esc(a["id"])}/forget">{hidden(session)}<button class="link">Delete this '
        "answer</button></form>",
        session,
        "answers",
    )


def report(a: Obj, now: float, css: str) -> str:
    """One file with everything in it, to send to somebody."""
    made = dt.datetime.fromtimestamp(a["workedOutAt"], dt.UTC).strftime("%Y-%m-%d %H:%M UTC")
    return (
        f'<!doctype html><html lang="en"><head><meta charset="utf-8"><title>{esc(a["verdict"])}: {esc(a["title"])}</title>'
        '<meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" '
        f"content=\"default-src 'none'; style-src 'unsafe-inline'\"><style>{css}</style></head><body><main>"
        f"{answer_body({**a, 'fromCache': False}, now)}<footer>Worked out on {made} with kube-noob {esc(a['version'])}.</footer>"
        "</main></body></html>"
    )


def _list(rows: Sequence[Obj], now: float) -> str:
    order = "".join(
        f'<tr><td>{verdict_of(a)}</td><td><a href="/answers/{esc(a["id"])}">{esc(a["sentence"])}</a><small>{esc(a["title"])} '
        f"{esc(', '.join(a.get('given') or []))}</small></td><td>{when(a['asked'], now)}</td></tr>"
        for a in rows
    )
    return (
        '<div class="scroll"><table><thead><tr><th scope="col">Answer</th><th scope="col">What I said</th><th scope="col">When'
        f"</th></tr></thead><tbody>{order}</tbody></table></div>"
    )


def answers(rows: Sequence[Obj], session: Session, now: float) -> str:
    body = _list(rows, now) if rows else '<p>Nothing yet. <a href="/">Ask your first question</a>.</p>'
    return page(
        "Past answers",
        f"<h1>Past answers</h1><p class=quiet>Only you see these. They are deleted after 30 days.</p>{body}",
        session,
        "answers",
    )


# -- clusters, tokens, people --------------------------------------------------------------------------------------


def clusters(rows: Sequence[Obj], session: Session, now: float, message: str = "", done: str = "") -> str:
    def one(c: Obj) -> str:
        old = (now - c["taken"]) // 86400 > STALE_DAYS
        late = ' <span class="mark not-determined">old: save it again</span>' if old else ""
        return (
            f"<tr><td>{esc(c['name'])}{late}</td><td>{c['objects']}</td><td>{when(c['taken'], now)}, by {esc(c['by'])}</td><td>"
            f"{remove(c)}</td></tr>"
        )

    def remove(c: Obj) -> str:
        if c["owner"] != session.user.id and session.user.role != "admin":
            return ""
        return (
            f'<form method="post" action="/clusters/{esc(c["id"])}/remove">{hidden(session)}<button class="link">Remove'
            f'<span class="sr"> {esc(c["name"])}</span></button></form>'
        )

    table = (
        '<div class="scroll"><table><thead><tr><th scope="col">Cluster</th><th scope="col">Objects</th><th scope="col">Saved'
        f'</th><th scope="col"><span class="sr">Remove</span></th></tr></thead><tbody>{"".join(map(one, rows))}</tbody></table></div>'
        if rows
        else ""
    )
    return page(
        "Clusters",
        f"<h1>Clusters</h1><p class=lead>Save what runs in a cluster once, and every question can use it.</p>{trouble(message)}"
        f'{f"<p class=done role=status>{esc(done)}</p>" if done else ""}{table}<section class="card"><h2>Save a cluster</h2><ol class="steps">'
        f"<li>Run this where you can reach the cluster. It only reads.<pre><code>{esc(EXPORT)}</code></pre></li>"
        '<li><form method="post" action="/clusters" enctype="multipart/form-data" data-wait="Reading it">'
        f'{hidden(session)}<label for="cluster-name">Name it</label><input id="cluster-name" name="name" required '
        'placeholder="such as production"><label for="body">Give me the file now.yaml</label><input id="body" name="body" '
        'type="file" required><label class="pick"><input type="checkbox" name="whole" value="yes">It holds everything in all '
        'namespaces, as the command above does</label><button class="go">Save it</button></form></li></ol><p class="quiet">'
        "Before it is saved I take out the values of Secrets and ConfigMaps, logins in addresses, and settings and arguments "
        "whose name says password, token, key or the like. A password under a name that does not say so stays in it. "
        "Everybody who can sign in can use it, and only you and an admin can replace it. "
        f"After {STALE_DAYS} days I stop calling anything safe because of it.</p></section>",
        session,
        "clusters",
    )


def tokens(rows: Sequence[Obj], session: Session, now: float, origin: str, message: str = "", made: str = "") -> str:
    def one(t: Obj) -> str:
        over = t["expires"] <= now
        return (
            f"<tr><td>{esc(t['name'])}</td><td>{'may ask' if t['scope'] == 'run' else 'may read'}</td><td>"
            f"{'<b>ended</b>' if over else 'ends'} {day(t['expires'])}</td><td>{when(t['used'], now) if t['used'] else 'never'}</td><td>"
            f'<form method="post" action="/tokens/{esc(t["id"])}/revoke">{hidden(session)}<button class="link">Revoke'
            f'<span class="sr"> {esc(t["name"])}</span></button></form></td></tr>'
        )

    new = (
        f'<section class="card done" role="status"><h2>Copy it now</h2><p>It is shown this once.</p><pre><code>{esc(made)}</code></pre></section>'
        if made
        else ""
    )
    table = (
        '<div class="scroll"><table><thead><tr><th scope="col">Token</th><th scope="col">Rights</th><th scope="col">End</th>'
        f'<th scope="col">Last used</th><th scope="col"><span class="sr">Revoke</span></th></tr></thead><tbody>{"".join(map(one, rows))}'
        "</tbody></table></div>"
        if rows
        else ""
    )
    example = (
        f'export KUBE_NOOB_TOKEN=...\ncurl -H "Authorization: Bearer $KUBE_NOOB_TOKEN" \\\n  -F do=apply -F change=@change.yaml '
        f"-F cluster=@now.yaml \\\n  {shlex.quote(origin + '/api/v1/questions/change?format=text')}"
    )
    return page(
        "Tokens and API",
        f"<h1>Tokens and API</h1><p class=lead>A token lets a script ask the same questions.</p>{trouble(message)}{new}{table}"
        f'<section class="card"><h2>Make a token</h2><form method="post" action="/tokens">{hidden(session)}<label for="token-name">What '
        'uses it?</label><input id="token-name" name="name" required placeholder="such as the deploy job"><fieldset><legend>What may '
        'it do?</legend><label class="pick"><input type="radio" name="scope" value="run" checked>Ask questions and read answers</label>'
        '<label class="pick"><input type="radio" name="scope" value="read">Only read answers</label></fieldset><label for="days">For how '
        f'many days?</label><input id="days" name="days" type="number" min="1" max="{MAX_TOKEN_DAYS}" value="90" required><button '
        f'class="go">Make the token</button></form></section><section><h2>Use it</h2><pre><code>{esc(example)}</code></pre><p>'
        "<code>format</code> is <code>json</code>, <code>csv</code>, <code>text</code> or <code>html</code>. Add "
        '<code>-F fresh=yes</code> to skip kept answers. <a href="/api">All of the API</a></p></section>',
        session,
        "tokens",
    )


def people(rows: Sequence[Obj], log: Sequence[Obj], session: Session, now: float, message: str = "") -> str:
    def one(u: Obj) -> str:
        gone = (
            ""
            if u["id"] == session.user.id
            else (
                f'<form method="post" action="/people/{esc(u["id"])}/remove">{hidden(session)}<button class="link">Remove<span '
                f'class="sr"> {esc(u["name"])}</span></button></form>'
            )
        )
        return f"<tr><td>{esc(u['name'])}</td><td>{'admin' if u['role'] == 'admin' else 'asks questions'}</td><td>{day(u['created'])}</td><td>{gone}</td></tr>"

    did = "".join(
        f"<tr><td>{when(x['at'], now)}</td><td>{esc(x['who'])}</td><td>{esc(x['what'])}</td></tr>" for x in log
    )
    return page(
        "People",
        f'<h1>People</h1>{trouble(message)}<div class="scroll"><table><thead><tr><th scope="col">Name</th><th scope="col">Role</th>'
        f'<th scope="col">Since</th><th scope="col"><span class="sr">Remove</span></th></tr></thead><tbody>{"".join(map(one, rows))}'
        f'</tbody></table></div><section class="card"><h2>Add somebody</h2><form method="post" action="/people">{hidden(session)}'
        '<label for="new-name">Name</label><input id="new-name" name="name" required autocomplete="off">'
        f'{_secret("password", "First password", True)}<fieldset><legend>Role</legend><label class="pick"><input type="radio" name="role" '
        'value="run" checked>Asks questions</label><label class="pick"><input type="radio" name="role" value="admin">Admin: adds and '
        f'removes people too</label></fieldset><button class="go">Add</button></form></section><h2>What was done</h2><div class="scroll">'
        f'<table><thead><tr><th scope="col">When</th><th scope="col">Who</th><th scope="col">What</th></tr></thead><tbody>{did}</tbody>'
        "</table></div>",
        session,
        "people",
    )


def account(session: Session, message: str = "") -> str:
    return page(
        "Your account",
        f'<section class="narrow card"><h1>Change your password</h1><p>This signs you out everywhere and ends your tokens.</p>{trouble(message)}'
        f'<form method="post" action="/account">{hidden(session)}{_secret("old", "Password now", False)}{_secret("password", "New password", True)}'
        f'<button class="go">Change it</button></form><p class="quiet">You are signed out after {LONGEST // 3600} hours, or 30 minutes '
        "without use.</p></section>",
        session,
    )


def api(session: Session | None, origin: str) -> str:
    rows = "".join(
        f"<tr><td><code>{m}</code></td><td><code>{esc(p)}</code></td><td>{esc(t)}</td></tr>"
        for m, p, t in (
            ("GET", "/api/v1/questions", "The questions, and what each one takes"),
            ("POST", "/api/v1/questions/{id}", "Ask one. Files as a form, or as JSON"),
            ("GET", "/api/v1/answers", "Your answers"),
            ("GET", "/api/v1/answers/{id}?format=csv", "One answer, as json, csv, text or html"),
            ("DELETE", "/api/v1/answers/{id}", "Delete it"),
            ("GET", "/api/v1/clusters", "The saved clusters"),
            ("POST", "/api/v1/clusters", "Save one"),
            ("DELETE", "/api/v1/clusters/{id}", "Remove one"),
        )
    )
    return page(
        "API",
        '<h1>API</h1><p class="lead">Version 1. Everything the pages do, for scripts. A change that would break a script gets a new version.</p>'
        '<p><a href="/api/v1/openapi.json">The OpenAPI description</a> is for your tools.</p><div class="scroll"><table><thead><tr><th '
        f'scope="col">Method</th><th scope="col">Address</th><th scope="col">What it does</th></tr></thead><tbody>{rows}</tbody></table></div>'
        "<h2>What to go by</h2><ul><li><code>verdict</code> is <code>allow</code>, <code>deny</code>, <code>not-determined</code> or "
        "<code>explained</code>.</li><li><code>safe</code> is <code>true</code> only when a change, a fix or an upgrade gets <code>allow</code>. It is <code>null</code> when nobody "
        "could tell, so a script that tests for <code>true</code> never lets an unknown through.</li><li>The header "
        "<code>X-Kube-Noob-Verdict</code> says the same in every format.</li><li>429 means busy or too many tries: wait and ask again.</li></ul>",
        session,
        "tokens",
    )


def wrong(title: str, message: str, session: Session | None = None) -> str:
    return page(
        title,
        f'<section class="narrow card"><h1>{esc(title)}</h1><p>{esc(message)}</p><p><a href="/">To the first page</a></p></section>',
        session,
    )
