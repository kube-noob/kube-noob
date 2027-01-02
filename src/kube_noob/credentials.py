"""``kube-noob credentials list``: every credential that lies open, in manifests, ConfigMaps, images and reports (G740).

Each scanner has a list of its own, and one password that is in a ConfigMap, in a variable and in a layer of an image is
three findings in three places. It is one thing to change, so here it is one entry with its places. That two are the
same is known by a keyed digest whose key is made for the run and thrown away: no value, and nothing that could be
tried against one, is kept or shown.

The values of Secrets are not read. That a file in a repository has them is told.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from kube_noob import sanitize
from kube_noob.audit import podspec
from kube_noob.build import oci
from kube_noob.build import secrets as shapes
from kube_noob.errors import ConfigError, ManifestError
from kube_noob.yamlio import Document, load_documents

Obj = dict[str, Any]
_LAST = "kubectl.kubernetes.io/last-applied-configuration"
#: Names of things, and text for people: no value of a credential is there
_SKIP = {"name", "namespace", "uid", "image", "imageID", "containerID", "resourceVersion", "description", "message"}
_MOST = 2_000_000  # characters of one object


@dataclass
class Place:
    kind: str
    where: str
    preview: str
    of: str  # manifest, file, image, report
    note: str = ""
    same: str = ""  # of the value, where it was read. Never shown

    @property
    def id(self) -> str:
        """Of the place and not of the value, so that it says nothing of it and stays when it is changed."""
        return "CR-" + hashlib.sha256(f"{self.of}|{self.kind}|{self.where}".encode()).hexdigest()[:10]


@dataclass
class Found:
    places: list[Place] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    looked: dict[str, int] = field(default_factory=dict)
    closed: list[str] = field(default_factory=list)  # files that are no text, such as a packed chart
    odd: list[str] = field(default_factory=list)  # files that should be YAML and are read as text
    told: list[str] = field(default_factory=list)  # what somebody should know and is no credential in the open

    def count(self, what: str, n: int = 1) -> None:
        self.looked[what] = self.looked.get(what, 0) + n


def _dict(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _rows(v: Any) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def _line(v: Any, most: int = 300) -> str:
    return sanitize.one_line(v)[:most] if isinstance(v, str) else ""


#: What the API server writes, and what is read on its own
_NOT_HERE = {("metadata", "managedFields"), ("metadata", "annotations", _LAST)}
#: What another kind keeps under a name like that and is no credential in the open
_SEALED = {"SealedSecret": {("spec", "encryptedData")}}


# -- manifests and folders ---------------------------------------------------------------------------------------------

#: Programs: a word such as `token =` in one is a variable and no setting
_CODE = {".py", ".go", ".js", ".ts", ".jsx", ".tsx", ".java", ".rb", ".rs", ".c", ".h", ".cpp", ".cs", ".php", ".rego",
         ".md", ".rst", ".html", ".css", ".svg", ".lock", ".sum", ".cel"}  # fmt: skip
#: An option that is followed by its value. `-pPASSWORD` is none: it would show what it holds
_OPTION = re.compile(r"--[A-Za-z][\w.-]{1,60}|-(?:pass|passwd|password|token|secret|apikey|storepass|keypass)")
_BIGGEST = 4_000_000  # bytes of one file
_HITS = 200  # of one text


#: What holds no setting: pictures, fonts and the like
_PICTURES = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".eot",
             ".pyc", ".DS_Store"}  # fmt: skip


def decode(data: bytes) -> str | None:
    """Text as its first bytes say that it is written, or nothing for what is no text."""
    for mark, name in ((b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16"), (b"\xef\xbb\xbf", "utf-8-sig")):
        if data.startswith(mark):
            return data.decode(name, "replace")
    return None if b"\x00" in data[:8192] else data.decode("utf-8", "replace")


def folder(path: Path, out: Found) -> None:
    """Every file below a folder, since a password lies in `.env` and in the values of a chart as often as in YAML."""
    from kube_noob.gate import walk

    files, gaps = walk(path)
    out.gaps += [f"{_line(str(p))}: {why}" for p, why in gaps]
    for f in files:
        if ".git" not in f.relative_to(path).parts:
            one_file(f, out, str(f.relative_to(path)))


def one_file(f: Path, out: Found, rel: str = "") -> None:
    name = _line(str(f))
    try:
        size = f.stat().st_size
        data = f.read_bytes() if size <= _BIGGEST else b""
    except OSError as exc:
        out.gaps.append(f"{name}: it cannot be read ({type(exc).__name__})")
        return
    if size > _BIGGEST:
        out.gaps.append(f"{name}: it has {size:,} bytes and was not looked at")
        return
    kind = shapes.name_kind(rel or str(f))
    text = decode(data)
    if text is not None:
        text_or_objects(str(f), text, out, kind)
    elif kind:
        out.places.append(Place(kind, name, "****", "file"))
    elif f.suffix.lower() not in _PICTURES:
        out.closed.append(name)


def text_or_objects(name: str, text: str, out: Found, kind: str | None = None) -> None:
    """One file: the objects of a manifest, or else the lines of whatever it is."""
    where = _line(name)
    docs: list[Document] = []
    suffix = Path(name).suffix.lower()
    if suffix in ("", ".yaml", ".yml", ".json"):
        try:
            docs = load_documents(text, as_kubectl=True)
        except ManifestError:
            if suffix:
                out.odd.append(where)
    objects = [o for d in docs for o in (d.data if isinstance(d.data, list) else [d.data]) if isinstance(o, dict)]
    if not text.strip() or (docs and not objects and not any(d.data for d in docs)):
        return
    if objects:
        out.count("objects", len(objects))
        for o in objects:
            _object(o, where, out)
        # What is commented out is in no object, and whoever reads the file reads it.
        notes = "\n".join(x.lstrip().lstrip("#") if x.lstrip().startswith("#") else "" for x in text.splitlines())
        hits = shapes.scan_whole(notes, where, limit=_HITS)[0] if "#" in text else []
        out.places += [
            Place(h.kind, f"{where}, comment in line {h.line}", h.preview, "file", same=h.same) for h in hits
        ]
        return
    out.count("files")
    hits, whole = shapes.scan_whole(text, where, assignments=suffix not in _CODE, limit=_HITS)
    if not whole:
        out.gaps.append(f"{where}: more is in it than was looked at")
    out.places += [Place(h.kind, f"{where}, line {h.line}", h.preview, "file", same=h.same) for h in hits]
    if kind and not hits:
        out.places.append(Place(kind, where, "****", "file"))


def _object(o: Obj, file: str, out: Found) -> None:
    meta = _dict(o.get("metadata"))
    kind, space = _line(o.get("kind"), 80), _line(meta.get("namespace"), 80)
    called = _line(meta.get("name"), 253)
    who = f"{kind} {space + '/' if space else ''}{called}".strip()
    # Without a namespace two files may have one of the same name, and each is another one.
    who = f"{who} in {file}" if who and not space else who or file
    notes = _dict(meta.get("annotations"))
    if kind == "Secret":
        held = [k for part in ("data", "stringData") for k in _dict(o.get(part))]
        if held and "sealedsecrets" not in json.dumps(notes):
            if meta.get("uid"):
                out.told.append(f"{who}: {file} has its values, as an export has. Keep it out of Git")
            else:
                keys = ", ".join(_line(k, 80) for k in held[:5])
                note = f"the file holds the values of {keys}: whoever reads the repository reads them"
                out.places.append(Place("values of a Secret in a file", f"{who} in {file}" if space else who, "****",
                                        "manifest", note))  # fmt: skip
        if _LAST in notes:
            note = "kubectl apply keeps the values a second time in an annotation: use replace or server-side apply"
            out.places.append(Place("values of a Secret in an annotation", who, "****", "manifest", note))
        return
    mine = _settings(o, who, out)
    out.places += mine
    if isinstance(last := notes.get(_LAST), str):
        # It is what was applied once, and keeps what was edited away since.
        try:
            before = sanitize.loads_bounded(last)
        except ValueError:
            out.gaps.append(f"{who}: its last-applied annotation cannot be read")
            return
        there = {p.same for p in mine}
        out.places += [p for p in _settings(_dict(before), f"{who}, in its last-applied annotation", out)
                       if not p.same or p.same not in there]  # fmt: skip


def _settings(o: Obj, who: str, out: Found) -> list[Place]:
    """Each setting of an object with its name: a key, `name` and `value` side by side, or an option and the next."""
    found: list[Place] = []

    def ask(name: str, value: str, at: str) -> None:
        if len(value) > _MOST:
            out.gaps.append(f"{at}: a value of {len(value):,} characters was not looked at")
            return
        hits = shapes.scan_pair(name, value, at, limit=_HITS + 1)
        if len(hits) > _HITS:
            out.gaps.append(f"{at}: more is in it than is listed here")
        for h in hits[:_HITS]:
            where = at if h.line is None or "\n" not in value else f"{at}, line {h.line}"
            found.append(Place(h.kind, where, h.preview, "manifest", same=h.same))

    hidden = _NOT_HERE | _SEALED.get(str(o.get("kind")), set())
    read: set[int] = set()
    pod_doc = Document(index=0, data=o)
    for pod in podspec.pod_templates(pod_doc):
        for c in podspec.containers(pod):
            for e in _rows(c.container.get("env")):
                read.add(id(e))
                value, name = e.get("value"), e.get("name")
                if isinstance(value, str) and value and not podspec.env_value_is_a_location(pod, c, value):
                    ask(_line(name, 200), value, f"{who}, container {_line(c.name, 80)}, variable {_line(name, 120)}")

    def go(v: Any, path: tuple[str, ...], depth: int) -> None:
        if depth > 40:
            out.gaps.append(f"{who}: it is nested deeper than is looked at")
            return
        at = f"{who}, {_line('.'.join(path), 200)}"
        if isinstance(v, dict):
            if id(v) in read:
                return
            pair = next((v[k] for k in ("name", "key") if isinstance(v.get(k), str)), None)
            for key, x in v.items():
                k = str(key)
                if k == "value" and pair is not None and isinstance(x, str | int | float) and not isinstance(x, bool):
                    ask(pair, str(x), f"{at}, {_line(pair, 120)}")
                elif not (k in _SKIP and isinstance(x, str)) and (*path, k) not in hidden:
                    go(x, (*path, k), depth + 1)
        elif isinstance(v, list):
            option = ""
            if path[-1:] in (("command",), ("args",)):  # `mysqldump -pPASSWORD`: one line, as the program gets it
                line = " ".join(x for x in v if isinstance(x, str))[:20_000]
                for h in shapes.scan_text(line, at):
                    if h.kind == shapes.ON_A_LINE:
                        found.append(Place(h.kind, at, h.preview, "manifest", same=h.same))
            for n, x in enumerate(v):
                if option and isinstance(x, str) and x[:1] != "-":  # `--password`, and then what it is
                    ask(option.strip("-"), x, f"{at}, {_line(option, 120)}")
                    option = ""
                    continue
                option = x if isinstance(x, str) and _OPTION.fullmatch(x) else ""
                go(x, (*path, str(n)), depth + 1)
        elif isinstance(v, str | int | float) and not isinstance(v, bool) and path:
            ask(path[-1], str(v), at)

    go({k: v for k, v in o.items() if k not in ("status", "kind", "apiVersion")}, (), 0)
    return found


# -- images and reports ------------------------------------------------------------------------------------------------


def image(path: Path, name: str, out: Found, platform: str | None = None) -> None:
    from kube_noob.vuln import scan

    with scan.layout(path) as root:
        one = oci.scan(root, platform)
    out.count("images")
    out.gaps += [f"{name}: not read: {x}" for x in (*one.not_read, *one.cut)]
    for h in (*one.config_hits, *one.hits):
        layer = f", layer {h['layer']}" if h.get("layer") else ""
        line = f", line {h['line']}" if h.get("line") and h.get("layer") else ""
        at = f"image {name}{layer}, {_line(h['where'])}{line}"
        same = one.same.get((h["where"], h.get("layer") or 0, h.get("line") or 0, h["kind"]), "")
        out.places.append(Place(h["kind"], at, h["preview"], "image", h.get("note", ""), same))


def scanned(text: str, file: str, out: Found) -> None:
    """What another scanner found in an image, by the build step that brought it."""
    from kube_noob.vuln import layers

    held = layers.read(text, file)
    report = layers.report(held)
    out.count("reports")
    label = _line(report["image"]) or file
    # What the report lacks for holes and for the base image does not matter here.
    out.gaps += [f"{file}: {g}" for g in report["notDetermined"] if "secret" in g or "be read" in g]
    named = [*held.nowhere.secrets, *(z for x in report["layers"] for z in x["secrets"])]
    if not named:
        out.gaps.append(f"{file}: it names no secret, and no report says whether its scanner looked for any: "
                        "give the image itself with --image")  # fmt: skip
    rows = [(f"step {x['step']}" if x["step"] else "no layer", x["secrets"], x["of"]) for x in report["layers"]]
    for step, secrets, of in [*rows, ("no layer", held.nowhere.secrets, "")]:
        for z in secrets:
            at = f"image {label}, {step}, {_line(z['where'])}"
            whose = {layers.BASE: ", in the base image", layers.YOURS: ", in what you added"}.get(of, "")
            note = f"found by the scanner of {file}{whose}"
            out.places.append(Place(_line(z["rule"], 120), at, "****", "report", note))


# -- one list ----------------------------------------------------------------------------------------------------------


def _tell_apart(places: list[Place]) -> None:
    """Two credentials in one place are two, so that what is accepted for one is not accepted for the other."""
    there: dict[str, dict[str, int]] = {}
    for p in places:
        values = there.setdefault(p.id, {})
        n = values.setdefault(p.same or f"unknown {p.preview}", len(values))
        if n:
            p.where += f", number {n + 1} there"


def report(found: Found, accept: Sequence[str] = ()) -> Obj:
    _tell_apart(found.places)
    if found.odd:
        more = f" and {len(found.odd) - 1} more" if len(found.odd) > 1 else ""
        found.gaps.append(f"{found.odd[0]}{more}: no valid YAML, read as text. A chart: give `helm template`'s output")
    if found.closed:
        more = f" and {len(found.closed) - 1} more" if len(found.closed) > 1 else ""
        found.gaps.append(f"{found.closed[0]}{more}: no text, and not opened")
    groups: dict[str, list[Place]] = {}
    for n, p in enumerate(found.places):
        groups.setdefault(p.same or f"alone {n}", []).append(p)
    rows: list[Obj] = []
    for places in groups.values():
        once = list({p.id: p for p in places}.values())
        rows.append({
            "kind": once[0].kind, "preview": once[0].preview,
            "places": [{"id": p.id, "where": p.where, "in": p.of, **({"note": p.note} if p.note else {}),
                        **({"accepted": True} if p.id in accept else {})} for p in once],
            "open": any(p.id not in accept for p in once),
        })  # fmt: skip
    rows.sort(key=lambda r: (not r["open"], -len(r["places"]), r["kind"], r["places"][0]["where"]))
    ids = {p.id for p in found.places}
    if unknown := [a for a in accept if a not in ids]:
        raise ConfigError(f"--accept {unknown[0]}: nothing with this id was found")
    return {"credentials": rows, "looked": found.looked, "notDetermined": list(dict.fromkeys(found.gaps)),
            "told": list(dict.fromkeys(found.told)),
            "summary": {"credentials": len(rows), "open": sum(r["open"] for r in rows),
                        "places": sum(len(r["places"]) for r in rows),
                        "inSeveralPlaces": sum(len(r["places"]) > 1 for r in rows)}}  # fmt: skip


def exit_code(r: Obj) -> int:
    if r["summary"]["open"]:
        return 1
    return 5 if r["notDetermined"] or not r["looked"] else 0


def text(r: Obj) -> str:
    s = r["summary"]
    looked = ", ".join(sanitize.many(n, what.removesuffix("s")) for what, n in r["looked"].items()) or "nothing"
    out = [f"{sanitize.many(s['open'], 'credential')} in the open, in {sanitize.many(s['places'], 'place')} ({looked})"]
    for x in r["credentials"]:
        several = f", the same in {len(x['places'])} places" if len(x["places"]) > 1 else ""
        out += ["", f"{x['kind']} {x['preview']}{several}" + ("" if x["open"] else " (accepted)")]
        for p in x["places"]:
            out.append(f"  {p['id']} {p['where']}" + (" (accepted)" if p.get("accepted") and x["open"] else ""))
            out += [f"    {p['note']}"] if p.get("note") else []
    if r["told"]:
        out += ["", "to know:", *(f"  - {t}" for t in r["told"])]
    if r["notDetermined"]:
        out += ["", "not determined:", *(f"  - {g}" for g in r["notDetermined"])]
    if s["open"]:
        out += ["", "what to do:", "  - give each a new value, since whoever could read it may have it",
                "  - keep the new one in a Secret, and name that in the workloads",
                "  - before you revoke the old one, ask `kube-noob credentials rotate` who still has it"]  # fmt: skip
    return "\n".join(sanitize.defuse_service_messages(sanitize.visible(line)) for line in out)
