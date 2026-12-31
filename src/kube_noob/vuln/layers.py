"""Which layer of an image each hole, package and secret came in with, and who can take it out (G694).

A scanner knows the layer of a package. Its table seldom says it, and RHACS's page lists layers without saying which
are the base image's. So whoever gets the report cannot tell a step of his own Containerfile from what he inherited.
This reads the report of Trivy, or RHACS's own (``roxctl image scan -o json``, ``GET /v1/images/{id}``), puts each
hole at the instruction that brought it, and says whether that is the base image's or his.

Where the base image ends is known when its own report is given: its layers are the first ones here. Else it is
guessed as Trivy guesses it, at the last ``CMD`` before the image's own first layer, and said to be a guess.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from kube_noob import sanitize
from kube_noob.build import secrets as shapes
from kube_noob.vuln import reports

Obj = dict[str, Any]

BASE, YOURS, UNKNOWN = "base", "yours", "unknown"
_ORDER = ("critical", "high", "medium", "low", "negligible", "unknown")


class LayerError(ValueError):
    """A report that says nothing of layers."""


@dataclass
class Layer:
    #: Its place among the instructions of the image, from 1
    line: int
    instruction: str
    digests: frozenset[str]
    empty: bool
    of: str = UNKNOWN
    size: int | None = None
    packages: set[tuple[str, str]] = field(default_factory=set)
    #: (id, package, installed) -> the hole
    holes: dict[tuple[str, str, str], Obj] = field(default_factory=dict)
    secrets: list[Obj] = field(default_factory=list)


def _s(v: Any, n: int = 300) -> str:
    return reports._s(v, n)


def _dict(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _dicts(v: Any) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


_SHELL = re.compile(r"^/bin/sh -c (?:#\(nop\)\s*)?")
_RUN_ARGS = re.compile(r"^\|\d+ (?:\S+=(?:\"[^\"]*\"|\S*) )*/bin/sh -c ")


def instruction(text: str) -> tuple[str, bool]:
    """An instruction as a Containerfile has it, without what a secret in it holds, and whether there was one."""
    said = text.strip()
    if m := _RUN_ARGS.match(said):  # `|2 TOKEN=abc /bin/sh -c make`: build arguments, with their values
        said = "RUN " + said[m.end() :]
    elif said.startswith("/bin/sh -c #(nop)"):
        said = _SHELL.sub("", said)
    elif said.startswith("/bin/sh -c "):
        said = "RUN " + _SHELL.sub("", said)
    else:
        said = re.sub(r"^RUN \|\d+ (?:\S+=(?:\"[^\"]*\"|\S*) )*/bin/sh -c ", "RUN ", said)
        said = re.sub(r"^RUN /bin/sh -c ", "RUN ", said)
    said = re.sub(r"\s*# buildkit$", "", said).strip()
    found = bool(shapes.scan_text(text[:20_000], "", limit=1))
    if found:
        said = _ASSIGNED.sub(r"\1****", said)
        if shapes.scan_text(said, "", limit=1):  # Something that is told by its own shape
            said = f"{said.split(' ')[0]} (withheld: it holds a secret)"
    return sanitize.one_line(said)[:400], found


#: What follows a name that sounds like a credential, up to the next space.
_ASSIGNED = re.compile(
    r"(?i)([\w.-]*(?:passw|secret|token|api_?key|credential|private_?key|access_?key)[\w.-]*\s*[=: ]\s*)"
    r"(\"[^\"]*\"|\S+)"
)


@dataclass
class Image:
    name: str
    layers: list[Layer]
    #: Holes, packages and secrets of which the report does not say the layer
    nowhere: Layer
    how: str = ""
    #: What keeps the answer from being whole
    gaps: list[str] = field(default_factory=list)
    base: str = ""


def _history(entries: Iterable[tuple[str, bool]], shas: list[frozenset[str]], gaps: list[str]) -> list[Layer]:
    out = []
    held = iter(shas)
    short = False
    for i, (text, empty) in enumerate(entries, 1):
        said, secret = instruction(text)
        ids: frozenset[str] = frozenset()
        if not empty:
            got = next(held, None)
            short = short or got is None
            ids = got or frozenset()
        made = Layer(i, said or "not said", ids, empty)
        if secret:
            made.secrets.append(
                {"rule": "secret in an instruction", "severity": "high", "where": "the image's history"}
            )
        out.append(made)
    left = list(held)
    if out and (short or left):
        gaps.append(
            "the image's history and its layers are not as many as each other, so a vulnerability may be put at the "
            "wrong instruction"
        )
    if left:
        out += [
            Layer(len(out) + i, "no instruction in the image's history", ids, False) for i, ids in enumerate(left, 1)
        ]
    return out


def _guess(layers: list[Layer]) -> int:
    """How many instructions are the base image's, by Trivy's rule, or 0 where it finds no end of it."""
    own = False
    for layer in reversed(layers):
        if not own:
            own = not layer.empty
        elif layer.empty and layer.instruction.startswith("CMD"):
            return layer.line
    return 0


def _put(image: Image, where: Obj) -> Layer:
    ids = {x for x in (_s(where.get("DiffID"), 100), _s(where.get("Digest"), 100)) if x}
    at = next((x for x in image.layers if ids & x.digests), None)
    return at or image.nowhere


def _hole(cve: str, name: str, version: str, sev: str, fixes: Iterable[str], kev: bool = False) -> Obj:
    return {
        "cve": cve,
        "package": name,
        "installed": version,
        "severity": sev,
        "fixedBy": ", ".join(fixes) or None,
        "knownExploited": kev,
    }


def _trivy(doc: Obj) -> Image:
    meta = _dict(doc.get("Metadata"))
    config = _dict(meta.get("ImageConfig"))
    gaps: list[str] = []
    diffs = [_s(x, 100) for x in meta.get("DiffIDs") or _dict(config.get("rootfs")).get("diff_ids") or []]
    sizes: dict[str, int] = {}
    pairs = {d: {d} for d in diffs}
    for x in _dicts(meta.get("Layers")):
        diff, digest, size = _s(x.get("DiffID"), 100), _s(x.get("Digest"), 100), x.get("Size")
        pairs.setdefault(diff or digest, set()).update(i for i in (diff, digest) if i)
        if isinstance(size, int) and not isinstance(size, bool):
            sizes[diff or digest] = size
    shas = [frozenset(pairs[d]) for d in (diffs or list(pairs))]
    entries = [(_s(h.get("created_by"), 20_000), h.get("empty_layer") is True) for h in _dicts(config.get("history"))]
    layers = _history(entries, shas, gaps)
    if not entries:
        gaps.append("the report holds no history of the image, so no instruction is known")
    for layer in layers:
        layer.size = next((sizes[d] for d in layer.digests if d in sizes), None)
    image = Image(_s(doc.get("ArtifactName"), 300) or "an image without a name", layers, _nowhere(), gaps=gaps)
    for res in _dicts(doc.get("Results")):
        target = _s(res.get("Target"), 200)
        for p in _dicts(res.get("Packages")):
            _put(image, _dict(p.get("Layer"))).packages.add((_s(p.get("Name"), 200), _s(p.get("Version"), 100)))
        for v in _dicts(res.get("Vulnerabilities")):
            cve, name, version = (_s(v.get(k), 200) for k in ("VulnerabilityID", "PkgName", "InstalledVersion"))
            fixes = [x.strip() for x in _s(v.get("FixedVersion"), 300).split(",") if x.strip()]
            at = _put(image, _dict(v.get("Layer")))
            at.packages.add((name, version))
            at.holes[cve, name, version] = _hole(cve, name, version, reports.severity(v.get("Severity")), fixes)
        for x in _dicts(res.get("Secrets")):
            match, rule = x.get("Match"), _s(x.get("RuleID"), 80)
            if isinstance(match, str) and match and match in rule:
                rule = "secret"
            line = x.get("StartLine")
            _put(image, _dict(x.get("Layer"))).secrets.append(
                {
                    "rule": rule or "secret",
                    "severity": reports.severity(x.get("Severity")),
                    "where": target + (f" line {line}" if isinstance(line, int) and line > 0 else ""),
                }
            )
    if not any(res.get("Class") == "secret" for res in _dicts(doc.get("Results"))):
        gaps.append(
            "the report has no result for secrets: none was found, or none was looked for (--scanners "
            "vuln,secret), and it does not say which"
        )
    return image


def _rhacs(doc: Obj) -> Image:
    meta, scan = _dict(doc.get("metadata")), _dict(doc.get("scan"))
    steps = _dicts(_dict(meta.get("v1")).get("layers"))
    shas = [_s(x, 100) for x in meta.get("layerShas") or []]
    entries = [(f"{_s(x.get('instruction'), 40)} {_s(x.get('value'), 20_000)}", x.get("empty") is True) for x in steps]
    gaps: list[str] = []
    layers = _history(entries, [frozenset({x}) for x in shas], gaps)
    if not entries:
        gaps.append("RHACS holds no instructions of this image, so no layer has a name")
    name = _s(_dict(doc.get("name")).get("fullName"), 300) or "an image without a name"
    image = Image(name, layers, _nowhere(), gaps=gaps)
    for c in _dicts(scan.get("components")):
        i = c.get("layerIndex")
        known = isinstance(i, int) and not isinstance(i, bool) and 0 <= i < len(layers)
        at = layers[i] if known and isinstance(i, int) else image.nowhere
        held, version = _s(c.get("name"), 200), _s(c.get("version"), 100)
        at.packages.add((held, version))
        for v in _dicts(c.get("vulns")):
            cve, fix = _s(v.get("cve"), 200), _s(v.get("fixedBy"), 100)
            at.holes[cve, held, version] = _hole(
                cve, held, version, reports.severity(v.get("severity")), [fix] if fix else [], v.get("cisaKev") is True
            )
    gaps.append("RHACS does not look for secrets in the files of an image")
    return image


def _nowhere() -> Layer:
    return Layer(0, "the report does not say which layer", frozenset(), False)


def read(text: str, where: str) -> Image:
    try:
        doc = sanitize.loads_bounded(text, sanitize.MAX_JSON_DEPTH_FILE)
    except (ValueError, RecursionError) as exc:
        raise LayerError(f"{where}: not JSON: {str(exc)[:120]}") from exc
    try:
        kind = reports.detect(doc) if isinstance(doc, dict) else ""
    except reports.ReportError:
        kind = ""
    if kind == "trivy" and doc.get("ArtifactType") in (None, "", "container_image"):
        return _trivy(doc)
    if kind == "rhacs":
        return _rhacs(doc)
    raise LayerError(f"{where}: layers are read from Trivy's report of an image, and from RHACS's")


def _mark(image: Image, base: Image | None) -> None:
    if base is not None:
        first = [x for x in base.layers if not x.empty]
        mine = [x for x in image.layers if not x.empty]
        if (
            not first
            or len(first) > len(mine)
            or any(not (a.digests & b.digests) for a, b in zip(first, mine, strict=False))
        ):
            image.gaps.append(f"{base.name} is not the base of this image: its layers are not the first ones here")
        else:
            end = mine[len(first) - 1].line
            same = [x.instruction for x in base.layers] == [x.instruction for x in image.layers[: len(base.layers)]]
            end = max(end, len(base.layers)) if same else end  # The settings after its last layer are its own too
            image.how, image.base = "known", base.name
            for x in image.layers:
                x.of = BASE if x.line <= end else YOURS
            return
    end = _guess(image.layers)
    if end:
        image.how = "guessed"
        for x in image.layers:
            x.of = BASE if x.line <= end else YOURS
    else:
        image.how = "unknown"


def _counts(holes: Iterable[Mapping[str, Any]]) -> dict[str, int]:
    out = dict.fromkeys(_ORDER, 0)
    for h in holes:
        out[str(h["severity"])] += 1
    return out


def _next(layer: Layer, image: Image) -> str:
    """What whoever owns the image does about this layer."""
    fixable = sum(1 for h in layer.holes.values() if h["fixedBy"])
    if layer.line == 0:
        return "Ask the scanner for layers: this report does not place these" if layer.holes or layer.secrets else ""
    if layer.secrets:
        return "Replace the secret where it is used, then build without it. A later step does not remove it"
    if not layer.holes:
        return ""
    if not fixable:
        return "Nothing to do yet: no fixed version is out"
    many = f"{fixable} of {len(layer.holes)}"
    if layer.of == BASE:
        return f"Take a newer base image: {many} have a fixed version"
    if layer.of == YOURS:
        return f"Change this step: {many} have a fixed version"
    return f"{many} have a fixed version. Give the base image's report with --base to see whose step this is"


def report(image: Image, base: Image | None = None) -> Obj:
    _mark(image, base)
    rows: list[Obj] = []
    for x in [*image.layers, image.nowhere]:
        if x.line == 0 and not (x.holes or x.secrets):
            continue
        holes = sorted(x.holes.values(), key=lambda h: (_ORDER.index(h["severity"]), h["cve"], h["package"]))
        rows.append(
            {
                "step": x.line or None,
                "instruction": x.instruction,
                "of": x.of,
                "empty": x.empty,
                "size": x.size,
                "packages": len(x.packages),
                "vulnerabilities": len(holes),
                "bySeverity": _counts(holes),
                "fixable": sum(1 for h in holes if h["fixedBy"]),
                "secrets": x.secrets,
                "next": _next(x, image),
                "findings": holes,
            }
        )
    total: dict[str, Any] = {
        k: sum(r["vulnerabilities"] for r in rows if r["of"] == k and r["step"]) for k in (BASE, YOURS)
    }
    total["unplaced"] = len(image.nowhere.holes)
    total["ownerUnknown"] = sum(r["vulnerabilities"] for r in rows if r["of"] == UNKNOWN and r["step"])
    gaps = list(image.gaps)
    if image.nowhere.holes or image.nowhere.secrets:
        gaps.append(
            f"{len(image.nowhere.holes)} vulnerabilities and {len(image.nowhere.secrets)} secrets are at no layer that "
            "the report names"
        )
    if image.how == "unknown":
        gaps.append("where the base image ends is not known: give its report with --base")
    return {
        "command": "vuln layers",
        "image": image.name,
        "baseImage": image.base or None,
        "baseEnds": image.how,
        "summary": {
            "layers": sum(not x.empty for x in image.layers),
            "vulnerabilities": sum(r["vulnerabilities"] for r in rows),
            "fixable": sum(r["fixable"] for r in rows),
            "secrets": sum(len(r["secrets"]) for r in rows),
            "bySeverity": _counts(h for r in rows for h in r["findings"]),
            **total,
        },
        "layers": rows,
        "notDetermined": gaps,
        "limits": [
            "a package that a later layer removes is not in a scan, and its files are still in the image",
            *(
                ["the end of the base image is a guess, from the last CMD before the image's own first layer"]
                if image.how == "guessed"
                else []
            ),
        ],
    }


#: Gaps that leave the holes and their layers as they are.
_MILD = ("the report has no result for secrets", "RHACS does not look for secrets")


def exit_code(r: Obj) -> int:
    s = r["summary"]
    if s["vulnerabilities"] or s["secrets"]:
        return 1
    return 5 if any(not g.startswith(_MILD) for g in r["notDetermined"]) or not s["layers"] else 0


_WHOSE = {BASE: "base image", YOURS: "yours", UNKNOWN: "not known whose"}


def text(r: Obj, most: int = 5) -> str:
    s = r["summary"]
    by = ", ".join(f"{n} {k}" for k, n in s["bySeverity"].items() if n) or "none"
    out = [
        r["image"],
        f"{s['vulnerabilities']} vulnerabilities ({by}), {s['fixable']} with a fixed version, {s['secrets']} secrets",
        f"from the base image: {s[BASE]}; from your steps: {s[YOURS]}; not known whose: "
        f"{s['ownerUnknown'] + s['unplaced']}",
    ]
    for x in r["layers"]:
        if not (x["vulnerabilities"] or x["secrets"]):
            continue
        head = f"step {x['step']}" if x["step"] else "no layer"
        out.append(f"{head} ({_WHOSE[x['of']]}): {x['instruction'][:140]}")
        by = ", ".join(f"{n} {k}" for k, n in x["bySeverity"].items() if n)
        if by:
            out.append(f"    {by}; {x['packages']} packages")
        for h in x["findings"][:most]:
            fix = f", fixed by {h['fixedBy']}" if h["fixedBy"] else ", no fixed version"
            out.append(f"    {h['severity']} {h['cve']} {h['package']} {h['installed']}{fix}")
        if x["vulnerabilities"] > most:
            out.append(f"    and {x['vulnerabilities'] - most} more")
        out += [f"    secret: {z['rule']} ({z['severity']}) in {z['where']}" for z in x["secrets"][:most]]
        if x["next"]:
            out.append(f"    next: {x['next']}")
    out += [f"not determined: {x}" for x in r["notDetermined"]]
    out += [f"note: {x}" for x in r["limits"]]
    return "\n".join(("    " if x.startswith("    ") else "") + sanitize.one_line(x) for x in out)
