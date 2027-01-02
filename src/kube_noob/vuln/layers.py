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
NOTHING = "it is not known whether any package was looked at"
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
    #: (id, package, installed, where in the image) -> the hole
    holes: dict[tuple[str, str, str, str], Obj] = field(default_factory=dict)
    secrets: list[Obj] = field(default_factory=list)


def _s(v: Any, n: int = 300) -> str:
    return reports._s(v, n)


def _dict(v: Any) -> Obj:
    return v if isinstance(v, dict) else {}


def _dicts(v: Any) -> list[Obj]:
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


#: `|2 A=b C=d e /bin/sh -c make`: build arguments with their values, which are not told apart by spaces.
_RUN_ARGS = re.compile(r"^(?:RUN )?\|\d+ ")
_RUN = re.compile(r"/(?:[\w.-]+/)*(?:ba|da|a|z)?sh (?:-\w+ )*-\w*c ")


def instruction(text: str) -> tuple[str, bool]:
    """An instruction as a Containerfile has it, without what a secret in it holds, and whether there was one."""
    said = text.strip()
    if m := _RUN_ARGS.match(said):
        shell = _RUN.search(said, m.end())
        said = f"RUN {said[shell.end() :]}" if shell else "RUN (build arguments, withheld)"
    elif said.startswith("/bin/sh -c #(nop)"):
        said = said.removeprefix("/bin/sh -c #(nop)")
    else:
        said = re.sub(r"^(?:RUN )?/bin/sh -c ", "RUN ", said)
    said = re.sub(r"\s*# buildkit$", "", said).strip()
    found = bool(shapes.scan_text(text[:20_000], "", limit=1))
    lines = said.splitlines() or [""]
    said = lines[0] + (" (and more lines)" if len(lines) > 1 else "")  # What a here-document holds is a file's content
    said = said[:4000]
    for form in _GIVEN:
        said, n = form.subn(r"\1****", said)
        found = found or n > 0
    said = _ASSIGNED.sub(r"\1****", said)
    if shapes.scan_text(said, "", limit=1):  # Something that is told by its own shape
        said = f"{said.split(' ')[0]} (withheld: it holds a secret)"
    return sanitize.one_line(said)[:400], found


#: Flags of one letter that are a password, for the programs where they are
_SHORT = {
    "-p": ("mysql", "mysqldump", "mysqladmin", "mariadb", "mariadb-dump", "sshpass", "mongo", "mongosh", "mongodump",
           "mongorestore", "useradd", "usermod"),
    "-P": ("unzip", "zip", "sqlcmd", "bcp"), "-w": ("ldapsearch", "ldapadd", "ldapmodify", "ldapwhoami"),
    "-a": ("redis-cli",), "-u": ("curl",), "-U": ("curl",),
}  # fmt: skip
#: Programs whose -p is a password when they log in, and a port or a platform else
_LOGS_IN = frozenset({"docker", "podman", "helm", "oc", "az", "skopeo", "buildah", "crane", "regctl", "nerdctl"})
_WORD = re.compile(r"(?:\"[^\"]*\"|'[^']*'|[^\s\"']|[\"'])+")
_JSON = re.compile(r"(\\?\"([\w.-]{1,64})\\?\"\s{0,3}:\s{0,3}\\?\")([^\"\\]*)")
_USER_AT = re.compile(r"(://[^/\s:@]{0,200}:)[^/\s@]+(?=@)")
_SPLIT = re.compile(r"[._-]+|(?<=[a-z])(?=[A-Z])")
_SECRET = frozenset({"password", "passwd", "passphrase", "pass", "pwd", "pw", "secret", "secrets", "token", "apikey",
                     "credential", "credentials", "storepass", "keypass", "passin", "passout", "authorization",
                     "accesskey", "privatekey"})  # fmt: skip
#: A name that ends like this is about where the secret is, or how it has to be
_ABOUT = frozenset({"file", "path", "dir", "stdin", "env", "name", "url", "uri", "config", "ttl", "length", "policy",
                    "ref", "id", "type", "expiry", "duration", "mount"})  # fmt: skip


def _sounds_secret(name: str) -> bool:
    parts = [x.lower() for x in _SPLIT.split(name[-120:]) if x]
    if not parts or parts[-1] in _ABOUT:
        return False
    joined = "".join(parts)
    return bool(_SECRET & set(parts)) or any(
        x in joined for x in ("password", "passwd", "secret", "apikey", "accesskey", "privatekey")) or parts[
        -1].endswith("pass")  # fmt: skip


def masked(command: str, depth: int = 0) -> str:
    """A command and its arguments on one line, without the credentials that were given to it.

    What it does not know it shows, so this is a help and no promise."""
    text = sanitize.one_line(command)[:2000]
    text = _JSON.sub(lambda m: m.group(1) + ("****" if _sounds_secret(m.group(2)) else m.group(3)), text)
    text = _USER_AT.sub(r"\1****", text)
    piped = "chpasswd" in text
    out: list[str] = []
    tool, login, hide = "", False, 0
    for word in _WORD.findall(text):
        bare = word.strip("\"'")
        if hide < 0:  # A user and a password
            out.append(f"{bare.partition(':')[0]}:****" if ":" in bare else word)
            hide = 0
            continue
        if hide:
            hide -= 1
            if not (bare.startswith("-") and len(bare) > 1):
                out.append("****")
                hide += bare.lower() in ("bearer", "basic", "token")
                continue
            hide = 0
        if word in ("&&", "||", "|", ";", "&"):
            tool, login = "", False
        elif " " in bare and depth < 3 and not _header(bare):
            out.append(word.replace(bare, masked(bare, depth + 1)) if bare in word else word)
            continue
        base = bare.rpartition("/")[2]
        if not bare.startswith("-") and (base in _LOGS_IN or any(base in x for x in _SHORT.values())):
            tool = tool or base
        login = login or bare == "login"
        said, more = _shown(word, bare, tool, login)
        if piped and ":" in bare and "/" not in bare:
            said = f"{bare.partition(':')[0]}:****"
        out.append(said)
        hide = more
    if out and "htpasswd" in text and re.search(r"(?:^|\s)-\w{0,6}b", text):
        out[-1] = "****"
    text = " ".join(out)
    if shapes.scan_text(text.replace("****", ""), "", limit=1):
        return f"{out[0]} (arguments withheld: they hold a secret)"
    return text


def _header(text: str) -> bool:
    return _sounds_secret(text.partition(":")[0]) and ":" in text and " " not in text.partition(":")[0]


def _shown(word: str, bare: str, tool: str, login: bool) -> tuple[str, int]:
    """A word as it is shown, and how many after it are hidden."""
    if _header(bare):  # X-Api-Key: and its value, in one word or in the next
        return f"{bare.partition(':')[0]}: ****" if bare.partition(":")[2].strip() else word, int(bare.endswith(":"))
    name, equal, value = bare.partition("=")
    if equal and _sounds_secret(name.lstrip("-")):
        return (f"{name}=****" if value else word), 0
    if bare.startswith("-"):
        flag = name.lstrip("-")
        if bare.startswith("--") and flag in ("user", "proxy-user"):
            return (f"{name}={value.partition(':')[0]}:****" if ":" in value else word), 0 if equal else -1
        if not equal and len(flag) > 1 and _sounds_secret(flag):
            return word, 1
        short = bare[:2]
        if tool in _SHORT.get(short, ()) or (short == "-p" and tool in _LOGS_IN and login):
            rest = bare[2:]
            if tool == "curl":
                return (f"{short}{rest.partition(':')[0]}:****" if ":" in rest else word), -1 if not rest else 0
            return (f"{short}****", 0) if rest else (word, 1)
    if bare.startswith("pass:"):
        return "pass:****", 0
    return word, 0


#: What follows a name that sounds like a credential, up to the next space.
_ASSIGNED = re.compile(
    r"(?i)([\w.-]{0,64}(?:passw|passwd|pwd|secret|token|api_?key|credential|private_?key|access_?key|auth)"
    r"[\w.-]{0,64}\s?[=:]\s?)"
    r"(\"[^\"]*\"|'[^']*'|\S+)"
)
#: Credentials that are told by how they are given: a header, a user of a URL or of curl, a line of a .netrc.
_GIVEN = (
    re.compile(r"(?i)(authorization:\s*(?:\w+\s+)?)(?!\*)[^\s\"']+"),
    re.compile(r"(://[^/\s:@]*:)(?!\*)[^/\s@]+(?=@)"),
    re.compile(r"((?:^|\s)(?:-u|--user)[ =]?[\"']?[^\s:\"'$]+:)(?!\*)[^\s\"']+"),
    re.compile(r"(?i)(\bpassword\s+)(?![*$])[^\s\"']+"),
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
    #: The history and the layers are not as many as each other, so no owner is told from them
    uneven: bool = False
    #: (package, version) -> where it lies, for those of which the report says it
    files: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    #: The kinds of packages that the report has results for: os-pkgs, lang-pkgs. None where it does not say
    classes: set[str] | None = None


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


def _hole(cve: str, name: str, version: str, sev: str, fixes: Iterable[str], kev: bool = False, path: str = "") -> Obj:
    return {
        "cve": cve,
        "package": name,
        "installed": version,
        "severity": sev,
        "fixedBy": ", ".join(fixes) or None,
        "knownExploited": kev,
        "path": path or None,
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
    image.classes = {_s(res.get("Class"), 40) for res in _dicts(doc.get("Results")) if res.get("Packages")}
    for res in _dicts(doc.get("Results")):
        target = _s(res.get("Target"), 200)
        for p in _dicts(res.get("Packages")):
            key = (_s(p.get("Name"), 200), _s(p.get("Version"), 100))
            _put(image, _dict(p.get("Layer"))).packages.add(key)
            if path := _s(p.get("FilePath"), 300):
                image.files.setdefault(key, []).append(path)
        for v in _dicts(res.get("Vulnerabilities")):
            cve, name, version = (_s(v.get(k), 200) for k in ("VulnerabilityID", "PkgName", "InstalledVersion"))
            fixes = [x.strip() for x in _s(v.get("FixedVersion"), 300).split(",") if x.strip()]
            at = _put(image, _dict(v.get("Layer")))
            at.packages.add((name, version))
            path = _s(v.get("PkgPath"), 300) or (target if res.get("Class") == "lang-pkgs" else "")
            at.holes[cve, name, version, path] = _hole(
                cve, name, version, reports.severity(v.get("Severity")), fixes, path=path
            )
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
    looked = isinstance(doc.get("Results"), list) and not any(
        res.get("Vulnerabilities") is not None and not isinstance(res["Vulnerabilities"], list)
        for res in _dicts(doc.get("Results"))
    )
    if not looked:
        gaps.append("the results of the report cannot be read")
    elif not any(x.packages for x in [*layers, image.nowhere]):
        gaps.append(f"{NOTHING}: the report names none (--list-all-pkgs), so no vulnerability is not a clean image")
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
            path = _s(c.get("location"), 300)
            at.holes[cve, held, version, path] = _hole(
                cve,
                held,
                version,
                reports.severity(v.get("severity")),
                [fix] if fix else [],
                v.get("cisaKev") is True,
                path,
            )
    if not any(x.packages for x in [*layers, image.nowhere]):
        gaps.append(f"{NOTHING}: RHACS lists none of this image")
    if notes := [_s(n, 40) for n in scan.get("notes") or []]:
        gaps.append(f"RHACS says of its scan: {', '.join(notes[:6])}")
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
    end = 0 if image.uneven else _guess(image.layers)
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
        sure = "" if image.how == "known" else ". That this is the base image is a guess: --base settles it"
        return f"Take a newer base image: {many} have a fixed version{sure}"
    if layer.of == YOURS:
        return f"Change this step: {many} have a fixed version"
    return f"{many} have a fixed version. Give the base image's report with --base to see whose step this is"


def report(image: Image, base: Image | None = None) -> Obj:
    image.uneven = any("not as many as each other" in g for g in image.gaps)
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
        "looked": not any(NOTHING in g or "cannot be read" in g for g in image.gaps),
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
