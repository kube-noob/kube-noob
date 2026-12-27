"""What is in the folder of a project, for `kube-noob start` (G688): the manifests and Containerfiles that the gate can
judge, and everything else that says what is deployed and that it cannot, each with the reason.

It is bounded by counts and not by time, so the same folder gives the same answer.
"""

from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

import yaml

from kube_noob import gate, limits, sanitize
from kube_noob.errors import ManifestError
from kube_noob.yamlio import continuation, expanded_nodes, is_empty_list, load_documents

#: Folders that hold other people's code, a tool's cache or the history of the repository. They are not entered, and
#: the answer names the ones that were there.
LEFT_OUT = frozenset(
    (".git", ".hg", ".svn", ".idea", ".vscode", ".venv", "venv", ".tox", ".nox", ".terraform", ".terragrunt-cache")
    + (".cache", ".mypy_cache", ".ruff_cache", ".pytest_cache", "__pycache__", "site-packages")
    + ("node_modules", "vendor")
)
#: Folders whose manifests are often wrong on purpose or never deployed: what is found there is shown last.
FOR_SHOW = frozenset(
    ("test", "tests", "testdata", "fixture", "fixtures", "e2e", "docs")
    + ("example", "examples", "sample", "samples", "demo", "demos")
)
#: What `start` proposes to write with `fix`. A copy of another file is not read as one more manifest.
FIXED = "kube-noob-fixed-"
MAX_DIRECTORIES = 5_000
MAX_MANIFESTS = 500
MAX_OBJECTS = 900  # the audit refuses more than 1,000 documents
MAX_BYTES = 4_000_000  # of one file
MAX_TEXT = 1_000_000  # of all that is read as YAML: about half a minute
MAX_NODES = 400_000  # with what an alias stands for counted each time, as the audit counts them
MAX_ALIASED = 50_000  # of one file that has aliases
#: API groups that only OpenShift serves, of objects that a team writes for itself.
OPENSHIFT = tuple(f"{g}.openshift.io/" for g in ("route", "apps", "build", "image", "project", "security", "template"))
#: Objects that have something deployed which is written elsewhere: a chart, a repository.
DEPLOYS = {
    ("helm.toolkit.fluxcd.io", "HelmRelease"),
    ("kustomize.toolkit.fluxcd.io", "Kustomization"),
    ("argoproj.io", "Application"),
    ("argoproj.io", "ApplicationSet"),
    ("helm.cattle.io", "HelmChart"),
    ("fleet.cattle.io", "GitRepo"),
}
_HELMFILE = re.compile(r"(^|/)(helmfile[^/]*|helmfile\.d/[^/]+)\.ya?ml(\.gotmpl)?$")
_RELEASES = re.compile(r"^(releases|helmfiles|bases)\s*:", re.MULTILINE)
_BUILD_FILE = re.compile(r"(^|[-_.])(dockerfile|containerfile)([-_.]|$)", re.IGNORECASE)
_TEMPLATE = frozenset({".j2", ".jinja", ".jinja2", ".tmpl", ".tpl", ".gotmpl", ".erb", ".in", ".template"})
_NOT_A_BUILD = frozenset(
    (".dockerignore", ".containerignore", ".md", ".txt", ".go", ".py", ".js", ".ts", ".rb", ".rs", ".java", ".sh")
    + (".toml", ".lock", ".lua", ".vim", ".html", ".css", ".png", ".svg", ".swp", ".swo")
)


class Unread(NamedTuple):
    path: str
    why: str
    #: How to have it looked at, with one `{}` for the path; None when a person has to repair or decide something.
    how: str | None = None


GATE = "kube-noob gate{flags} -f {}"


class Found:
    def __init__(self) -> None:
        self.sources: list[gate.Source] = []
        self.containerfiles: list[tuple[str, str]] = []
        self.charts: set[Path] = set()
        self.kustomizations: dict[Path, set[Path]] = {}
        self.patches: set[Path] = set()
        self.patches_here: list[str] = []
        #: What the gate would say something else about: links to a folder, the second name of a file, an empty list.
        self.apart: list[str] = []
        self.unread: list[Unread] = []
        self.left_out: list[str] = []
        self.stopped: str | None = None
        self.openshift: str | None = None
        #: The files each object is in, one entry for each time.
        self.objects: dict[str, list[str]] = {}
        self.size = 0
        self.count = 0
        self.nodes = 0

    def stop(self, why: str) -> None:
        self.stopped = self.stopped or why


def uri_of(path: Path) -> str:
    """The path as it is typed from here, with the name on disk and not the one that a link points at."""
    return os.path.relpath(path)


def for_show(uri: str, root: str) -> bool:
    inside = os.path.relpath(uri, root)
    return bool(FOR_SHOW & {p.lower() for p in PurePosixPath(inside).parts[:-1]})


def _both_keys(text: str) -> bool:
    folded = text.replace("-", "").replace("_", "").lower()
    return "apiversion" in folded and "kind" in folded


def _maybe_manifest(text: str) -> bool:
    """Whether it is worth parsing: both keys are there in some spelling, or an escape could spell them."""
    return "\\" in text or _both_keys(text)


def _role(name: str) -> str | None:
    """What a file is by its name: read, a manifest in another dress, a build file, or nothing to do with this."""
    path = PurePosixPath(name)
    suffix = path.suffix.lower()
    if name in gate.KUSTOMIZATION_NAMES:
        return "kustomization"
    if suffix in gate.MANIFEST_SUFFIXES:
        return "manifest"
    if {s.lower() for s in path.suffixes[:-1]} & gate.MANIFEST_SUFFIXES or suffix in (".jsonnet", ".libsonnet"):
        return "template"
    if _BUILD_FILE.search(name) and suffix not in _NOT_A_BUILD:
        return "build"
    return "template" if suffix in _TEMPLATE else None


def _documents(text: str) -> list[dict[str, Any]]:
    try:
        return [d for d in sanitize.safe_load_all_bounded(text) if isinstance(d, dict)]
    except (sanitize.YamlTooDeep, yaml.YAMLError, RecursionError):
        return []


def _kustomization(folder: Path, text: str) -> tuple[set[Path], set[Path]]:
    """The folders it builds on, which are rendered with it, and its own patches, which are no objects. A file of
    another folder, or one that is also a resource, is an object whatever a patch says."""
    builds: set[Path] = set()
    patches: set[Path] = set()

    def add(to: set[Path], entry: Any) -> None:
        if isinstance(entry, str) and "\n" not in entry and "\0" not in entry and "://" not in entry:
            to.add(Path(os.path.normpath(folder / entry)))

    for doc in _documents(text):
        for key in ("resources", "bases", "components"):
            for entry in doc[key] if isinstance(doc.get(key), list) else []:
                add(builds, entry)
        for key in ("patches", "patchesStrategicMerge", "patchesJson6902"):
            for entry in doc[key] if isinstance(doc.get(key), list) else []:
                add(patches, entry.get("path") if isinstance(entry, dict) else entry)
    return builds, {p for p in patches - builds if p.is_relative_to(os.path.normpath(folder))}


def _outermost(chart: Path) -> Path:
    while chart.parent.name == "charts" and (chart.parent.parent / "Chart.yaml").is_file():
        chart = chart.parent.parent
    return chart


def tops(kustomizations: dict[Path, set[Path]]) -> list[Path]:
    """The kustomizations that nothing here builds on. Of some that name each other, the first."""
    out: list[Path] = []
    left = set(kustomizations)
    while left:
        used = set().union(*(kustomizations[k] - {k} for k in left))
        for top in sorted(left - used) or [min(left)]:
            out.append(top)
            reach = [top]
            while reach:
                at = reach.pop()
                if at in left:
                    left.discard(at)
                    reach.extend(kustomizations[at])
    return sorted(out)


def look(root: Path) -> Found:
    """Everything under ``root`` that this can tell something about, and everything that it cannot."""
    found = Found()
    root = root.resolve()  # `link/..` is not the folder that its text says
    entered = 0

    def enter(folder: Path) -> bool:
        nonlocal entered
        if folder.name in LEFT_OUT:
            found.left_out.append(uri_of(folder))
            return False
        if folder.is_symlink():
            found.apart.append(uri_of(folder))
            return True  # the walk does not follow it, and says so when it leads out of here
        entered += 1
        if entered > MAX_DIRECTORIES:
            found.stop(f"there are more than {MAX_DIRECTORIES} folders here, and the rest was not entered")
            return False
        return True

    files, gaps = gate.walk(root, enter=enter)
    roles = [(role, f) for f in files if (role := _role(f.name)) is not None]
    found.charts = {_outermost(f.parent) for _, f in roles if f.name == "Chart.yaml"}
    # The kustomizations first, since they say which files are patches. Then what is deployed before what is there to
    # show: a look that has to stop has then read what matters. Of two names of a file, the one that is no link.
    seen: set[tuple[str, tuple[int, int]]] = set()

    def order(row: tuple[str, Path]) -> tuple[bool, bool, bool]:
        role, f = row
        return role != "kustomization", for_show(str(f), str(root)), f.is_symlink()

    resources: set[Path] = set()
    for role, f in sorted(roles, key=order):
        if role != "kustomization" and not resources:
            resources = set().union(*found.kustomizations.values())
            found.patches -= resources
        who = gate._identity(f)
        kind = "yaml" if f.suffix in (".yaml", ".yml") else f.suffix.lower() if role == "manifest" else role
        if who is not None and (kind, who) in seen:
            found.apart.append(uri_of(f))
            continue
        text = _text(found, f, role)
        # A name that leaves the file out, such as that of a patch, says nothing about its other names.
        if (text is None or _one(found, f, role, text, for_show(str(f), str(root)))) and who is not None:
            seen.add((kind, who))
    for entry, why in gaps:
        found.unread.append(Unread(uri_of(entry), why.removeprefix(f"{gate.NOT_OPENED_PREFIX}: ")))
    return found


def _text(found: Found, f: Path, role: str) -> str | None:
    uri = uri_of(f)
    try:
        if f.stat().st_size > MAX_BYTES:
            found.unread.append(Unread(uri, f"larger than {MAX_BYTES // 1_000_000} MB"))
            return None
        data = f.read_bytes()
    except OSError as exc:
        found.unread.append(Unread(uri, f"it cannot be opened ({exc.__class__.__name__})"))
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = "\0"
    if "\0" not in text:
        return sanitize.unmarked(text).replace("\r\n", "\n").replace("\r", "\n")
    letters = bytes(filter(None, data)).decode("latin-1")
    if role == "kustomization" or _both_keys(letters) or (role == "build" and "FROM" in letters.upper()):
        utf16 = " (PowerShell's `>` writes UTF-16, which has to be converted)" if b"\0" in data else ""
        found.unread.append(Unread(uri, f"it is not UTF-8 text{utf16}"))
    return None


def _one(found: Found, f: Path, role: str, text: str, show: bool) -> bool:
    """Whether the file was looked at. It was not under a name that says it is a part of something else."""
    uri = uri_of(f)
    if role == "build":
        if any(words and words[0].upper() == "FROM" for words in map(str.split, text.splitlines())):
            if f.suffix.lower() in _TEMPLATE:
                found.unread.append(Unread(uri, "a template of a Containerfile"))
            else:
                found.containerfiles.append((uri, text))
        elif f.name.lower() in ("dockerfile", "containerfile"):
            found.unread.append(Unread(uri, "there is no FROM in it"))
        return True
    if (chart := gate.chart_of(f)) is not None:
        found.charts.add(chart)
        return False
    if _HELMFILE.search(f"{f.parent.name}/{f.name}") and _RELEASES.search(text) and not _both_keys(text):
        how = "helmfile template -f {} | kube-noob gate{flags} -f -"
        found.unread.append(Unread(uri, "a helmfile: it has charts filled in and deployed", how))
        return True
    if role == "kustomization" and (gate.KUSTOMIZE_GROUP in text or gate.unrendered_reason(f, text) is not None):
        builds, patches = _kustomization(f.parent, text)
        found.kustomizations[Path(os.path.normpath(f.parent))] = builds
        found.patches |= patches
        return True
    if Path(os.path.normpath(f)) in found.patches:
        found.patches_here.append(uri)
        return False
    if not _maybe_manifest(text):
        return True
    if role == "template":
        if _both_keys(text):
            found.unread.append(Unread(uri, "a template or a copy of a manifest: only .yaml and .yml are read"))
    elif f.name.startswith(FIXED):
        found.unread.append(Unread(uri, "written by `kube-noob fix`: a copy of another file", GATE))
    elif f.suffix.lower() == ".json":
        _json(found, uri, text)
    else:
        _yaml(found, f, uri, text, show)
    return True


def _json(found: Found, uri: str, text: str) -> None:
    try:
        docs = sanitize.loads_all_bounded(text, sanitize.MAX_JSON_DEPTH_FILE)
    except (ValueError, RecursionError):
        if _both_keys(text):
            found.unread.append(Unread(uri, "it cannot be read as JSON"))
        return
    if any(isinstance(d, dict) and {"apiversion", "kind"} <= {str(k).lower() for k in d} for d in docs):
        found.unread.append(Unread(uri, "a manifest in JSON: a folder is read for .yaml and .yml", GATE))


def _yaml(found: Found, f: Path, uri: str, text: str, show: bool) -> None:
    size = limits.utf8_len(text)
    no_room = Unread(uri, "there is no room for it in this look: too large, or too much before it", GATE)
    # What does not fit is named, and what is smaller is still read.
    if len(found.sources) >= MAX_MANIFESTS or found.size + size > MAX_TEXT or found.nodes >= MAX_NODES:
        if _both_keys(text):
            found.unread.append(no_room)
        return
    if re.search(r"[\s,\[{]\*\S", text) and expanded_nodes(text) > MAX_ALIASED:
        found.unread.append(Unread(uri, "its aliases stand for more than one look takes", GATE))
        return
    found.size += size  # also of a file that turns out to be something else: reading it is what takes the time
    try:
        loaded = load_documents(text)
    except ManifestError as exc:
        broken = gate.unreadable_reason(text)
        if (broken and _both_keys(text)) or (not broken and gate._holds_a_manifest(f)):
            found.unread.append(Unread(uri, broken or str(exc)))
        return
    found.nodes += sum(len(d.lines) for d in loaded)
    # In a list the keys may be those of the list alone, so then the file is asked for as the gate asks for it.
    whole = any(isinstance(d.data, dict) and "apiVersion" in d.data and "kind" in d.data for d in loaded)
    if (why := None if whole else gate._classify(None, text)) is not None:
        if gate.forbids_verdict(why):
            found.unread.append(Unread(uri, why))
        return
    if f.suffix not in (".yaml", ".yml"):
        found.unread.append(Unread(uri, "a manifest: a folder is read for .yaml and .yml in small letters", GATE))
        return
    if found.count + len(loaded) > MAX_OBJECTS or found.nodes > MAX_NODES:
        found.unread.append(no_room)
        return
    if all(is_empty_list(d.data) and not continuation(d.data) for d in loaded):
        found.apart.append(uri)
        return  # read, and there is no object in it
    found.count += len(loaded)
    found.sources.append(gate.Source(uri, text))
    for d in loaded:
        found.objects.setdefault(d.ref(), []).append(uri)
        data = d.data if isinstance(d.data, dict) else {}
        version = str(data.get("apiVersion"))
        if found.openshift is None and not show and version.startswith(OPENSHIFT):
            found.openshift = uri
        if (version.partition("/")[0], str(data.get("kind"))) in DEPLOYS:
            found.unread.append(Unread(uri, f"{d.ref()} has something deployed that is written elsewhere"))


def together(found: Found, uri: str, ref: str) -> bool:
    """Whether an object is there twice in one folder, where both are applied: in one file, or in two side by side.
    A kustomization puts together what is beside it, so of two files there it is no mistake."""
    folder = os.path.dirname(uri)
    beside = [u for u in found.objects.get(ref, []) if os.path.dirname(u) == folder]
    if len(beside) != len(set(beside)):
        return True
    return len(beside) > 1 and Path(os.path.normpath(os.path.abspath(folder))) not in found.kustomizations


def cover(found: Found) -> list[str]:
    """The fewest paths for `gate -f` that make it read the manifests that were read here, and nothing else.

    A folder is one of them when the gate would find nothing in it that this left out or could not read. Below any
    other the files are named one by one."""
    unread = [u.path for u in found.unread if _role(os.path.basename(u.path)) not in ("template", "build")]
    apart = {os.path.abspath(p) for p in (*found.left_out, *unread)}
    apart -= {os.path.abspath(s.uri) for s in found.sources}  # read, and it has something else deployed
    apart |= {os.path.abspath(p) for p in found.apart}
    apart |= {str(p) for p in (*found.charts, *found.kustomizations, *found.patches)}
    # The same object in two folders: `gate` on the folder above both calls it a duplicate.
    for files in found.objects.values():
        if len(folders := sorted({os.path.dirname(os.path.abspath(f)) for f in files})) > 1:
            apart.add(os.path.join(os.path.commonpath(folders), "\0"))
    files = sorted(os.path.abspath(s.uri) for s in found.sources)
    if not files:
        return []

    def of(folder: str, inside: list[str]) -> list[str]:
        under = folder.rstrip("/") + "/"
        hidden = any(part.startswith(".") for f in inside for part in f[len(under) :].split("/"))
        if not hidden and not any(a == folder or a.startswith(under) for a in apart):
            return [folder]
        out: list[str] = []
        below: dict[str, list[str]] = {}
        for f in inside:
            head, more, _ = f[len(under) :].partition("/")
            if more:
                below.setdefault(under + head, []).append(f)
            else:
                out.append(f)
        for sub, some in sorted(below.items()):
            out += of(sub, some)
        return out

    top = os.path.commonpath([os.path.dirname(f) for f in files])
    return [os.path.relpath(p) for p in of(top, files)]
