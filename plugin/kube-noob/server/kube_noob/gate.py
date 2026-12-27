"""The CI gate before deploy (requirements R4.3): one command over manifests, rendered charts and Containerfiles.

``kube-noob gate`` runs the audit rules (with an exception list when given), says for every finding whether the
generated admission policy would refuse it in enforce mode, lists open reported issues in the target OpenShift
release that mention a kind the manifests deploy, audits Containerfiles, and fails at ``--fail-on``. It writes SARIF
2.1.0 (GitHub code scanning), a Markdown summary (``$GITHUB_STEP_SUMMARY``, merge request notes) and GitLab's code
quality JSON. Findings in a rendered Helm chart point at the template file (``# Source:`` comments) when
``--chart-path`` names the chart in the repository.

Everything is offline: no cluster, no network, no model. Vulnerability checks need scanner input and are listed as
not run until the scanner reader (requirements R5.1) is built.
"""

from __future__ import annotations

import hashlib
import os
import re
import shlex
from collections.abc import Callable
from dataclasses import dataclass
from dataclasses import replace as _replace
from pathlib import Path
from typing import Any

import yaml

from kube_noob import __version__, limits, sanitize
from kube_noob.audit.controls import coverage_line, grouped_reasons
from kube_noob.audit.model import (
    SKIP_UNREADABLE,
    Report,
    Severity,
    blocked_manifests,
    incomplete_reason,
    open_not_audited,
    open_unread,
    unread_rows,
)
from kube_noob.yamlio import is_list_kind, json_document, load_documents

MAX_FILES = 2_000
#: Bytes of manifest text in all the files of one run: the command line's limit (`kube_noob.limits`).
MAX_TOTAL = limits.MAX_LOCAL_BYTES
SEVERITIES = ("info", "low", "medium", "high", "critical")
#: GitHub displays "10 warning annotations, 10 error annotations, and 10 notice annotations per step" and
#: "50 annotations per job" (actions/toolkit, docs/problem-matchers.md, retrieved 2026-11-05). The eleventh
#: of a kind is dropped without a word, so the tenth is spent saying how many are not shown.
MAX_ANNOTATIONS_PER_TYPE = 10
_SOURCE = re.compile(r"^# Source: ([\w.-]{1,200})/(.{1,400})$")
_KIND = re.compile(r"^kind:\s{0,5}([A-Z][A-Za-z0-9]{1,62})\s*$", re.M)
# Kinds whose names are distinctive enough to search release notes for (Route, Service or Pod are everyday words).
_DISTINCT_KIND = re.compile(r"^[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+\Z")
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/kube-noob/kube-noob"


class GateError(ValueError):
    """Nothing to check, too much input, or a file that cannot be read."""


class Unrendered(GateError):
    """Everything given was a template for manifests -- a Helm chart, a kustomization -- and nothing rendered it.

    Its own class because its exit code is not `GateError`'s: "nothing to check" is a usage error (2), and a chart
    is something to check that was not read (5). `gate -f chart/` said the first about the second (G445)."""


@dataclass
class Source:
    uri: str
    text: str
    chart: str | None = None  # the chart directory this was rendered from (findings point at its templates)
    skip: str | None = None  # why the file is not audited (not a manifest, a Helm template)
    unreadable: str | None = None  # why the file could not be read at all (bytes YAML refuses, a parse error)
    start: int = 0  # first line of this file in the combined input (1-based)
    lines: int = 0


#: The keys every Kubernetes document must carry, spelled the way the API server spells them.
REQUIRED_KEYS = ("apiVersion", "kind")
#: What a reason for a key spelled differently from one of those starts with. One string, so the report, the exit
#: code, the renderers and `verify` all read the same marker rather than keeping a second list of files (class 9).
NEAR_MISS_PREFIX = "a Kubernetes manifest whose key "

#: A candidate manifest the walk did not open. The sentence names the rule that excluded it and what to
#: pass instead, because the fix is the caller's: name the file, or point `-f` at the directory that holds it.
NOT_OPENED_PREFIX = "not opened by the directory walk"
OUT_OF_REACH = f"{NOT_OPENED_PREFIX}: it cannot be looked at"
#: Every reason `_classify` gives for not auditing a YAML file found in a directory walk, and whether that reason
#: forbids a verdict. A reason that forbids one makes the gate fail, report `incomplete`, and exit 5: the walk
#: declined to read the file, which is neither a policy violation (1) nor a clean result (0). A reason that does
#: not is a file that was read and understood and holds no Kubernetes object -- a workflow, a values file -- and
#: saying so must stay silent, or every repository scanned with `gate -f .` turns red (G325).
#: `tests/test_near_miss_manifest.py::test_every_skip_reason_decides_whether_it_forbids_a_verdict` fails when a
#: reason reaches `_classify` without an entry here.
#: A template inside a Helm chart nobody rendered in this run. It was `("a Helm template:", False)`: classed with a
#: CI workflow, as a file that was read and understood and holds no object. It is the opposite -- every workload the
#: chart deploys, unread -- and a directory holding a hardened Deployment beside a chart whose template is
#: `privileged: true` printed "gate passed" at exit 0 with the template under "Skipped" (G445).
UNRENDERED_HELM = "an unrendered Helm template"
#: The same template when `--chart` rendered its chart in this run: listed, and withholding nothing.
RENDERED_HELM = "a Helm template, audited as rendered"
#: A kustomization file: the objects beside it are rewritten when it is rendered, so they are not what is deployed
#: (G446).
UNRENDERED_KUSTOMIZE = "an unrendered Kustomization"
#: The three names kustomize looks for, in the order it looks (api/konfig/general.go RecognizedKustomizationFileNames).
KUSTOMIZATION_NAMES = ("kustomization.yaml", "kustomization.yml", "Kustomization")


def loads_as_manifest(f: Path) -> bool:
    """Whether a directory given with -f has ``f`` read as manifests (`cli._dir_yaml`): what `--evidence` may skip as
    a file the command already read as something else (G506 rt17 H2)."""
    return f.suffix in {".yaml", ".yml"} or f.name in KUSTOMIZATION_NAMES


KUSTOMIZE_GROUP = "kustomize.config.k8s.io"
SKIP_REASONS: tuple[tuple[str, bool], ...] = (
    (UNRENDERED_HELM, True),
    (RENDERED_HELM, False),
    (UNRENDERED_KUSTOMIZE, True),
    ("not a Kubernetes manifest", False),
    (NEAR_MISS_PREFIX, True),
    # Raised by the bounded loader, returned by `_classify`: the file was not read at all, so it cannot be the
    # ground of a verdict either. It keeps `skipped`'s exit code rather than `unreadable`'s only because the two
    # answers must stay distinct (`unreadable_reason`'s docstring); both are incomplete evidence.
    ("YAML nested too deeply", True),
    # A file the directory walk declined to OPEN, as opposed to one it opened and found was not a manifest. The
    # walk keeps `.yaml` and `.yml` and does not enter dot-directories, and until G332 a file outside that was not
    # recorded anywhere: `gate -f k8s/` on a directory holding `pod.json` (privileged, hostPID) and
    # `.hidden/pod.yaml` answered `passed: true` with `skipped: []`, while `audit -f k8s/` on the same directory
    # reported eleven findings. Which extensions the walk should read is a separate question and is still open;
    # stating a verdict about files nobody opened is wrong under every answer to it.
    (NOT_OPENED_PREFIX, True),
)


def forbids_verdict(why: str | None) -> bool:
    """Whether a file skipped for this reason makes the gate incomplete rather than clean."""
    if not why:
        return False
    return any(why.startswith(prefix) for prefix, forbids in SKIP_REASONS if forbids)


def _fold(key: str) -> str:
    """A key reduced to what a case-, whitespace- or separator-only typo leaves unchanged."""
    return key.strip().replace("-", "").replace("_", "").lower()


def _near_miss_reason(docs: list[Any]) -> str | None:
    """A required key spelled differently from the way the API server spells it, or None.

    Deliberately narrow, and narrower than "a required key is missing": the document must be a mapping that lacks
    the key EXACTLY, carries a spelling that folds onto it, and carries both required keys when folded that way.
    A kustomization, a Helm values file or a CRD fragment with a `kind` and no `apiVersion` at all is therefore
    not a near miss -- it is a file that is no manifest, which is the answer it already gets.
    """
    for d in docs:
        if not isinstance(d, dict):
            continue
        keys = [k for k in d if isinstance(k, str)]
        folded = {_fold(k): k for k in reversed(keys)}  # the first spelling wins, so the reason is deterministic
        if not all(_fold(r) in folded for r in REQUIRED_KEYS):
            continue
        for required in REQUIRED_KEYS:
            if required in d:
                continue
            written = folded[_fold(required)]
            return (
                f"{NEAR_MISS_PREFIX}`{written}` is spelled differently from `{required}`: Kubernetes keys are "
                "case-sensitive, so the API server would reject this document too"
            )
    return None


def _identity(path: Path) -> tuple[int, int] | None:
    """`(st_dev, st_ino)` for a file, following symlinks: what makes two names the same file.

    Used so the walk cannot report a file it already read under a different name. A ConfigMap volume mount is the
    case that matters -- `key` is a symlink to `..data/key`, and `..data` is itself a symlink to a timestamped
    directory -- and the walk reads the first while the dot-directory rule declines the second.
    """
    try:
        st = path.stat()
    except OSError:  # pragma: no cover - a dangling symlink is not a file this walk read
        return None
    return (st.st_dev, st.st_ino)


def _holds_a_manifest(path: Path) -> bool:
    """Whether a file the walk declined to open demonstrably holds a Kubernetes manifest.

    The question this answers is whether a pass over the directory would be a false statement, and that turns on
    whether there was a manifest nobody read -- not on the file's name. So the file is opened and looked at.

    A file that does not parse is not treated as a manifest. The walk never claimed to read it, `kubectl apply -f`
    would not succeed on it either, and the alternative is a gate held incomplete by every unparseable `.json` in
    a dot-directory. A file that does parse and carries `apiVersion` and `kind` is a manifest whatever it is
    called, and a pass stated over the directory holding it is wrong.
    """
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    try:
        docs = [d for d in sanitize.safe_load_all_bounded(text) if d is not None]
    except (sanitize.YamlTooDeep, yaml.YAMLError, RecursionError) as exc:
        # A value may only not be what it looks like: `reviewed: 2024-13-45` is a date to PyYAML and a text to kubectl,
        # which applies the file. It also applies the documents before one that is broken. The keys are asked for as
        # Go's JSON takes them, in any case.
        if isinstance(exc, yaml.YAMLError) and any(
            {"apiversion", "kind"} <= {k.lower() for k in keys} for keys in sanitize.yaml_keys(text)
        ):
            return True
        # Not YAML is not the same as not a manifest. JSON indented with tabs is valid JSON that YAML refuses (a
        # tab cannot start a YAML token), and a stream of objects written one after another (`}{`) is what
        # `kubectl get -o json` piped through a filter and several generators emit; `kubectl apply -f` sends both.
        # Asking the YAML parser alone made each of them "a file that does not parse", so a privileged Pod in
        # `pod.json` beside a clean `ok.yaml` gated `passed`, exit 0, with `skipped: []` (G352).
        docs = _json_stream(text)
    return any(isinstance(d, dict) and "apiVersion" in d and "kind" in d for d in docs)


def _json_stream(text: str) -> list[Any]:
    """Every JSON value in a text that is one value or several written one after another; `[]` when it is not JSON.

    Only ever asked about a file YAML could not read. Nothing here audits the file: the answer decides whether a
    pass over the directory would be a statement about a manifest nobody opened.
    """
    try:
        return sanitize.loads_all_bounded(text, sanitize.MAX_JSON_DEPTH_FILE)
    except (ValueError, RecursionError):
        return []


#: The suffixes a manifest is written under: what `not_opened_reason` opens to look, and what makes a link that
#: points at nothing worth naming.
MANIFEST_SUFFIXES = frozenset({".yaml", ".yml", ".json"})


def _resolves_inside(link: Path, real_root: Path) -> bool:
    try:
        return link.resolve(strict=True).is_relative_to(real_root)
    except (OSError, RuntimeError):  # dangling, or a loop of links: it resolves to nothing, so not inside
        return False


def _unresolved_uri(path: Path) -> str:
    """`_uri` for a link: its own name under its real parent, never the name of what it points at."""
    return _uri(path.parent) + "/" + path.name if _uri(path.parent) != "." else path.name


def _out_of_reach(entry: Path) -> str | None:
    """Why nobody can say what an entry is: its folder may be listed and not entered, or it is gone by now. A link
    that points at nothing is not one of these."""
    try:
        entry.lstat()
        entry.stat()
    except PermissionError as exc:
        return exc.__class__.__name__
    except OSError as exc:
        return None if entry.is_symlink() else exc.__class__.__name__
    return None


def walk(
    root: Path,
    also: tuple[Path, ...] = (),
    *,
    any_dangling: bool = False,
    enter: Callable[[Path], bool] | None = None,
) -> tuple[list[Path], list[tuple[Path, str]]]:
    """Every file under ``root`` in sorted order, and every entry the walk could not go into, with the reason.

    The ONE directory walk for commands that state an answer over a directory: the gate's (`collect`), the audit
    family's (`cli._dir_yaml`, so `audit`, `validate`, `redteam`, `fix`, `ksi`, `posture`, `policy reach`, `vuln
    threat`, `protocol`), `policy migrate`'s and, for what it does not follow, `verify`'s. Each used to build its
    own list -- `[f for f in sorted(d.rglob("*")) if f.is_file()]` twice, `os.walk` twice -- and none of them had
    a word for the one entry type a walk never descends: `rglob` does not enter a symbolic link to a directory,
    and the link itself fails `is_file()`, so it reached no list at all. A ConfigMap beside `sub -> ../outside`,
    a privileged hostPID Pod, scored 100.0, gated `passed`, verified `allow`, read `satisfied` in OSCAL and gave
    "0 attack paths" under `--require-complete` (G444).

    The rule, stated once so every command gives the same answer: **a link is never followed out of the directory
    that was named.** Following is what makes a walk unbounded and lets it loop, and a directory given to a gate
    is often somebody else's pull request -- `sub -> /` would have this process read the machine. So:

    * a link to a directory that resolves INSIDE ``root`` is another name for a directory the walk reads under
      its real name. Nothing is lost, nothing is said, and a loop (`loop -> .`) is this case;
    * a link to a directory that resolves OUTSIDE ``root`` is not entered, and is returned here as a gap. Always,
      without looking inside to see whether it holds a manifest: looking is following;
    * a link to a FILE is one file, the one it names, and is read like any other (a ConfigMap volume mount is
      made of them, G332). `verify` alone refuses those too, because it answers for `kubectl apply`;
    * a link that points at nothing is a gap when it is named like a manifest (`broken.yaml -> nowhere.yaml`),
      and otherwise is not: `node_modules/.bin/x` dangling in a checkout nobody installed is not unread input;
    * a directory that cannot be listed is a gap. `os.walk` drops it without a word unless it is given an
      ``onerror``.

    ``any_dangling``: a link that points at nothing is a gap whatever it is named. For `posture contain --evidence`
    (G506), where every file is evidence and `audit.log -> nowhere` is a log nobody read.

    ``also``: the other directories named in the same command. A link into one of them is read there, under its
    real name, so it is not a gap -- which is what makes the remedy in the message work: `gate -f k8s -f base`
    for `k8s/base -> ../base`.

    ``enter``: asked about every directory, and every link to one, before the walk goes in, in sorted order. One it
    refuses is left out, and the caller says so. Only `start` gives one (G688): it looks at a whole checkout, and a
    verdict is not its answer.

    Every gap's reason starts with `NOT_OPENED_PREFIX`, which forbids a verdict (`SKIP_REASONS`).
    """
    files: list[Path] = []
    gaps: list[tuple[Path, str]] = []
    real_root = root.resolve()
    read_elsewhere = tuple(d.resolve() for d in also)

    def unlisted(exc: OSError) -> None:
        where = Path(exc.filename) if isinstance(exc.filename, str) else root
        gaps.append(
            (
                where,
                f"{NOT_OPENED_PREFIX}: this directory cannot be listed ({exc.__class__.__name__}), so nothing under "
                "it was read",
            )
        )

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=unlisted):
        for names in (dirnames, filenames):
            for name in list(names):
                entry = Path(dirpath, name)
                if (why := _out_of_reach(entry)) is not None:
                    names.remove(name)
                    gaps.append((entry, f"{OUT_OF_REACH} ({why}), so it was not read"))
        if enter is not None:
            dirnames[:] = [n for n in sorted(dirnames) if enter(Path(dirpath, n))]
        for name in dirnames:
            entry = Path(dirpath, name)
            if entry.is_symlink() and not any(_resolves_inside(entry, r) for r in (real_root, *read_elsewhere)):
                gaps.append(
                    (
                        entry,
                        f"{NOT_OPENED_PREFIX}: a symbolic link to a directory outside the one named, which the "
                        "walk does not follow, so nothing under it was read; name the directory it points at "
                        "with -f as well to read it",
                    )
                )
        for name in filenames:
            entry = Path(dirpath, name)
            if entry.is_file():
                files.append(entry)
            elif any_dangling and entry.exists():
                gaps.append(
                    (
                        entry,
                        f"{NOT_OPENED_PREFIX}: not a regular file (a pipe, a socket or a device), so it was not read",
                    )
                )
            elif (
                entry.is_symlink()
                and not entry.exists()
                and (any_dangling or entry.suffix.lower() in MANIFEST_SUFFIXES)
            ):
                gaps.append(
                    (
                        entry,
                        f"{NOT_OPENED_PREFIX}: a symbolic link that points at nothing, so the "
                        f"{'file' if any_dangling else 'manifest'} it is named for was not read; restore what it "
                        "points at, or remove the link",
                    )
                )
    return sorted(files), sorted(gaps)


def not_opened_reason(root: Path, f: Path, opened: set[tuple[int, int]], *, reads_hidden: bool = False) -> str | None:
    """Why a file a directory walk left alone is a gap in the answer, or None when it is not one.

    The ONE decision about a file a walk did not open, asked by every walk that states a verdict over a directory:
    the gate's (`collect`) and the audit family's (`cli._dir_yaml`). The audit's walk had no such question to
    ask, so `audit -f k8s/` over a clean `ok.yaml` and a privileged `pod.json` scored 100.0 and exited 0 while the
    gate, on the same directory, exited 5 naming the file (G351, review class 9).

    A file is a gap only if it is demonstrably a manifest -- `_holds_a_manifest` opens it and looks -- and is not
    a second name for a file the walk did open (`opened`, by identity). Guessing from the extension made every
    repository with a `.github/workflows/ci.yml` incomplete (G332). `reads_hidden` is for a walk that enters
    dot-directories and reads dot-files, so that only the extension can be why it left a file alone.
    """
    if f.suffix.lower() not in MANIFEST_SUFFIXES or not _holds_a_manifest(f):
        return None
    if _identity(f) in opened:
        return None  # the same file under another name: already audited, so not a gap
    rel = f.relative_to(root)
    hidden = any(part.startswith(".") for part in rel.parts)  # .git, .github, ..data
    if f.name.startswith(".") and not reads_hidden:
        where = "a dot-file, which the walk does not read"
    elif hidden and not reads_hidden:
        where = f"under {rel.parts[0]}/, a dot-directory the walk does not enter"
    else:
        where = "the walk reads only .yaml and .yml"
    return f"{NOT_OPENED_PREFIX}: {where}; name it with -f to audit it"


def _classify(path: Path | None, text: str) -> str | None:
    """Why a YAML file found in a directory is not a manifest to audit, or None when it is one.

    Only files picked up from a directory are classified; a file named on the command line is always audited, so a
    broken manifest cannot slip through as "not a manifest"."""
    if path is not None and (why := unrendered_reason(path, text)) is not None:
        return why
    try:
        docs = [d for d in sanitize.safe_load_all_bounded(text) if d is not None]
    except sanitize.YamlTooDeep as exc:
        return str(exc)
    except (yaml.YAMLError, RecursionError):
        return None  # audited, so the parse error is reported
    # A list that does not say its own version holds objects that do, and the reader opens it (G688).
    listed = [i for d in docs if is_list_kind(d) and isinstance(d.get("items"), list) for i in d["items"]]
    if not any(isinstance(d, dict) and "apiVersion" in d and "kind" in d for d in [*docs, *listed]):
        # A key that differs from `apiVersion` or `kind` only in shape is a typo in a manifest, not a file that is
        # no manifest: the two answers shared one sentence and one exit code, so `apiversion: v1` on a privileged
        # pod read exactly like a CI workflow and the gate passed (G325). The document is NOT normalised and
        # audited: the API server would reject it as it stands, so auditing it as valid would be the same false
        # answer pointing the other way. The honest answer is that it was not read, which makes this incomplete.
        return _near_miss_reason(docs) or "not a Kubernetes manifest (no document with apiVersion and kind)"
    return None


def unreadable_reason(text: str) -> str | None:
    """Why YAML cannot read this text at all, or None. Separate from ``_classify``: a file that is not a manifest was
    read and understood, while this one was not read, which is not the same answer and must not share its exit code.
    Collecting it per file keeps one bad file in a directory from deciding the outcome for every other file, and keeps
    the reason attached to a path the user can open instead of a line of the combined input."""
    try:
        sanitize.safe_load_all_bounded(text)
    except sanitize.YamlTooDeep as exc:
        # Not read, and the reason is the depth rather than a syntax error, so say that and name no line.
        return str(exc)
    except yaml.YAMLError as exc:
        return sanitize.yaml_problem(exc)
    except RecursionError:
        return "YAML nesting is too deep to read safely"
    return None


def _unreadable_failure(unread: list[dict[str, str]]) -> str:
    """The one line `failures` carries for files that could not be read and that nobody accepted."""
    shown = "; ".join(f"{u['path']}: {u['why']}" for u in unread[:5])
    return f"{len(unread)} file(s) were not read, so this gate reached no verdict on them: {shown}" + (
        f"; and {len(unread) - 5} more under `unreadable`" if len(unread) > 5 else ""
    )


def _in_chart_templates(path: Path, parent: Path) -> bool:
    return parent.name == "templates" and (parent.parent / "Chart.yaml").is_file() and path.is_relative_to(parent)


def chart_of(path: Path) -> Path | None:
    """The chart whose render would fill ``path`` in: the OUTERMOST one, or None when it is not a chart template.

    A subchart's template (`chart/charts/db/templates/x.yaml`) belongs to `chart/`: that is what is installed, and
    `--chart chart/` renders its dependencies with it."""
    chart = next((parent.parent for parent in path.parents if _in_chart_templates(path, parent)), None)
    while chart is not None and chart.parent.name == "charts" and (chart.parent.parent / "Chart.yaml").is_file():
        chart = chart.parent.parent
    return chart


def _kustomize_file(path: Path, text: str) -> bool:
    """Whether a file under one of kustomize's names has to be declined by the walk, as a file.

    Not every kustomization does. One that carries `apiVersion: kustomize.config.k8s.io/...` and `kind` in a file
    the walk reads is a document, and the audit takes it from there: it is listed under `notAudited`, which
    withholds the verdict in every renderer, can be accepted by a `notAudited` exception, and leaves the document
    in the input for the rule that reads its generators (KN-C017, G410). What is left for the walk is what never becomes
    such a document:

    * a kustomization with no `apiVersion` or `kind`, which kustomize permits. Read as a document it is "not a
      Kubernetes manifest", the silent class;
    * one YAML cannot parse;
    * the third name, `Kustomization`, which has no extension and so is not a file any walk opens.

    A file of this name holding only objects of another group is not kustomize's: Flux's
    `kustomize.toolkit.fluxcd.io` Kustomization is a cluster object applied as it stands.
    """
    try:
        docs = [d for d in sanitize.safe_load_all_bounded(text) if isinstance(d, dict)]
    except (sanitize.YamlTooDeep, yaml.YAMLError, RecursionError):
        return True  # named for kustomize and not readable as anything else
    ours = any(str(d.get("apiVersion") or "").split("/")[0] == KUSTOMIZE_GROUP and "kind" in d for d in docs)
    if ours:
        return path.suffix not in {".yaml", ".yml"}
    return not any("apiVersion" in d and "kind" in d for d in docs)


def unrendered_reason(path: Path, text: str) -> str | None:
    """Why a file is a template for manifests rather than a manifest, with the command that renders it; or None.

    The ONE decision about unrendered input, asked by every directory walk (`_classify` for the gate and
    `verify`, `cli._dir_yaml` for the audit family). Two shapes, one fact: what is deployed is not what is in
    this file, so no verdict over the directory can be stated from it.

    * a file under `templates/` of a Helm chart. `{{ .Values.privileged }}` is not a value;
    * a kustomization (`KUSTOMIZATION_NAMES`) the walk has to decline as a file (`_kustomize_file`). It may
      patch `privileged: true` into the hardened Deployment beside it, and that Deployment, read as it stands,
      passes. One written as a document is the audit's to list under `notAudited` (`rules.unrendered`).

    The reason carries the exact command, with the directory as the caller would type it, because "render the
    chart with --chart" leaves the reader to work out which chart and which command.
    """
    chart = chart_of(path)
    if chart is not None:
        c = shlex.quote(_uri(chart))
        return (
            f"{UNRENDERED_HELM}: not audited. Run `kube-noob gate --chart {c}` or `kube-noob helm-audit {c}`, or "
            f"`helm template <release> {c} | kube-noob gate -f -`: Helm fills this file in when the chart is "
            "installed, so what it deploys is not in it yet"
        )
    if path.name in KUSTOMIZATION_NAMES and _kustomize_file(path, text):
        d = shlex.quote(_uri(path.parent))
        return (
            f"{UNRENDERED_KUSTOMIZE}: run `kubectl kustomize {d} | kube-noob gate -f -` and gate that. Rendering "
            "rewrites the objects it names (patches, images, namespaces, generators), so the files beside it are "
            "not what is deployed"
        )
    return None


#: What the uri of a rendered chart ends with: the text is helm's output, which is in no file.
RENDERED_SUFFIX = "/(rendered)"


def render(
    charts: list[str],
    values: list[str],
    namespace: str,
    platform: str = "kubernetes",
    version: str | None = None,
) -> list[Source]:
    """``helm template`` each chart (the helm binary must be on PATH)."""
    from kube_noob.generate.helm_render import kube_version_arg, render_chart

    kube_version = kube_version_arg(platform, version)
    out = []
    for chart in charts:
        text = render_chart(chart, values, namespace=namespace, release="kube-noob-gate", kube_version=kube_version)
        out.append(Source(chart.rstrip("/") + RENDERED_SUFFIX, text, chart=chart.rstrip("/")))
    return out


def _uri(path: Path) -> str:
    """Relative to the working directory (the repository root in CI) when the file is under it."""
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.resolve().as_posix()


def uri_of(path: str) -> str:
    """A path named on the command line as the gate names its files in SARIF: relative to the working directory
    when it is under it, absolute otherwise; ``-`` is ``stdin``. `audit --format sarif` uses it too, so the two
    commands write the same uri for the same file (G520)."""
    return "stdin" if path == "-" else _uri(Path(path))


def collect(paths: list[str], read: Any) -> list[Source]:
    """Manifest files from paths (directories: their *.yaml and *.yml, sorted), ``-`` for stdin."""
    out: list[Source] = []
    total = 0
    bad: dict[str, str | None] = {}
    named = tuple(d for d in (Path(raw) for raw in paths if raw != "-") if d.is_dir())
    for raw in paths:
        items: list[tuple[str, str, str | None]]
        if raw == "-":
            items = [("stdin", read("-"), None)]
        else:
            p = Path(raw)
            if p.is_dir():
                items = []
                # Every file the walk actually opens, by identity rather than by name. A ConfigMap volume mount
                # exposes each key TWICE -- as `key`, a symlink, and as `..data/key`, the real file behind it --
                # so reporting the second as an unopened manifest counted the same bytes as a gap and took the
                # Tekton Task from `passed` to `evidence-incomplete`, exit 5. `..data` is the case the walk's own
                # comment names as the reason it skips dot-directories (G332).
                # Two passes, because `sorted` puts `..data/` and `..2026_.../` BEFORE `gate.yaml`: the dot
                # copy is reached first, and a set filled as we go would still be empty for it.
                every, gaps = walk(p, named)
                opened: set[tuple[int, int]] = {
                    ident
                    for f in every
                    if f.suffix in {".yaml", ".yml"}
                    and not any(part.startswith(".") for part in f.relative_to(p).parts)
                    and (ident := _identity(f)) is not None
                }
                for f in every:
                    hidden = any(part.startswith(".") for part in f.relative_to(p).parts)  # .git, .github, ..data
                    if f.suffix in {".yaml", ".yml"} and not hidden:
                        try:
                            text = f.read_text(encoding="utf-8", errors="replace")
                        except OSError as exc:
                            shut = f"{NOT_OPENED_PREFIX}: it cannot be opened ({exc.__class__.__name__})"
                            items.append((_uri(f), "", shut))
                            continue
                        items.append((_uri(f), text, _classify(f, text)))
                        continue
                    # Everything else the walk leaves alone, and a file it left alone is recorded only if it is
                    # demonstrably a manifest -- `_holds_a_manifest` opens it and looks for a document with both
                    # `apiVersion` and `kind`. Guessing from the extension instead is what the first version of
                    # this did, and `.github/workflows/ci.yml` is a `.yml` file in a dot-directory in every
                    # repository, so it made every real gate run incomplete: an alert on every repository is one
                    # nobody reads, which is a worse outcome than the gap it replaces. Reading the file to decide
                    # does not audit it and does not change which files are audited (G332).
                    text = f.read_text(encoding="utf-8", errors="replace") if f.name in KUSTOMIZATION_NAMES else ""
                    why = (unrendered_reason(f, text) if text and not hidden else None) or not_opened_reason(
                        p, f, opened
                    )
                    if why is not None:
                        items.append((_uri(f), f.read_text(encoding="utf-8", errors="replace"), why))
                # What the walk could not go into: a link out of this directory, a link to nothing, a directory
                # it could not list. No text, because none was read; the reason forbids the verdict (G444).
                items += [(_unresolved_uri(entry), "", why) for entry, why in gaps]
                for uri, text, why in items:
                    if why is None:
                        bad[uri] = unreadable_reason(text)
            elif p.is_file():
                items = [(_uri(p), p.read_text(encoding="utf-8", errors="replace"), None)]
            else:
                raise GateError(f"{raw}: no such file or directory")
        for uri, text, why in items:
            total += limits.utf8_len(text)
            out.append(Source(uri, text, skip=why, unreadable=bad.get(uri)))
            within_limits(len(out), total)
    return out


def within_limits(files: int, size: int) -> None:
    """Refuse more files or more text than one run reads. Too many files is a GateError, as it was; too much text
    is the same refusal every other command gives (`InputTooLarge`, exit 4), with the size and what to do."""
    if files > MAX_FILES:
        raise GateError(f"more than {MAX_FILES} files: gate one release at a time")
    if size > limits.MAX_LOCAL_BYTES:
        raise limits.too_large_local(size)


def _combine(sources: list[Source]) -> str:
    parts: list[str] = []
    line = 1
    for s in sources:
        text = sanitize.unmarked(s.text)
        text = text if text.endswith("\n") else text + "\n"
        s.start, s.lines = line, text.count("\n")
        parts.append(text)
        line += s.lines + 1  # the separator line
    return "---\n".join(parts)


def _where(sources: list[Source], line: int | None, chart_path: str | None) -> tuple[str, int | None]:
    if line is None:
        return (sources[0].uri if len(sources) == 1 else "manifests"), None
    for s in sources:
        if s.start <= line < s.start + s.lines:
            local = line - s.start + 1
            chart = s.chart or chart_path
            if chart:
                tpl = _template_for(s.text, local, chart)
                if tpl:
                    return tpl, None
            return s.uri, local
    return sources[-1].uri, None


def local_message(message: str, line: int | None, local: int | None) -> str:
    """The message with the line of the file in it, where it says the line of all the files read as one (KN-V018)."""
    if line is None or local is None:
        return message
    return message.replace(f"(second occurrence on line {line})", f"(second occurrence on line {local})")


def _template_for(text: str, line: int, chart_path: str) -> str | None:
    """The chart template a rendered line came from (``helm template`` writes ``# Source: <chart>/<path>``)."""
    source = None
    for n, raw in enumerate(text.splitlines()[:line], 1):
        m = _SOURCE.match(raw.strip())
        if m:
            source = m.group(2)
        if n == line:
            break
    if source is None or ".." in source.split("/"):
        return None
    return f"{chart_path.rstrip('/')}/{source}"


def _admission(platform: str, version: str | None) -> tuple[dict[str, str], dict[str, str]]:
    """Rules generated as admission policies (with their limitation, if any) and the reasons for the others."""
    from kube_noob.generate import policies

    checks, skipped = policies._checks(platform, version)
    return {r: c.limitation for r, c in checks.items()}, {**policies.NOT_GENERATED, **skipped}


def _admission_text(rule: str, severity: str, enforced: dict[str, str], not_generated: dict[str, str]) -> str:
    if rule not in enforced:
        return f"not an admission policy: {not_generated.get(rule, 'needs other objects')}"
    if severity == "info":
        return "not refused: the admission policies refuse low severity and above"
    return "refused in enforce mode" + (f" (partly: {enforced[rule]})" if enforced[rule] else "")


def _known(kinds: set[str], platform: str, version: str | None, data_dir: Path | None) -> list[dict[str, Any]]:
    """Open reported issues in the target release whose text names a kind these manifests deploy."""
    from kube_noob.catalog import OPENSHIFT_FAMILY
    from kube_noob.known_issues import get_index, vkey
    from kube_noob.versions import read_version

    cv = read_version(version)
    if platform not in OPENSHIFT_FAMILY or cv is None:
        return []
    index = get_index(data_dir)
    # The same reading of the version as the coverage statement beside it (G277): " 4.20.0" once matched nothing
    # here while the statement said "determined".
    advise = index.coverage(version)["status"] == "determined"
    out: list[dict[str, Any]] = []
    for issue in index.issues:
        if issue.kind != "known" or issue.minor != cv.minor:
            continue
        if issue.fixed_in and vkey(cv.numeric) >= vkey(issue.fixed_in):
            continue
        named = sorted(k for k in kinds if _DISTINCT_KIND.match(k) and re.search(rf"\b{k}s?\b", issue.text))
        if named:
            out.append({**issue.as_dict(cv.numeric, 1.0, advise, cv.shown), "kinds": named})
    return out[:20]


def _known_coverage(platform: str, version: str | None, data_dir: Path | None) -> dict[str, Any] | None:
    """Whether ``_known`` could answer for ``version``; ``None`` for a platform the index does not describe. With an
    OpenShift platform and no version nothing was looked up, and that is said, not left as an empty list (G277)."""
    from kube_noob.catalog import OPENSHIFT_FAMILY
    from kube_noob.known_issues import coverage

    if platform not in OPENSHIFT_FAMILY:
        return None
    if not version:
        return {
            "status": "not-determined",
            "why": "No --version was given, so reported issues in the target OpenShift release were not looked up "
            "(the audit assumed a default release). Give --version to look them up.",
        }
    return coverage(version, data_dir)


def run(
    sources: list[Source],
    *,
    containerfiles: list[tuple[str, str]] | None = None,
    platform: str = "kubernetes",
    version: str | None = None,
    exceptions: str | None = None,
    exceptions_file: str | None = None,
    fail_on: str = "high",
    chart_path: str | None = None,
    data_dir: Path | None = None,
    scanner_reports: list[tuple[str, str]] | None = None,
    vex_paths: list[Path] | None = None,
    kev_path: Path | None = None,
    trust_report_vex: bool = False,
    sarif_reports: list[tuple[str, str]] | None = None,
    source_roots: list[str] | None = None,
    code_builds: list[Any] | None = None,
    unknown_builds: list[str] | None = None,
    repo: Path | None = None,
    cni: str | None = None,
    default_namespace: str | None = None,
    skip_unreadable: bool = False,
) -> dict[str, Any]:
    """``skip_unreadable``: the caller passed `--skip-unreadable`, so a file that could not be read is accepted
    and listed rather than withholding the verdict. Off unless asked for: every other caller of this function
    gets a report that is incomplete while a file is unread (G340).

    ``code_builds``: Containerfiles read with their context (``kube_noob.code.builds``); without them each
    Containerfile's directory is its context. ``unknown_builds``: Containerfiles given but not readable as builds
    (shipping is then unknown, which fails like shipped code). ``repo``: the checkout, to tell a SARIF path that is
    no file of the repository (scanned elsewhere) from one no image ships.

    ``exceptions_file``: where ``exceptions`` was read from, as a SARIF uri, so a result about an expired or refused
    entry is anchored to the file that holds it (G520). Only a location: the text is what is reviewed."""
    from kube_noob.audit import exceptions as exc
    from kube_noob.audit.engine import analyze, refuse_if_not_manifests
    from kube_noob.errors import ConfigError

    containerfiles = containerfiles or []
    scanner_reports = scanner_reports or []
    sarif_reports = sarif_reports or []
    # One list, one marker: `forbidsVerdict` on the entry rather than a second list of files that could disagree
    # with this one (docs/review-classes.md class 9). Everything below derives from it.
    # A chart template stops withholding the verdict when THIS run rendered its chart (`--chart`, whose Sources
    # carry `chart`): the render is what is audited, and the template stays listed with that said. Any other
    # chart's template still withholds it (G445).
    rendered = [(Path(s.chart).resolve(), s.chart) for s in sources if s.chart and not s.skip]
    sources = [
        _replace(s, skip=f"{RENDERED_HELM} by --chart {shown}")
        if s.skip
        and s.skip.startswith(UNRENDERED_HELM)
        and (shown := next((c for root, c in rendered if Path(s.uri).resolve().is_relative_to(root)), None))
        else s
        for s in sources
    ]
    skipped = [
        {"file": s.uri, "why": s.skip, **({"forbidsVerdict": True} if forbids_verdict(s.skip) else {})}
        for s in sources
        if s.skip
    ]
    blocking = [s for s in skipped if s.get("forbidsVerdict")]
    waived = {"acceptedBy": SKIP_UNREADABLE} if skip_unreadable else {}
    unreadable = [{"file": s.uri, "why": s.unreadable, **waived} for s in sources if s.unreadable and not s.skip]
    unread_open = open_unread({"unreadable": unreadable})
    sources = [s for s in sources if not s.skip and not s.unreadable]
    if not sources and not containerfiles and not scanner_reports and not sarif_reports:
        if unreadable:
            raise GateError("nothing could be read: " + "; ".join(f"{u['file']}: {u['why']}" for u in unreadable))
        unrendered = [s for s in blocking if str(s["why"]).startswith((UNRENDERED_HELM, UNRENDERED_KUSTOMIZE))]
        if unrendered:
            # `gate -f chart/` answered "nothing to check: pass manifests with -f", exit 2, about a directory
            # that is a chart: there IS something to check, and the message did not say how (G445).
            more = f"; and {len(unrendered) - 3} more" if len(unrendered) > 3 else ""
            raise Unrendered(
                "nothing was audited, because what was given has to be rendered first: "
                + "; ".join(f"{s['file']}: {s['why']}" for s in unrendered[:3])
                + more
            )
        if blocking:
            # Beside the `unreadable` refusal, for the same reason: there is nothing to report a verdict on, and
            # an empty clean report would be the defect this fixes with the files removed.
            raise GateError(
                "nothing was read as a manifest: " + "; ".join(f"{s['file']}: {s['why']}" for s in blocking)
            )
        raise GateError(
            "nothing to check: pass manifests with -f, Containerfiles with --containerfile, --scanner-report or "
            "--sarif-report"
        )
    findings: list[dict[str, Any]] = []
    failures: list[str] = []
    if blocking:
        shown_blocking = "; ".join(f"{s['file']}: {s['why']}" for s in blocking[:5])
        failures.append(
            f"{len(blocking)} file(s) were not read as manifests, so this gate reached no verdict: {shown_blocking}"
            + (f"; and {len(blocking) - 5} more under `skipped`" if len(blocking) > 5 else "")
        )
    if unread_open:
        # G325 taught this report about a file the walk declined to OPEN and never about one it could not READ,
        # though `SKIP_REASONS` says of the two that "both are incomplete evidence". The command exits 5 for
        # this, which is why nobody read the report: it said `passed: true`, the Markdown said "gate passed"
        # without naming the file, and nothing was annotated on the pull request (G340). One line in `failures`,
        # because that is the list the Markdown, the HTML page and the annotations already render.
        # `unread_open`, not `unreadable`: a row `--skip-unreadable` accepted is listed and withholds nothing.
        failures.append(_unreadable_failure(unread_open))
    combined = _combine(sources) if sources else ""
    if sources:
        # A path named with -f used to be audited even when it was a Helm values file, so `gate -f values.yaml`
        # reported KN-V001 (missing apiVersion) and could fail the job. `audit` already refuses that input.
        # A directory walk still classifies the same file as skipped, and a real manifest in the same command
        # still proceeds: refuse_if_not_manifests returns as soon as one document has apiVersion and kind.
        try:
            refuse_if_not_manifests(combined)
        except ConfigError as err:
            raise GateError(str(err)) from err
    review = exc.review(exceptions) if exceptions else None
    enforced, not_generated = _admission(platform, version)
    excepted = 0
    excepted_findings: list[dict[str, Any]] = []
    kinds: set[str] = set()
    # The gate already runs `analyze`, so it HAS the coverage record; it just never published it, and a
    # compliance document built from the gate could therefore only ever say not-satisfied (G201).
    coverage: dict[str, Any] = {}
    assumptions: list[str] = []
    audit_failed = False
    if sources:
        report = analyze(combined, platform, version, cni=cni)
        # What the audit declined or could not read inside the files it was given (a pod spec in a kind with no
        # reader, a group it does not know, an assumed version). The gate dropped these, so a gate that passed on a
        # privileged container nobody read said nothing about it; `kube-noob verify` reads its verdict from here.
        assumptions = list(report.assumptions)
        kept_rules: list[str] = []
        excepted_rules: list[str] = []
        kinds = set(_KIND.findall(combined))
        for f in report.findings:
            uri, line = _where(sources, f.line, chart_path)
            row = {
                "ruleId": f.rule_id,
                "title": f.title,
                "severity": f.severity.name.lower(),
                "message": local_message(f.message, f.line, line),
                "resource": f.resource,
                "path": f.path,
                "uri": uri,
                "line": line,
                "remediation": f.remediation,
                "admission": _admission_text(f.rule_id, f.severity.name.lower(), enforced, not_generated),
                "helpUri": next((c.url for c in f.citation_objects()), INFO_URI),
            }
            hit = exc.match(review, f.rule_id, f.resource) if review is not None else None
            if hit is not None:
                excepted += 1
                excepted_rules.append(f.rule_id)
                # Kept, with the entry that accepted it, so the SARIF can carry it as a suppressed result: a waiver
                # that leaves no trace in the uploaded file is a finding that silently stopped existing (G520).
                excepted_findings.append(
                    {**row, "exception": {"id": hit.id, "owner": hit.owner, "expires": hit.expires}}
                )
                continue
            kept_rules.append(f.rule_id)
            findings.append(row)
        from kube_noob.audit.controls import summary as control_summary

        if review is not None:
            exc.accept_not_audited(review, report.not_audited)
        # ONE call of the one predicate, and ONE failure line from it. The merge of G272 and G281 left this
        # computed twice and appended twice, so a gate that reached no verdict listed the same fact as two
        # failures (class 9).
        undetermined = report.undetermined()
        if undetermined:
            # Not a verdict: the gate is incomplete, never passed, whatever --fail-on says (G272, seventh
            # review). Objects the rules did not read (an apiVersion that is not a string, not shaped like an
            # API, or in a group the kind is not known under; a kind that is not a kind name; a pod spec in a
            # kind with no reader; a container where the reader for its kind does not look, G360) and no
            # exception accepted are not findings and not absences: a typo in apiVersion turned a failing gate
            # into a passing one whose every output said no workload was
            # present (G281, review 4, R1). The reason carries the counts and the names; this line adds the
            # per-object `why`, which the reason does not have.
            open_rows = open_not_audited(report.not_audited)
            named = "; ".join(f"{r['object']} ({r['why']})" for r in open_rows[:MAX_NOT_AUDITED_NAMED])
            if len(open_rows) > MAX_NOT_AUDITED_NAMED:
                named += f"; and {len(open_rows) - MAX_NOT_AUDITED_NAMED} more"
            failures.append(f"the audit is undetermined: {undetermined}" + (f" -- {named}" if named else ""))
        coverage = {
            "kubernetesVersion": report.kubernetes_version,
            "resources": report.resources,
            # What the audit could not decide, as `audit` reports it: without these the gate passed a bundle whose
            # API server the audit had declined, and said nothing anywhere (G272). The rows carry the file and
            # line of the object they name, as the findings do (G281) -- the raw rows beside them would have
            # overwritten exactly that.
            "assumptions": list(report.assumptions),
            "notAudited": [_located_row(r, sources, chart_path) for r in report.not_audited],
            # ONE key for the reason: `verdict_word`, the Markdown headline, the HTML masthead and the SARIF
            # invocation all read `incomplete`, which is this key being present.
            **({"undetermined": undetermined} if undetermined else {}),
            # Where, when it is known: the SARIF result that states it needs a location to be shown (G472).
            **(
                {"undeterminedAt": at} if undetermined and (at := _undetermined_at(report, sources, chart_path)) else {}
            ),
            "controlSummary": control_summary(
                kept_rules,
                excepted_rules or None,
                report.evaluated_rules or None,
                report.fired_rules or None,
                not_evaluated=report.not_evaluated or None,
                absent_subjects=report.absent_subjects or None,
                partly_evaluated=report.partly_evaluated or None,
            ),
            **({"declined": report.declined} if report.declined else {}),
            **({"notEvaluated": report.not_evaluated} if report.not_evaluated else {}),
        }
        if review is not None and not review.summary()["gate"]:
            failures.append("the exception list has expired or refused entries (kube-noob exceptions check)")
            audit_failed = True
    # What the audit of the manifests found, before the Containerfile, vulnerability and code checks add theirs.
    if fail_on != "never":
        audit_failed = audit_failed or any(Severity.parse(r["severity"]) >= Severity.parse(fail_on) for r in findings)
    if not sources and not blocking and not unread_open:
        audit_verdict = "not-run"
    elif "undetermined" in coverage or blocking or unread_open:
        audit_verdict = "undetermined"
    else:
        audit_verdict = "failed" if audit_failed else "passed"
    for uri, text in containerfiles:
        from kube_noob.build import containerfile as cf
        from kube_noob.build import image

        try:
            rep = image.audit(text, manifests=combined or None)
        except cf.ContainerfileError as err:
            failures.append(f"{uri}: {err}")
            continue
        for f in rep["findings"]:
            findings.append(
                {
                    "ruleId": f["ruleId"],
                    "title": f["title"],
                    "severity": f["severity"],
                    "message": f["message"],
                    "resource": "Containerfile",
                    "path": "",
                    "uri": uri,
                    "line": f.get("line"),
                    "remediation": f["fix"],
                    "admission": "a build check, not an admission policy",
                    "helpUri": (f.get("sources") or [{"url": INFO_URI}])[0]["url"],
                }
            )
    vulns = _vulnerabilities(
        scanner_reports,
        combined,
        vex_paths or [],
        kev_path,
        data_dir,
        fail_on,
        trust_report_vex,
        default_namespace=default_namespace,
    )
    findings.extend(vulns["findings"])
    # A scanner report whose inventory its author calls incomplete is evidence the gate does not have: the gate is
    # incomplete, never passed, as it is for an undetermined audit (G466).
    failures.extend(f"the vulnerability report is undetermined: {why}" for why in vulns["incomplete"])
    if vulns["failing"]:
        failures.append(
            f"{vulns['failing']} vulnerability finding(s) at {fail_on} or above that are fixable or known exploited"
        )
    code = _code_findings(
        sarif_reports, containerfiles, source_roots or [], fail_on, code_builds, unknown_builds or [], repo
    )
    findings.extend(code["findings"])
    if code["failing"]:
        unknown_n = (code["summary"] or {}).get("shippingUnknown") or 0
        where = (
            ("in shipped code or code whose shipping is not known" if unknown_n else "in shipped code")
            if containerfiles
            else "(no --containerfile: shipping not known)"
        )
        failures.append(f"{code['failing']} code finding(s) at {fail_on} or above {where}")
    failures.extend(code["errors"])
    # A scan that says it did not finish, or left results undecided, is evidence the gate does not have: the gate
    # is incomplete, never passed, as it is for an undetermined audit (G465).
    failures.extend(f"the code scan is undetermined: {why}" for why in code["incomplete"])
    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings.sort(key=lambda r: (-order[r["severity"]], r["uri"], r.get("line") or 0, r["ruleId"]))
    counts = {s: sum(1 for r in findings if r["severity"] == s) for s in reversed(SEVERITIES)}
    if fail_on != "never":
        floor = Severity.parse(fail_on)
        over = [
            r
            for r in findings
            if Severity.parse(r["severity"]) >= floor and not r.get("vulnerability") and not r.get("code")
        ]
        for r in over:
            r["failsGate"] = True
        if over:
            failures.append(f"{len(over)} finding(s) at {fail_on} or above")
    known = _known(kinds, platform, version, data_dir)
    ki_coverage = _known_coverage(platform, version, data_dir)
    return {
        "tool": {"name": "kube-noob", "version": __version__},
        "platform": platform,
        "version": version,
        "failOn": fail_on,
        "passed": not failures,
        # The manifest audit's own word at `fail_on`: passed, failed, undetermined or not-run. `passed` above and
        # `notRun` below also answer for the checks the caller did not ask for, so a manifests-only pipeline could
        # not read the audit apart from its missing optional evidence (G473). `scripts/ci/gate.sh` reads this.
        "auditVerdict": audit_verdict,
        # True while the audit under the gate reached no verdict (`undetermined` says why): then `passed` is
        # false and the headline says "incomplete", not "failed" (G272).
        # ... or a file the walk declined to read: that is evidence the gate does not have, exactly as an
        # undetermined audit is, and it must not render as "failed" either (G325).
        # ... or a file that could not be read at all, which is the same missing evidence (G340). Decided HERE and
        # not in a renderer: `verdict_word`, the Markdown headline, the HTML masthead and the annotations all read
        # this key, and seven renderers taught one at a time is how the eighth was missed.
        "incomplete": "undetermined" in coverage
        or bool(blocking)
        or bool(unread_open)
        or bool(code["incomplete"])
        or bool(vulns["incomplete"]),
        "failures": failures,
        "files": [s.uri for s in sources],
        "skipped": skipped,
        "unreadable": unreadable,
        "containerfiles": [u for u, _ in containerfiles],
        "counts": counts,
        "excepted": excepted,
        "findings": findings,
        # The findings an ExceptionList accepted, each with the entry that did, and the list's own review: what the
        # SARIF needs to show a waiver as a suppressed result and an expired or refused entry as the reason the
        # gate failed (G520). `excepted` above stays the count it always was.
        **({"exceptedFindings": excepted_findings} if excepted_findings else {}),
        **(
            {"exceptions": {**review.summary(), **({"file": exceptions_file} if exceptions_file else {})}}
            if review is not None
            else {}
        ),
        # Empty when the gate audited no manifests (Containerfiles or scanner reports only), in which case
        # there is no coverage to claim and the OSCAL emitter degrades on its own.
        **coverage,
        "admission": {
            "refusedInEnforceMode": sum(1 for r in findings if r["admission"].startswith("refused in enforce mode")),
            "command": f"kube-noob policy generate --platform {platform}"
            + (f" --version {version}" if version else "")
            + " --mode enforce",
        },
        "knownIssues": known,
        "assumptions": assumptions,
        **({"knownIssuesCoverage": ki_coverage} if ki_coverage else {}),
        "vulnerabilities": vulns["summary"],
        "code": code["summary"],
        "notRun": [
            # The two biggest omissions were missing: a pipeline whose manifest glob stopped matching passed its
            # reports, exited 0, and rendered an empty "Not run" section, which asserts that nothing was skipped.
            *(
                []
                if sources
                else [
                    "manifest and chart audit: no manifests were read, so no policy, RBAC, SCC or NetworkPolicy "
                    "rule ran. Pass them with -f, or render a chart with --chart"
                ]
            ),
            *(
                []
                if containerfiles
                else ["Containerfile audit: pass a build file with --containerfile (Dockerfile or Containerfile)"]
            ),
            *(
                []
                if scanner_reports
                else [
                    "vulnerability checks: pass the images' scanner output with --scanner-report (Trivy or Grype "
                    "JSON, a CycloneDX or SPDX SBOM, or an RHACS image scan)"
                ]
            ),
            *(
                []
                if sarif_reports
                else [
                    "code checks: pass your SAST tools' SARIF with --sarif-report (Semgrep, Bandit, SpotBugs, ESLint, "
                    "CodeQL)"
                ]
            ),
            # An empty knownIssues for a release the index does not hold is a lookup not made, not "none" (G277).
            *(
                [f"reported issues: {ki_coverage['why']}"]
                if ki_coverage and ki_coverage["status"] == "not-determined"
                else []
            ),
            # A file the walk found and did not audit -- a Helm template that was never rendered, a YAML file that
            # is not a manifest -- is a gap in the answer, not a footnote: pod.yaml beside an unrendered chart passed
            # as `complete` while `skipped` carried the template (G291, review). Listed here so every consumer of
            # the report (the CI wrappers read `notRun`) sees it, after the four standing entries.
            *(f"{s['file']}: {s['why']} (skipped, not audited)" for s in skipped),
        ],
    }


def _code_findings(
    reports: list[tuple[str, str]],
    containerfiles: list[tuple[str, str]],
    roots: list[str],
    fail_on: str,
    code_builds: list[Any] | None = None,
    unknown_builds: list[str] | None = None,
    repo: Path | None = None,
) -> dict[str, Any]:
    """SAST findings from SARIF as gate findings. With Containerfiles, a finding in a file no image ships (tests,
    tools, files the .dockerignore leaves out) is reported but does not fail the gate. Shipping that cannot be
    known fails closed: a path outside the source root, a path that is no file of the repository, or a Containerfile
    that could not be read as a build."""
    if not reports:
        return {"findings": [], "failing": 0, "errors": [], "summary": None, "incomplete": []}
    from kube_noob.code import sarif, ship

    errors: list[str] = []
    parsed = []
    for uri, text in reports:
        try:
            parsed.append(sarif.parse(text, uri, roots=roots, max_depth=sanitize.MAX_JSON_DEPTH_FILE))
        except sarif.SarifError as err:
            raise GateError(str(err)) from err
    unknown = list(unknown_builds or [])
    if code_builds is not None:
        builds = list(code_builds)
    else:
        builds = []
        for uri, text in containerfiles:
            try:
                builds.append(ship.parse_build(ship.Build(uri, text, "", str(Path(uri).parent))))
            except ship.ShipError as err:
                errors.append(str(err))
                unknown.append(str(err))
    given = bool(containerfiles) or bool(builds) or bool(unknown)
    merged = sarif.merge([f for r in parsed for f in r.findings])
    floor = Severity.parse(fail_on) if fail_on != "never" else None
    findings: list[dict[str, Any]] = []
    failing = 0
    not_shipped = 0
    unknown_count = 0
    for f in merged:
        why = ""
        if given:
            if not f.location.resolved:
                why = "the path is outside the source root (pass --source-root with the directory the scanner ran in)"
            elif repo is not None and not (repo / f.location.path).is_file():
                why = "no such file in the repository (scan from the repository root, or pass --source-root)"
            elif unknown:
                why = f"a Containerfile could not be read as a build ({unknown[0]})"
        shipped = ship.where(builds, f.location.path) if builds and not why else []
        unshipped = given and not shipped and not why
        not_shipped += int(unshipped)
        unknown_count += int(bool(why))
        cwe = ", ".join(f"CWE-{c}" for c in f.cwe)
        tools = ", ".join(sorted({s["tool"] for s in f.sources}))
        findings.append(
            {
                "ruleId": f.sources[0]["ruleId"],
                "title": f.title,
                "severity": f.severity,
                "message": (f"{cwe}: " if cwe else "")
                + f"{f.message} ({tools})"
                + (" - not shipped in any image" if unshipped else f" - shipping unknown: {why}" if why else ""),
                "resource": ", ".join(sorted({s.image for s in shipped})) or "code",
                "path": "",
                "uri": f.location.path,
                "line": f.location.line,
                "remediation": f"fix {f.location.path}:{f.location.line or '?'} as the {tools} rule describes",
                "admission": "a code finding, not an admission policy",
                "code": True,
                "helpUri": f.help_uri
                or (f"https://cwe.mitre.org/data/definitions/{f.cwe[0]}.html" if f.cwe else INFO_URI),
            }
        )
        if floor is not None and not unshipped and Severity.parse(f.severity) >= floor:
            findings[-1]["failsGate"] = True
            failing += 1
    summary = {
        "tools": sorted({t for r in parsed for t in r.tools}),
        "findings": len(merged),
        "excluded": sum(len(r.excluded) for r in parsed),
        "quality": sum(len(r.quality) for r in parsed),
        "notShipped": not_shipped if given else None,
        "shippingUnknown": unknown_count if given else None,
        "notes": list(dict.fromkeys(n for r in parsed for n in r.notes))[:20],
    }
    incomplete = list(dict.fromkeys(n for r in parsed for n in r.incomplete))
    return {"findings": findings, "failing": failing, "errors": errors, "summary": summary, "incomplete": incomplete}


_VULN_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "negligible": "info"}


def _vulnerabilities(
    reports: list[tuple[str, str]],
    manifests: str,
    vex_paths: list[Path],
    kev_path: Path | None,
    data_dir: Path | None,
    fail_on: str,
    trust_report_vex: bool = False,
    default_namespace: str | None = None,
) -> dict[str, Any]:
    """Scanner findings as gate findings: VEX applied, KEV marked, ranked against the manifests. A finding fails the
    gate at ``fail_on`` only when it is fixable or known exploited (an unfixable finding is reported, not blocked)."""
    if not reports:
        return {"findings": [], "failing": 0, "summary": None, "incomplete": []}
    from kube_noob.attack_paths import Inventory as PathInventory
    from kube_noob.attack_paths import workload_reach
    from kube_noob.vuln import assess
    from kube_noob.vuln import kev as kevmod
    from kube_noob.vuln import reports as rep
    from kube_noob.vuln import vex as vexmod
    from kube_noob.yamlio import load_documents

    try:
        parsed = [rep.parse(text, uri) for uri, text in reports]
        index = vexmod.load(data_dir, vex_paths)
        kev = kevmod.load(kev_path) if kev_path else None
        reach = (
            workload_reach(
                PathInventory.from_documents(
                    (d.data for d in load_documents(manifests)), default_namespace=default_namespace
                )
            )
            if manifests
            else None
        )
        out = assess.assess(parsed, vex=index, kev=kev, reach=reach, top=200, trust_report_vex=trust_report_vex)
    except (rep.ReportError, vexmod.VexError, kevmod.KevError, assess.AssessError) as exc:
        raise GateError(str(exc)) from exc
    uri_of: dict[str, str] = {}
    for (uri, _), one in zip(reports, parsed, strict=True):
        uri_of.setdefault(one.image.label, uri)
    ranked = {(x["image"], x["finding"]["id"]): x for x in out["ranking"]["ranked"]}
    findings: list[dict[str, Any]] = []
    failing = 0
    floor = Severity.parse(fail_on) if fail_on != "never" else None
    from kube_noob.vuln.reports import gating_severity

    for f in out["findings"]:
        sev = _VULN_SEVERITY.get(gating_severity(f["severity"], f["cvss"], f["knownExploited"]), "medium")
        r = ranked.get((f["image"], f["id"]))
        where = f"; ranked {r['rank']} (score {r['score']}): {r['attackPath']['summary']}" if r else ""
        fix = f["fixVersion"] or "no fix yet"
        findings.append(
            {
                "ruleId": f["cve"],
                "title": f"{f['cve']} in {f['package']['name']}",
                "severity": sev,
                "message": f"{f['cve']} in {f['package']['name']} {f['package']['version']} (fix: {fix}) in image "
                f"{f['image']}" + (" - known exploited (CISA KEV)" if f["knownExploited"] else "") + where,
                "resource": ", ".join(r["workloads"][:3]) if r and r["workloads"] else f["image"],
                "path": "",
                "uri": uri_of.get(f["image"], reports[0][0]),
                "line": None,
                "remediation": f"update {f['package']['name']} to {f['fixVersion']} and rebuild the image"
                if f["fixVersion"]
                else "no fixed version yet: reduce exposure and privileges of the workloads that run it",
                "admission": "a vulnerability in the image, not an admission policy",
                "vulnerability": True,
                "helpUri": f"https://access.redhat.com/security/cve/{f['cve']}"
                if f["package"]["ecosystem"] == "rpm"
                else f"https://www.cve.org/CVERecord?id={f['cve']}",
            }
        )
        if floor is not None and Severity.parse(sev) >= floor and (f["fixVersion"] or f["knownExploited"]):
            # Marked on the finding, not re-derived later. A vulnerability at or above the floor with no fix and
            # no KEV entry does NOT fail the gate, so an annotation that called it an error would show a red
            # cross on a green step -- the same "publish what you computed" lesson as G201.
            findings[-1]["failsGate"] = True
            failing += 1
    summary = {
        **out["counts"],
        "images": [i["image"]["name"] for i in out["images"]],
        "vex": out["vex"]["sources"],
        "kev": out["kev"]["catalog"],
        # A name two different objects carry: each copy placed with its own images and rights (G273).
        "ambiguous": list(out["ranking"].get("ambiguous") or []),
    }
    return {"findings": findings, "failing": failing, "summary": summary, "incomplete": out.get("incomplete") or []}


# -- output formats ----------------------------------------------------------------------------------------------

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}
_CODEQUALITY = {"critical": "blocker", "high": "critical", "medium": "major", "low": "minor", "info": "info"}


def _fingerprint(r: dict[str, Any]) -> str:
    key = "\x1f".join(str(r.get(k) or "") for k in ("ruleId", "uri", "resource", "path", "message"))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


#: How many refused objects the gate's failure line names before it gives a count.
MAX_NOT_AUDITED_NAMED = 5
#: The SARIF rule id under which a refused object is reported: an evidence gap, not a finding, with no severity score.
NOT_AUDITED_RULE = "KN-NOT-AUDITED"
NOT_EVALUATED_RULE = "KN-NOT-EVALUATED"
NOT_READ_RULE = "KN-NOT-READ"
#: Rules that reached no verdict about something that IS in the input (no CNI given for an AdminNetworkPolicy, no
#: registry allowlist for an image, a reason not recorded): a `warning`, apart from the scope note (G520).
NOT_DECIDED_RULE = "KN-NOT-DECIDED"
UNDETERMINED_RULE = "kube-noob/undetermined"
#: An ExceptionList entry that is expired or refused: `audit` and `gate` exit 1 for it (G520).
EXCEPTION_INVALID_RULE = "kube-noob/exception-invalid"
#: Its classification: not a finding in the manifests and not a gap in the evidence, a waiver that does not hold.
WAIVER_INVALID = "waiver-invalid"
#: Findings `--min-severity` kept out of the view that still fail `--fail-on` (G455): one result says so (G520).
FINDINGS_WITHHELD_RULE = "kube-noob/findings-withheld"
WITHHELD_BY_FILTER = "withheld-by-filter"
#: What tells a coverage result from a finding in SARIF: `properties.classification`, the word the containment
#: export (G518) uses for the same thing. Not `kind`: SARIF 2.1.0 allows a `level` other than `none` only with
#: `kind: fail` (3.27.9, 3.27.10), and these were `kind: review` at `note` and `warning`, which a strict validator
#: rejects and which a code-scanning check, reading `level`, left green on a gate that exited 5 (G520).
EVIDENCE_GAP = "evidence-gap"


def _gap(level: str, accepted_by: Any = None) -> dict[str, Any]:
    """`level`, `kind` and `properties` of a result that says part of the input reached no verdict (G520).

    `level` follows the exit code: `error` for a gap that makes the run exit non-zero (an object nothing read, a
    file nobody accepted as unread, an undetermined verdict), lower for one that does not (a gap a waiver accepted,
    which stays named; the rules that had no subject in the input, which are on nearly every run). `kind` is always
    `fail`: the gap is a problem at that level, and accepting it does not make it a different kind of result.
    """
    props: dict[str, Any] = {"classification": EVIDENCE_GAP}
    out: dict[str, Any] = {"level": level, "kind": "fail", "properties": props}
    if accepted_by:
        props["acceptedBy"] = str(accepted_by)
        out["suppressions"] = _accepted(accepted_by)
    return out


def _accepted(accepted_by: Any) -> list[dict[str, Any]]:
    """SARIF's own word for a waiver (3.27.23, 3.35): the result stays, marked accepted, so a consumer shows it as
    dismissed rather than open and a reader can still see what was waived and by whom (G520)."""
    return [{"kind": "external", "status": "accepted", "justification": f"accepted by {accepted_by}"}]


def _located_row(row: dict[str, Any], sources: list[Source], chart_path: str | None) -> dict[str, Any]:
    """A `notAudited` row with the file and line of the object it names, as the findings carry theirs."""
    line = row.get("line")
    uri, local = _where(sources, line if isinstance(line, int) else None, chart_path)
    out = {k: v for k, v in row.items() if k != "line"}
    out["uri"] = uri
    if local is not None:
        out["line"] = local
    return out


def _undetermined_at(report: Report, sources: list[Source], chart_path: str | None) -> dict[str, Any] | None:
    """The file and line of the first object that left the audit undetermined, or None when no one object did.

    An object nothing read carries its own line. A rule that declined names its object, whose line is looked up in
    the input; an object that is there twice has two lines and is given neither.
    """
    rows = [r["line"] for r in open_not_audited(report.not_audited) if isinstance(r.get("line"), int)]
    line: int | None = rows[0] if rows else None
    if line is None and report.declined:
        starts: dict[str, list[int]] = {}
        for d in load_documents(_combine(sources)):
            starts.setdefault(d.ref(), []).append(d.start_line)
        accepted = {r.get("object") for r in report.not_audited if r.get("acceptedBy")}
        named = [e["resource"] for rid in sorted(report.declined) for e in report.declined[rid]["entries"]]
        line = next((starts[n][0] for n in named if n not in accepted and len(starts.get(n, ())) == 1), None)
    if line is None:
        return None
    uri, local = _where(sources, line, chart_path)
    return {"uri": uri, **({"line": local} if local is not None else {})}


#: How many files the undetermined result points at when no one object is the reason.
MAX_UNDETERMINED_LOCATIONS = 100


def _undetermined_locations(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Where `kube-noob/undetermined` points: code scanning does not display a result with no location (G472).

    The object that left the audit undetermined; else the files that were not read; else every file that was,
    because a decline about the whole input belongs to no one of them. Never a path that is not one of those.
    """
    at = report.get("undeterminedAt")
    if isinstance(at, dict) and at.get("uri"):
        places = [at]
    elif report.get("undetermined"):
        places = [{"uri": str(u)} for u in report.get("files") or [] if u]
    else:
        places = [{"uri": str(s["file"])} for s in blocked_manifests(report)]
        places += [{"uri": u["path"]} for u in open_unread(report) if u["path"]]
    out: list[dict[str, Any]] = []
    for place in places[:MAX_UNDETERMINED_LOCATIONS]:
        uri = str(place["uri"])
        line = place.get("line")
        if uri.endswith(RENDERED_SUFFIX):  # helm's output is in no file, and its lines are lines of none
            uri, line = uri.removesuffix(RENDERED_SUFFIX) + "/Chart.yaml", None
        region = {"region": {"startLine": line}} if isinstance(line, int) else {}
        out.append({"physicalLocation": {"artifactLocation": _artifact(uri), **region}})
    return out


def _artifact(uri: str) -> dict[str, Any]:
    """A SARIF artifactLocation. An absolute path becomes a file URI; anything else is relative to the checkout,
    which is what a code-scanning upload needs to anchor the result to a file in the repository."""
    return {"uri": Path(uri).as_uri()} if uri.startswith("/") else {"uri": uri, "uriBaseId": "%SRCROOT%"}


def _not_audited_results(report: dict[str, Any], rules: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """One result per object the rules refused to read, so a SARIF consumer sees the object that was not audited
    beside the findings, and the run's invocation carries the list too (review 4, R1).

    `error` while nobody accepted it, because `audit` and `gate` exit 1 for it; `note` once an ExceptionList
    `notAudited:` entry did, because the exit code is then the verdict's and the row stays named (G281, G520)."""
    rows = [r for r in report.get("notAudited") or [] if isinstance(r, dict)]
    if not rows:
        return []
    rules[NOT_AUDITED_RULE] = {
        "id": NOT_AUDITED_RULE,
        "name": "ObjectNotAudited",
        "shortDescription": {"text": "Object not audited"},
        "fullDescription": {"text": "The rules refused to read this object, so the verdict is undetermined."},
        "help": {
            "text": (
                "The rules did not read this object, or did not read all of it (its apiVersion or kind is not "
                "one they know, its pods are in a kind with no reader, or it holds a container where the reader "
                "for its kind does not look), so the verdict is undetermined. To accept it as reviewed, add a "
                "notAudited entry to the ExceptionList (kind, apiGroup, namespace, name, with owner, reason and "
                "expiry); the row stays listed with acceptedBy."
            )
        },
        "helpUri": INFO_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["kubernetes", "coverage"]},
    }
    out = []
    for r in rows:
        accepted = f" (accepted by {r['acceptedBy']})" if r.get("acceptedBy") else ""
        uri = str(r.get("uri") or "manifests")
        artifact = _artifact(uri)
        loc: dict[str, Any] = {"artifactLocation": artifact}
        if isinstance(r.get("line"), int) and r["line"] >= 1:
            loc["region"] = {"startLine": int(r["line"])}
        key = "\x1f".join([NOT_AUDITED_RULE, uri, str(r.get("object") or ""), str(r.get("why") or "")])
        out.append(
            {
                "ruleId": NOT_AUDITED_RULE,
                "ruleIndex": list(rules).index(NOT_AUDITED_RULE),
                # With the object's location and a fingerprint, so code scanning lists it in the file view and
                # tracks it (review 5, item 10).
                **_gap("note" if r.get("acceptedBy") else "error", r.get("acceptedBy")),
                "message": {"text": f"{r.get('object')}: not audited, {r.get('why')}{accepted}"},
                "locations": [{"physicalLocation": loc}],
                "partialFingerprints": {"kubeNoob/v1": hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]},
            }
        )
    return out


def _finding_result(r: dict[str, Any], rules: dict[str, dict[str, Any]], decided: bool) -> dict[str, Any]:
    """One finding as a SARIF result, declaring its rule on first use.

    `level` is the finding's severity (`_LEVEL`), the SARIF convention a consumer ranks by, and it does not follow
    `--fail-on`. Whether THIS run failed on it is `properties.failsGate`, read from where the gate decided it
    (`failsGate` on the finding), whenever the report says what threshold was applied (`decided`) (G520).
    """
    if r["ruleId"] not in rules:
        rules[r["ruleId"]] = {
            "id": r["ruleId"],
            "name": re.sub(r"[^A-Za-z0-9]+", "", r["title"].title())[:100] or r["ruleId"],
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": r["remediation"][:1000]},
            "help": {"text": r["remediation"][:2000]},
            "helpUri": r["helpUri"],
            "defaultConfiguration": {"level": _LEVEL[r["severity"]]},
            "properties": _rule_properties(r),
        }
    loc: dict[str, Any] = {"artifactLocation": _artifact(str(r["uri"]))}
    if r.get("line"):
        loc["region"] = {"startLine": int(r["line"])}
    out: dict[str, Any] = {
        "ruleId": r["ruleId"],
        "ruleIndex": list(rules).index(r["ruleId"]),
        "level": _LEVEL[r["severity"]],
        "message": {"text": f"{r['resource']}: {r['message']}" if r["resource"] else r["message"]},
        "locations": [{"physicalLocation": loc}],
        "partialFingerprints": {"kubeNoob/v1": _fingerprint(r)},
    }
    if decided:
        out["properties"] = {"failsGate": bool(r.get("failsGate"))}
    return out


def _excepted_results(report: dict[str, Any], rules: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """The findings an ExceptionList accepted, as results SARIF marks accepted (`suppressions`), never dropped.

    They used to leave the document entirely, so a waiver left no trace in the file code scanning keeps: the alert
    simply stopped existing. Each keeps its severity as its level and names the entry in `acceptedBy`; it never
    fails the gate (G520).
    """
    out = []
    for r in report.get("exceptedFindings") or []:
        if not isinstance(r, dict):
            continue
        entry = str((r.get("exception") or {}).get("id") or "an exception")
        result = _finding_result(r, rules, decided=True)
        result["properties"] = {"failsGate": False, "acceptedBy": entry}
        result["suppressions"] = _accepted(entry)
        out.append(result)
    return out


def _invalid_exception_results(
    report: dict[str, Any], rules: dict[str, dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """An ExceptionList entry that is expired or refused, as an `error` result and a notification (G520).

    `audit` and `gate` exit 1 for one (`receipt.audit_exit_code`, the gate's failure line), and the SARIF said
    nothing: a run whose only fault was a lapsed waiver uploaded a file with no error in it, so the check passed
    on a run the command failed. Anchored to the exceptions file when the report says which file it was.
    """
    ex = report.get("exceptions")
    entries = [e for e in (ex.get("entries") or []) if isinstance(e, dict)] if isinstance(ex, dict) else []
    bad = [e for e in entries if e.get("status") != "active"]
    if not bad:
        return [], []
    rules[EXCEPTION_INVALID_RULE] = {
        "id": EXCEPTION_INVALID_RULE,
        "name": "ExceptionInvalid",
        "shortDescription": {"text": "Exception expired or refused"},
        "fullDescription": {"text": "An ExceptionList entry has expired or was refused, so the run fails."},
        "help": {
            "text": "Renew the entry with a new expiry, correct what the reason names, or remove it: "
            "`kube-noob exceptions check` lists each entry and why it was refused."
        },
        "helpUri": INFO_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {"tags": ["kubernetes", "exceptions"]},
    }
    where = str(ex.get("file") or "") if isinstance(ex, dict) else ""
    results, notes = [], []
    for e in bad:
        text = f"exception {e.get('id')} is {e.get('status')}: {e.get('reason')}"
        key = "\x1f".join([EXCEPTION_INVALID_RULE, where, str(e.get("id")), str(e.get("status"))])
        results.append(
            {
                "ruleId": EXCEPTION_INVALID_RULE,
                "ruleIndex": list(rules).index(EXCEPTION_INVALID_RULE),
                "level": "error",
                "kind": "fail",
                "properties": {"classification": WAIVER_INVALID, "exception": e.get("id"), "status": e.get("status")},
                "message": {"text": text},
                **({"locations": [{"physicalLocation": {"artifactLocation": _artifact(where)}}]} if where else {}),
                "partialFingerprints": {"kubeNoob/v1": hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]},
            }
        )
        notes.append({"level": "error", "message": {"text": text}})
    return results, notes


def sarif(report: dict[str, Any], invocation: dict[str, Any] | None = None) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    decided = "failOn" in report
    results = [_finding_result(r, rules, decided) for r in report["findings"]]
    results += _excepted_results(report, rules)
    results += _not_audited_results(report, rules)
    # `coverage`: what this run did not evaluate and did not read, as results rather than only as notifications.
    # Absent (the gate's own report) means this builder adds none, so that path is unchanged.
    cov = report.get("coverage") or {}
    results += _coverage_results(cov, rules, [str(u) for u in cov.get("uris") or [] if u])
    invalid, invalid_notes = _invalid_exception_results(report, rules)
    results += invalid
    if invalid_notes:
        invocation = {
            **(invocation or {"executionSuccessful": True}),
            "toolExecutionNotifications": [
                *((invocation or {}).get("toolExecutionNotifications") or []),
                *invalid_notes,
            ],
        }
    if report.get("notAudited"):
        invocation = {
            **(invocation or {"executionSuccessful": True}),
            "properties": {**((invocation or {}).get("properties") or {}), "notAudited": list(report["notAudited"])},
        }
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "kube-noob",
                        "version": report["tool"]["version"],
                        "informationUri": INFO_URI,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "columnKind": "unicodeCodePoints",
                **({"invocations": [invocation]} if invocation else {}),
            }
        ],
    }


def _rule_properties(r: dict[str, Any]) -> dict[str, Any]:
    """Severity and tags, and the NIST SP 800-53 controls the catalogue maps this rule to.

    The controls go in twice on purpose: `tags` is what a code-scanning UI shows and filters on, and the
    `nist-800-53` list is what a program reads without parsing a tag's prefix. A rule the catalogue maps to no
    control (and every finding that is not an audit rule: a CVE, a SAST result) has NO `nist-800-53` property --
    an empty list would read as "checked, and it maps to nothing".
    """
    from kube_noob.audit.controls import RULE_CONTROLS

    controls = list(RULE_CONTROLS.get(r["ruleId"], ()))
    props: dict[str, Any] = {
        "security-severity": _SCORE[r["severity"]],
        "tags": ["security", "kubernetes", *(f"NIST-800-53/{c}" for c in controls)],
    }
    if controls:
        props["nist-800-53"] = controls
    return props


def _caveat_notes(rep: dict[str, Any]) -> list[dict[str, Any]]:
    """The audit's assumptions and the rules that reached no verdict, as SARIF warnings (G269, G272)."""
    from kube_noob.audit.caveats import caveat_lines

    notes = [{"level": "warning", "message": {"text": str(a)}} for a in rep.get("assumptions") or []]
    notes += [{"level": "warning", "message": {"text": ln}} for ln in caveat_lines(rep.get("controlSummary") or {})]
    return notes


def _whole_run_locations(uris: list[str]) -> list[dict[str, Any]]:
    """Where a result about the run as a whole points: every input file, capped, with no region (G520).

    Code scanning shows no result without a location (G472), and a pseudo-path such as ``manifests`` is a location
    of no file, so the alert landed nowhere and could not be deduplicated against the gate's. Naming one file of
    several would say the gap belongs to that one, so it names each; with no input file it names none.
    """
    out = []
    for named in list(dict.fromkeys(uris))[:MAX_UNDETERMINED_LOCATIONS]:
        # helm's output is in no file, so its chart is named
        uri = named.removesuffix(RENDERED_SUFFIX) + "/Chart.yaml" if named.endswith(RENDERED_SUFFIX) else named
        out.append({"physicalLocation": {"artifactLocation": _artifact(uri)}})
    return out


def _coverage_results(rep: dict[str, Any], rules: dict[str, dict[str, Any]], uris: list[str]) -> list[dict[str, Any]]:
    """The rules that reached no verdict, and the files that were not read, as SARIF **results**.

    They were already on the run's invocation as ``toolExecutionNotifications``, which is where the SARIF spec puts
    what the tool wants to say about its own run. The trouble is that a notification is not a result, and the
    consumers this file is written for read ``runs[].results``: GitHub code scanning shows alerts, DefectDojo and
    the scanner operators import findings. A file carrying twelve findings and "forty-one rules were not evaluated"
    only in a notification arrives at the other end as twelve findings and nothing else -- the honest part of the
    answer destroyed at the first hop, which is the defect this product exists to refuse, one layer out from the
    verdict.

    So each one is also a result, exactly as ``notAudited`` already is (``_not_audited_results``), told apart from a
    finding by ``properties.classification: evidence-gap`` (``_gap``). They were ``kind: "review"``, which SARIF
    allows only with ``level: "none"``; ``kind: "fail"`` at a level that follows the exit code is what a consumer
    that reads levels decides correctly from (G520). The notifications
    stay, because a reader of the invocation should still see them and because removing them would be a second
    change; a consumer that reads both sees the same statement twice, which is the right failure of the two.

    Grouped by reason, not one per rule, for the reason ``grouped_reasons`` exists: a Deployment-only input leaves
    about forty rules unevaluated for six reasons, and forty near-identical alerts would be noise a reviewer mutes,
    which is how an honest signal gets switched off.
    """
    from kube_noob.audit.controls import grouped_reasons, is_out_of_scope

    every = grouped_reasons(rep.get("controlSummary") or {})
    # Two results, not one (G520). A rule whose subject is not in the input, or that does not apply on this
    # platform, is scope: a `note`. A rule that reached no verdict about something that IS here -- no CNI given for
    # the AdminNetworkPolicy in the input, no registry allowlist for its images, a reason nobody recorded -- is an
    # unknown about the input, and folding it into the scope note made it the quietest line in the file.
    groups = [(why, ids) for why, ids in every if is_out_of_scope(why)]
    undecided = [(why, ids) for why, ids in every if not is_out_of_scope(why)]
    unreadable = [u for u in rep.get("unreadable") or [] if isinstance(u, dict)]
    if not every and not unreadable:
        return []
    out: list[dict[str, Any]] = []
    where = _whole_run_locations(uris)
    if undecided:
        rules[NOT_DECIDED_RULE] = {
            "id": NOT_DECIDED_RULE,
            "name": "RulesNotDecided",
            "shortDescription": {"text": "Rules that reached no verdict about the input"},
            "fullDescription": {
                "text": "These rules had something in the input to judge and could not judge it: what they need "
                "was not given or not stated. Their controls are not evidenced by this run."
            },
            "help": {
                "text": "Give the audit what the reason names (--cni, an audit.allowedRegistries list, the object "
                "it reads beside this one) and run it again. The exit code is unchanged by these: they are listed "
                "so that an unknown about the input is not read as a pass."
            },
            "helpUri": INFO_URI,
            "defaultConfiguration": {"level": "warning"},
            "properties": {"tags": ["kubernetes", "coverage"]},
        }
        total = sum(len(ids) for _, ids in undecided)
        detail = "; ".join(f"{why}: {', '.join(ids)}" for why, ids in undecided)
        key = "\x1f".join([NOT_DECIDED_RULE, detail])
        out.append(
            {
                "ruleId": NOT_DECIDED_RULE,
                "ruleIndex": list(rules).index(NOT_DECIDED_RULE),
                # `warning`, not `error`: the audit's exit code does not count these (AGENTS.md), and a level that
                # failed a check the process passed would be the opposite disagreement.
                **_gap("warning"),
                "message": {
                    "text": f"{total} rules reached no verdict about what is in this input, so they have not "
                    f"passed -- {detail}"
                },
                **({"locations": where} if where else {}),
                "partialFingerprints": {"kubeNoob/v1": hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]},
            }
        )
    if groups:
        rules[NOT_EVALUATED_RULE] = {
            "id": NOT_EVALUATED_RULE,
            "name": "RulesNotEvaluated",
            "shortDescription": {"text": "Rules not evaluated"},
            "fullDescription": {
                "text": "These rules reached no verdict on this input: neither clean nor findings. Their controls "
                "are not evidenced by this run."
            },
            "help": {
                "text": "A rule that was not evaluated has not passed. Give the audit the objects the reason names "
                "(a whole namespace rather than one file, the Service beside the Deployment) and run it again, or "
                "accept the gap deliberately with an ExceptionList entry that records who accepted it and why. "
                "Counting these as clean is what makes a compliance score higher than the evidence supports."
            },
            "helpUri": INFO_URI,
            "defaultConfiguration": {"level": "note"},
            "properties": {"tags": ["kubernetes", "coverage"]},
        }
        # ONE result, not one per reason. A Deployment-only input leaves about forty rules unevaluated under
        # thirty-odd reasons, and thirty-three near-identical alerts are what gets a rule muted in code scanning --
        # which would switch off the honest signal more thoroughly than the notification did. The claim is about
        # this run as a whole ("it did not evaluate these"), not about thirty-three places in the file, so it is
        # one alert carrying every reason, and its fingerprint covers the whole set: the alert changes when
        # coverage changes and closes when nothing is left unevaluated.
        total = sum(len(ids) for _, ids in groups)
        detail = "; ".join(f"{why}: {', '.join(ids)}" for why, ids in groups)
        key = "\x1f".join([NOT_EVALUATED_RULE, detail])
        out.append(
            {
                "ruleId": NOT_EVALUATED_RULE,
                "ruleIndex": list(rules).index(NOT_EVALUATED_RULE),
                # `note`: a rule with no subject in the input is scope, on nearly every run, and exits 0. A rule
                # that DECLINED makes the verdict undetermined, and that is the `kube-noob/undetermined` result,
                # at `error`, beside this one -- not a louder copy of this one on every repository. A rule with a
                # subject here and no verdict is `NOT_DECIDED_RULE` above.
                **_gap("note"),
                "message": {
                    "text": f"{total} rules reached no verdict on this input, so their controls are not "
                    f"evidenced by this run -- {detail}"
                },
                **({"locations": where} if where else {}),
                "partialFingerprints": {"kubeNoob/v1": hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]},
            }
        )
    if unreadable:
        rules[NOT_READ_RULE] = {
            "id": NOT_READ_RULE,
            "name": "FileNotRead",
            "shortDescription": {"text": "File not read"},
            "fullDescription": {"text": "This file was not read, so nothing in it was audited."},
            "help": {
                "text": "The file could not be parsed or decoded. Nothing in it was audited, so a clean run over "
                "the rest of the input says nothing about it: fix the file or remove it from the input, and do not "
                "read the absence of findings for it as a pass."
            },
            "helpUri": INFO_URI,
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["kubernetes", "coverage"]},
        }
        for u in unreadable:
            path = str(u.get("path") or "")
            key = "\x1f".join([NOT_READ_RULE, path, str(u.get("why") or "")])
            out.append(
                {
                    "ruleId": NOT_READ_RULE,
                    "ruleIndex": list(rules).index(NOT_READ_RULE),
                    # `error` for a file nobody accepted: the gate exits 5 for it. `warning`, as before, for one
                    # `--skip-unreadable` accepted: the exit code is then the verdict's, and the file stays named.
                    **_gap("warning" if u.get("acceptedBy") else "error", u.get("acceptedBy")),
                    "message": {"text": f"not read: {path} ({u.get('why')})"},
                    **({"locations": [{"physicalLocation": {"artifactLocation": _artifact(path)}}]} if path else {}),
                    "partialFingerprints": {"kubeNoob/v1": hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]},
                }
            )
    return out


def sarif_of_audit(
    rep: dict[str, Any],
    *,
    fail_on: str | None = None,
    source: str | None = None,
    files: list[str] | None = None,
    exceptions_file: str | None = None,
) -> dict[str, Any]:
    """SARIF for `kube-noob audit`: the same document the gate writes, plus what this run could not see.

    A SARIF run is a list of results, and the only way a list says "nothing found" is by being empty. An audit that
    declined its cross-object rules because it was given part of a namespace, or that skipped a file it could not
    parse, produces a shorter list and nothing else -- an absence a consumer reads as a pass. So the report's
    `assumptions` and `unreadable` entries become `toolExecutionNotifications` on the run's invocation: warnings for
    what was not evaluated, errors for what was not read. `executionSuccessful` stays true, because the tool ran;
    what it could not decide is a notification, not a crash.

    From the command line (G520): ``fail_on`` is the threshold the exit code applied, so each finding says whether
    it failed the run (`failsGate`); ``source`` is the `-f` argument and ``files`` the files read from it, as the
    report names them (relative to a directory), so every uri is the one `gate` writes for the same file --
    relative to the working directory -- and a result about the whole run points at those files;
    ``exceptions_file`` anchors a result about an expired or refused exception. Without them the report's own names
    are used, as before.
    """

    def uri(name: Any) -> str:
        if source == "-" or (not name and source is None):
            return "stdin"
        if source is None:
            return str(name)
        if not name:  # a finding with no line in a directory of several files: no one file is claimed
            return uri_of(source)
        return uri_of(str(Path(source) / str(name))) if Path(source).is_dir() else uri_of(str(name))

    floor = Severity.parse(fail_on) if fail_on not in (None, "never") else None

    def finding(f: dict[str, Any]) -> dict[str, Any]:
        row = {
            "ruleId": f["ruleId"],
            "title": f["title"],
            "severity": f["severity"],
            "message": f["message"],
            "resource": f.get("resource") or "",
            "path": f.get("path") or "",
            "uri": uri(f.get("file")),
            "line": f.get("line"),
            "remediation": f.get("remediation") or "",
            "helpUri": next((c["url"] for c in f.get("citations") or [] if c.get("url")), INFO_URI),
        }
        # The same comparison `receipt.audit_exit_code` makes, so `failsGate` and the exit code cannot disagree.
        if floor is not None and Severity.parse(f["severity"]) >= floor:
            row["failsGate"] = True
        return row

    findings = [finding(f) for f in rep["findings"]]
    excepted = [{**finding(f), "exception": f.get("exception") or {}} for f in rep.get("excepted") or []]
    notes = _caveat_notes(rep)
    # The coverage record, one notification per reason: a consumer of the SARIF alone can see that the Service
    # rules never ran rather than passed (G281). Grouped, so a Deployment-only file is a few lines, not seventy.
    notes += [
        {"level": "warning", "message": {"text": f"not evaluated, {why}: {', '.join(ids)}"}}
        for why, ids in grouped_reasons(rep.get("controlSummary") or {})
    ]
    unreadable = [{**u, "path": uri(u.get("path"))} for u in rep.get("unreadable") or [] if isinstance(u, dict)]
    notes += [{"level": "error", "message": {"text": f"not read: {u['path']} ({u.get('why')})"}} for u in unreadable]
    not_audited = [{**r, "uri": uri(r.get("file"))} for r in rep.get("notAudited") or [] if isinstance(r, dict)]
    inputs = [uri(f) for f in files] if files is not None else _input_uris(rep, uri)
    ex = rep.get("exceptions")
    out = sarif(
        {
            "findings": findings,
            "tool": {"version": __version__},
            **({"failOn": fail_on} if fail_on is not None else {}),
            **({"exceptedFindings": excepted} if excepted else {}),
            **(
                {"exceptions": {**ex, **({"file": uri_of(exceptions_file)} if exceptions_file else {})}}
                if isinstance(ex, dict)
                else {}
            ),
            # `_locate` put the file and line on each row as on each finding; `uri` is what the result reads.
            "notAudited": not_audited,
            # The same two absences the notifications above carry, so they also reach `results`, which is the
            # array every SARIF consumer reads, pointing at the files this audit read.
            "coverage": {
                "controlSummary": rep.get("controlSummary") or {},
                "unreadable": unreadable,
                "uris": inputs,
            },
        },
        invocation={"executionSuccessful": True, "toolExecutionNotifications": notes},
    )
    # The audit exits 1 for an undetermined verdict (`receipt.audit_exit_code`), so its SARIF says so where the
    # gate's does, from the same predicate the exit code reads (G520). It points at the objects nobody read when
    # there are any, as the gate's does, and otherwise at every file the audit read.
    from kube_noob.receipt import audit_undetermined

    if undetermined := audit_undetermined(rep):
        rows = [r for r in not_audited if not r.get("acceptedBy")]
        where = [
            {
                "physicalLocation": {
                    "artifactLocation": _artifact(r["uri"]),
                    **({"region": {"startLine": r["line"]}} if isinstance(r.get("line"), int) else {}),
                }
            }
            for r in rows[:MAX_UNDETERMINED_LOCATIONS]
        ] or _whole_run_locations(inputs)
        _add_undetermined(out["runs"][0], f"audit undetermined: {undetermined}", where)
    if floor is not None:
        _add_withheld(out["runs"][0], rep, str(fail_on), floor, _whole_run_locations(inputs))
    return out


def _add_withheld(
    run: dict[str, Any], rep: dict[str, Any], fail_on: str, floor: Severity, locations: list[dict[str, Any]]
) -> None:
    """The findings `--min-severity` withheld from this view that still fail `--fail-on`, as one `error` result.

    The exit code counts them (`receipt.audit_exit_code`, G455) and the document had no result for them, so a
    `--min-severity critical --fail-on high` run exited 1 beside a file a code-scanning check passed (G520). The
    findings themselves are not here -- the caller asked not to see them -- so the result carries the count per
    severity and the threshold, and says how to see them.
    """
    below = (rep.get("summary") or {}).get("belowMinSeverity") or {}
    failing = {sev: int(n) for sev, n in below.items() if n and Severity.parse(sev) >= floor}
    if not failing:
        return
    total = sum(failing.values())
    named = ", ".join(f"{n} {sev}" for sev, n in failing.items())
    text = (
        f"{total} finding(s) at {fail_on} or above ({named}) were withheld from this view by --min-severity, and "
        "this run fails on them: run again without --min-severity to see them"
    )
    run["tool"]["driver"].setdefault("rules", []).append(
        {
            "id": FINDINGS_WITHHELD_RULE,
            "name": "FindingsWithheld",
            "shortDescription": {"text": "Findings withheld from the view fail the run"},
            "fullDescription": {
                "text": "--min-severity kept findings out of this view that are at --fail-on or above."
            },
            "helpUri": INFO_URI,
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["kubernetes", "coverage"]},
        }
    )
    key = "\x1f".join([FINDINGS_WITHHELD_RULE, fail_on, named])
    run["results"].append(
        {
            "ruleId": FINDINGS_WITHHELD_RULE,
            "ruleIndex": len(run["tool"]["driver"]["rules"]) - 1,
            "level": "error",
            "kind": "fail",
            "properties": {"classification": WITHHELD_BY_FILTER, "withheld": failing, "failOn": fail_on},
            "message": {"text": text},
            **({"locations": locations} if locations else {}),
            "partialFingerprints": {"kubeNoob/v1": hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]},
        }
    )
    for inv in run.get("invocations") or []:
        inv.setdefault("toolExecutionNotifications", []).append({"level": "error", "message": {"text": text}})


def _input_uris(rep: dict[str, Any], uri: Any) -> list[str]:
    """The files a report names, for a caller that did not say which it read: every file a finding or a refused
    object is in, sorted. Never a pseudo-path: with none, a result about the whole run has no location (G520)."""
    names = {str(f.get("file") or "") for f in rep.get("findings") or []} | {
        str(r.get("file") or "") for r in rep.get("notAudited") or []
    }
    names.discard("")
    return [uri(n) for n in sorted(names)]


def _cq_issue(rule: str, text: str, uri: str) -> dict[str, Any]:
    """One CodeClimate issue for something the run did not evaluate or did not read.

    `info` is GitLab's lowest severity and is the right one: this is not a defect in the code, it is a statement
    that part of the input reached no verdict. The fingerprint is over the text, so the same gap is one issue
    across pipelines and a changed gap is a new one.
    """
    return {
        "description": f"{rule}: {text}"[:2000],
        "check_name": rule,
        "fingerprint": _fingerprint({"ruleId": rule, "uri": uri, "message": text}),
        "severity": "info",
        "location": {"path": uri, "lines": {"begin": 1}},
    }


def codequality(report: dict[str, Any]) -> list[dict[str, Any]]:
    """GitLab's code quality report (a list of CodeClimate issues).

    The findings, and then what the run did not evaluate or could not read. An empty list is how GitLab's Code
    Quality widget spells "no issues", so an undetermined gate wrote `[]` and the widget said the change was
    clean -- the same empty-list-reads-as-clean failure G328 and G331 removed from the two SARIF renderers, in the
    third renderer of the same report (review class 21 again).

    These carry `severity: info` and never a blocker: the gate's exit code is what stops a pipeline, and a
    coverage gap raised as a defect would be dismissed as a false positive. Saying it at all is the point.
    """
    out = [
        {
            "description": f"{r['ruleId']} {r['resource']}: {r['message']}"[:2000],
            "check_name": r["ruleId"],
            "fingerprint": _fingerprint(r),
            "severity": _CODEQUALITY[r["severity"]],
            "location": {"path": r["uri"], "lines": {"begin": int(r.get("line") or 1)}},
        }
        for r in report["findings"]
    ]
    files = [str(f) for f in report.get("files") or [] if f]
    uri = files[0] if len(files) == 1 else "manifests"

    undetermined = str(report.get("undetermined") or "")
    if undetermined:
        out.append(_cq_issue(NOT_AUDITED_RULE, undetermined, uri))

    summary = report.get("controlSummary") or {}
    unevaluated = [r for r in summary.get("rulesNotEvaluated") or [] if isinstance(r, dict) and r.get("ruleId")]
    if unevaluated:
        named = ", ".join(str(r["ruleId"]) for r in unevaluated)
        out.append(
            _cq_issue(
                NOT_EVALUATED_RULE,
                f"{len(unevaluated)} rules reached no verdict on this input, so they are not reported as clean: "
                f"{named}",
                uri,
            )
        )

    for row in report.get("unreadable") or []:
        if not isinstance(row, dict):
            continue
        path = str(row.get("file") or row.get("path") or "")
        if path:
            out.append(_cq_issue(NOT_READ_RULE, f"not read, so nothing in it was audited: {row.get('why')}", path))

    for row in report.get("skipped") or []:
        if isinstance(row, dict) and row.get("forbidsVerdict") and row.get("file"):
            out.append(_cq_issue(NOT_READ_RULE, f"not audited: {row.get('why')}", str(row["file"])))
    return out


_MD_ESCAPE = {"&": "&amp;", "<": "&lt;", ">": "&gt;", "|": "\\|"} | {c: "\\" + c for c in "\\`*_[]!#~"}


def _cell(text: Any, limit: int = 300) -> str:
    """One line of Markdown text from untrusted input (an image name or package from a scanner report, a manifest
    path): control characters and line breaks become spaces so nothing starts a new heading or table row, HTML
    is entity-escaped and link, image, emphasis and code syntax is backslash-escaped, so a report cannot render as
    a different verdict, an image or a link in the job summary (red team, VUL1)."""
    flat = sanitize.visible_squeezed(str(text))[:limit]
    return "".join(_MD_ESCAPE.get(c, c) for c in flat)


def _annotation_data(text: Any) -> str:
    """Text for a workflow command: cleaned first (``sanitize.visible_lines``, so what the runner shows is what
    the escaping meant -- escaping first made ``%`` into ``%25`` and the cleaner then took ``ESC %2`` for an escape
    sequence), then escaped per the toolkit's rules (``%``, CR, LF), with every ``##...[`` service message broken by
    the same marker the output boundary uses (G279)."""
    out = sanitize.visible_lines(str(text), mark=True)
    out = out.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return sanitize.defuse_service_messages(out)


def _annotation(level: str, finding: dict[str, Any]) -> str:
    """One GitHub workflow command. `file`, `line`, `title` and the message are escaped per the toolkit's rules."""

    def esc(text: str, *, prop: bool = False) -> str:
        # A raw newline ends the command and an unescaped % corrupts the next escape. In a property, a comma or a
        # colon ends the property list, so those go too.
        out = _annotation_data(text)
        # In a property a comma ends the property and a colon ends the property LIST, so both go -- every colon,
        # not just a pair of them: a value ending in ":" produced `title=x:::[KN-X] ...`, and the runner then cut
        # the title and moved the colon into the message.
        return out.replace(",", "%2C").replace(":", "%3A") if prop else out

    rule = str(finding.get("ruleId") or "kube-noob")
    heading = f"{rule} {finding.get('title') or ''}".strip()
    props = [f"title={esc(heading, prop=True)}"]
    uri = str(finding.get("uri") or "")
    # Only anchor the annotation to a path a checkout could actually have. Reading from stdin gives every
    # finding the uri "-", and `file=-` asks GitHub to anchor 11 annotations to a file named "-": the runner
    # either drops them from the diff or puts them somewhere meaningless, which is worse than a repository-level
    # annotation, because the finding looks reported and is not.
    if uri and uri not in {"-", "<stdin>", "(stdin)"} and not uri.startswith("<"):
        props.insert(0, f"file={esc(uri, prop=True)}")
        line = finding.get("line")
        if isinstance(line, int) and line > 0:
            props.insert(1, f"line={line}")
    resource = str(finding.get("resource") or "")
    message = " ".join(
        part
        for part in (
            f"[{rule}]",
            resource,
            str(finding.get("message") or ""),
            f"Fix: {finding['remediation']}" if finding.get("remediation") else "",
        )
        if part
    )
    return f"::{level} {','.join(props)}::{esc(message)}"


def github_annotations(report: dict[str, Any]) -> list[str]:
    """Gate findings as GitHub workflow commands, so they appear on the pull request rather than in a log.

    Not named `annotations`: this module starts with `from __future__ import annotations`, so that name is
    already bound and a function with it shadows the feature flag -- mypy refuses it, and rightly.

    A finding is an error when it is one the gate FAILED on (`failsGate`, set where that decision was made) and a
    warning otherwise. The first version read the severity instead, which annotated an unfixable critical CVE as
    an error on a step that passed -- the gate fails on a vulnerability only when it is fixable or known
    exploited, and on a code finding only when an image ships the file. The reasons in `failures` are annotated
    too: a gate can fail with no finding at all (an expired exception, a Containerfile that would not parse), and
    those left the step red with nothing on the pull request.

    GitHub's caps decide the shape: 10 of each type per step and 50 per job (actions/toolkit,
    docs/problem-matchers.md). The eleventh annotation of a kind is dropped with no message, so a developer who
    saw ten would reasonably believe there were ten. The last slot of each kind therefore carries the count that
    was not shown and points at the SARIF and the job summary, which have all of them.
    """
    rows = [f for f in report.get("findings") or () if isinstance(f, dict)]
    reasons = [str(x) for x in report.get("failures") or () if str(x).strip()]
    # A file `--skip-unreadable` accepted is in no failure line, because the gate did not fail on it. It is still
    # a file nothing was audited from, so the pull request says so once, as a warning (G340).
    waived = [u for u in unread_rows(report) if u.get("acceptedBy")]
    if not rows and not reasons and not waived:
        return []

    def rank(f: dict[str, Any]) -> tuple[int, str, str]:
        sev = str(f.get("severity") or "info")
        order = SEVERITIES.index(sev) if sev in SEVERITIES else 0
        return (-order, str(f.get("ruleId") or ""), str(f.get("resource") or ""))

    buckets: dict[str, list[dict[str, Any]]] = {"error": [], "warning": []}
    for f in sorted(rows, key=rank):
        # `failsGate` is set where the gate DECIDED, so the annotation level matches the exit code. Deriving it
        # from severity here instead put a red cross on a green step: an unfixable critical CVE with no KEV entry
        # is at or above the floor and does not fail the gate, and nor does a code finding in an image that
        # ships nothing.
        buckets["error" if f.get("failsGate") else "warning"].append(f)
    out: list[str] = []
    # A gate can fail with no finding at all -- an expired exception, a Containerfile that would not parse, a
    # SARIF file that could not be read. Those went unannotated, so the step was red and the pull request said
    # nothing. They come first, because they are why the step failed.
    for reason in reasons[:MAX_ANNOTATIONS_PER_TYPE]:
        out.append(f"::error title=kube-noob gate::{_annotation_data(reason)}")
    if len(reasons) > MAX_ANNOTATIONS_PER_TYPE:
        out[-1] = (
            f"::error title=kube-noob gate::{len(reasons) - MAX_ANNOTATIONS_PER_TYPE + 1} more reason(s) this "
            "gate failed are not annotated; the job summary has all of them."
        )
    if waived:
        named = ", ".join(u["path"] for u in waived[:5]) + (f" and {len(waived) - 5} more" if len(waived) > 5 else "")
        out.append(
            "::warning title=kube-noob gate::"
            + _annotation_data(
                f"{len(waived)} file(s) were not read and {waived[0]['acceptedBy']} accepted that, so "
                f"nothing in them was audited: {named}"
            )
        )
    for level in ("error", "warning"):
        found = buckets[level]
        room = MAX_ANNOTATIONS_PER_TYPE - sum(1 for line in out if line.startswith(f"::{level} "))
        if not found or room <= 0:
            continue
        if len(found) <= room:
            out += [_annotation(level, f) for f in found]
            continue
        shown = found[: room - 1]
        out += [_annotation(level, f) for f in shown]
        hidden = len(found) - len(shown)
        out.append(
            f"::{level} title=kube-noob::{hidden} more {level}-level finding(s) are not annotated: GitHub shows "
            f"{MAX_ANNOTATIONS_PER_TYPE} of each kind per step. All of them are in the SARIF file and the job summary."
        )
    return out


def verdict_word(report: dict[str, Any]) -> str:
    """ "passed", "failed", or "incomplete" while the audit under the gate is undetermined."""
    if report.get("incomplete"):
        return "incomplete"
    return "passed" if report["passed"] else "failed"


def markdown(report: dict[str, Any], top: int = 25) -> str:
    # Three words, one predicate, called and never re-derived: undetermined is neither passed nor failed, and
    # the headline says which.
    verdict = verdict_word(report)
    target = _cell(report["platform"] + (f" {report['version']}" if report["version"] else ""), 60)
    lines = [
        f"## kube-noob gate {verdict}",
        "",
        f"{len(report['files'])} manifest file(s) and {len(report['containerfiles'])} Containerfile(s) checked for "
        f"{target}, failing at {report['failOn']}. kube-noob {report['tool']['version']}, offline.",
        "",
        "| Severity | Findings |",
        "|---|---|",
        *[f"| {sev} | {n} |" for sev, n in report["counts"].items()],
        "",
    ]
    if report.get("notAudited"):
        open_rows = [r for r in report["notAudited"] if not r.get("acceptedBy")]
        lines += [
            f"### Not passed: {len(open_rows)} object(s) not audited"
            if open_rows
            else f"### {len(report['notAudited'])} object(s) not audited, accepted by the exception list",
            "",
            "The rules did not read these objects"
            + (", so the verdict is undetermined, not a pass." if open_rows else "; every one is accepted."),
            "",
            *[
                f"- {_cell(str(r.get('object')), 120)}: {_cell(str(r.get('why')), 200)}"
                + (f" (accepted by {_cell(str(r['acceptedBy']), 64)})" if r.get("acceptedBy") else "")
                for r in report["notAudited"]
            ],
            "",
        ]
    unread = unread_rows(report)
    if unread:
        # Named here whether or not the flag accepted them, as `notAudited` rows are above: under
        # `--skip-unreadable` the headline is the verdict on the files that were read, and this summary did not
        # mention the others at all (G340). A waiver must never make the gap disappear.
        still_open = [u for u in unread if not u.get("acceptedBy")]
        lines += [
            f"### Not passed: {len(still_open)} file(s) not read"
            if still_open
            else f"### {len(unread)} file(s) not read, accepted by `{SKIP_UNREADABLE}`",
            "",
            "Nothing in these files was audited"
            + (
                ", so the verdict is incomplete, not a pass."
                if still_open
                else ", so the verdict above is about the files that were read and says nothing about these."
            ),
            "",
            *[
                f"- {_cell(u['path'], 200)}: {_cell(u['why'], 200)}"
                + (f" (accepted by {_cell(u['acceptedBy'], 64)})" if u.get("acceptedBy") else "")
                for u in unread
            ],
            "",
        ]
    if report["failures"]:
        why = "### Why it is incomplete" if verdict == "incomplete" else "### Why it failed"
        lines += [why, "", *[f"- {_cell(f)}" for f in report["failures"]], ""]
    if report["findings"]:
        lines += ["### Findings", "", "| Severity | Rule | Where | Finding | Admission |", "|---|---|---|---|---|"]
        for r in report["findings"][:top]:
            where = f"{r['uri']}:{r['line']}" if r.get("line") else r["uri"]
            lines.append(
                f"| {r['severity']} | {_cell(r['ruleId'], 80)} | {_cell(where)} "
                f"| {_cell(r['resource'] + ': ' + r['message'])} | {_cell(r['admission'])} |"
            )
        if len(report["findings"]) > top:
            lines.append(f"\n{len(report['findings']) - top} more in the SARIF file.")
        lines.append("")
    adm = report["admission"]
    lines += [
        f"{adm['refusedInEnforceMode']} of {len(report['findings'])} findings would be refused at admission by "
        f"`{adm['command']}`.",
        "",
    ]
    if report["excepted"]:
        lines += [f"{report['excepted']} finding(s) accepted by the exception list.", ""]
    summary = report.get("controlSummary")
    if isinstance(summary, dict) and (line := coverage_line(summary)):
        # The gate's own coverage record, in the summary a reviewer reads: a clean gate over a Deployment-only
        # change must not read as "every Service rule passed" (G281, G221).
        lines += [line, ""]
    c = report.get("code")
    if c:
        shipped = "" if c["notShipped"] is None else f", {c['notShipped']} in files no image ships"
        if c.get("shippingUnknown"):
            shipped += f", {c['shippingUnknown']} whose shipping is not known (gated as shipped)"
        lines += [
            f"Code findings from {_cell(', '.join(c['tools']), 300)}: {c['findings']} security findings{shipped}, "
            f"{c['excluded']} excluded (suppressed or fixed), {c['quality']} lint or quality results not gated.",
            "",
        ]
        lines += [f"Note: {_cell(n, 400)}" for n in c.get("notes") or []]
        if c.get("notes"):
            lines.append("")
    v = report.get("vulnerabilities")
    if v:
        lines += [
            f"Vulnerabilities in {_cell(', '.join(v['images']), 600)}: {v['reported']} reported, "
            f"{v['excludedByVex']} excluded by VEX, {v['findings']} findings, {v['fixable']} fixable, "
            f"{v['knownExploited']} known exploited.",
            "",
        ]
        lines += [f"Note: {_cell(n, 400)}" for n in v.get("ambiguous") or []]
        if v.get("ambiguous"):
            lines.append("")
    if report["knownIssues"]:
        lines += ["### Reported issues in this release (informational)", ""]
        for k in report["knownIssues"]:
            lines.append(f"- [{_cell(k['id'], 40)}]({k['url']}) ({', '.join(k['kinds'])}): {_cell(k['summary'])}")
        lines.append("")
    if report.get("skipped"):
        lines += ["### Skipped", "", *[f"- {_cell(x['file'])}: {_cell(x['why'])}" for x in report["skipped"][:50]], ""]
    if report.get("assumptions"):
        lines += ["### Assumed, or not evaluated", "", *[f"- {_cell(a, 600)}" for a in report["assumptions"]], ""]
    lines += ["### Not run", "", *[f"- {_cell(n)}" for n in report["notRun"]], ""]
    # Two sections, not one: "assumed 1.35" is how the audit read the input, and everything else is something it
    # did not read. "Assumptions" is an ALLOWLIST -- the assumed-version lines -- because a split by "is this a
    # declined rule" put a RayCluster's unaudited pods and a kind with no bundled schema under "Assumptions", as if
    # they had been read (G272).
    from kube_noob.audit.caveats import caveat_lines
    from kube_noob.audit.engine import ASSUMED_VERSION_PREFIXES

    caveats = [str(a) for a in report.get("assumptions") or []]
    assumed = [a for a in caveats if a.startswith(ASSUMED_VERSION_PREFIXES)]
    gaps = [a for a in caveats if not a.startswith(ASSUMED_VERSION_PREFIXES)]
    gaps += caveat_lines(report.get("controlSummary") or {})
    for heading, items in (("### Assumptions", assumed), ("### Not evaluated in full", gaps)):
        if not items:
            continue
        shown = items[:MD_CAVEATS]
        more = [f"- and {len(items) - MD_CAVEATS} more in the JSON report"] if len(items) > MD_CAVEATS else []
        lines += [heading, "", *[f"- {_cell(a, 1200)}" for a in shown], *more, ""]
    return sanitize.visible_lines("\n".join(lines))  # nothing that does not print reaches the file (G279)


#: How many audit caveats the Markdown summary lists before pointing at the JSON report.
MD_CAVEATS = 20


def sarif_of_gate(report: dict[str, Any]) -> dict[str, Any]:
    """The gate's SARIF: its results, and what the audit under it could not decide, as the audit's SARIF carries.

    The gate runs the same audit and dropped its caveats on the way out: a static pod the audit declined left the
    gate's SARIF, Markdown and HTML silent, and `passed: true` (G272).
    """
    notes = _caveat_notes(report)
    notes += [
        {"level": "error", "message": {"text": f"not read: {u['path']} ({u['why']})"}} for u in unread_rows(report)
    ]
    blocked = [s for s in report.get("skipped") or [] if s.get("forbidsVerdict")]
    notes += [
        {"level": "error", "message": {"text": f"not read as a manifest: {s['file']} ({s['why']})"}} for s in blocked
    ]
    # Through the same channel as an undetermined audit, so a consumer that reads only `results` or only the
    # invocation's properties sees the gap either way (G272, G325) -- and a file that could not be read is the
    # same gap: `properties.incomplete` was absent for it while the report beside it said five (G340).
    undetermined = incomplete_reason(report)
    # The coverage record G328 gave `audit --format sarif`, built here too. This is the file `scripts/ci/gate.sh`
    # uploads to code scanning, so it is the one that decides what a reviewer sees: without this it carried
    # fourteen findings and nothing else for a report whose own `controlSummary` said fifty-two rules reached no
    # verdict, and nothing at all for an input made only of kinds no rule reads. G328 fixed the audit's SARIF and
    # left its neighbour, which is review class 21 in the same function that records the lesson.
    #
    # Two keys differ from the audit's report and are normalised rather than read twice: `unreadable` rows carry
    # `file` here and `path` there, and the input uris come from `files` because a gate finding has no `file`.
    # A file the walk declined to read as a manifest (`forbidsVerdict`, G325) is a file nothing in which was
    # audited, so it is the same absence and gets the same result.
    cov_unreadable = unread_rows(report) + [
        {"path": str(s.get("file") or ""), "why": f"not read as a manifest: {s.get('why')}"} for s in blocked
    ]
    files = [str(f) for f in report.get("files") or [] if f]
    coverage = {
        "controlSummary": report.get("controlSummary") or {},
        "unreadable": cov_unreadable,
        "uris": files,
    }
    report = {**report, "coverage": coverage}
    if not notes and not undetermined:
        return sarif(report)
    invocation: dict[str, Any] = {"executionSuccessful": True, "toolExecutionNotifications": notes}
    if undetermined:
        # The incomplete state as a property of the invocation AND one `error` result, so a consumer that reads
        # only results sees it and a check that reads levels fails on it (G272, seventh review; G520).
        invocation["properties"] = {"incomplete": True, "undetermined": undetermined}
    out = sarif(report, invocation=invocation)
    if undetermined:
        _add_undetermined(out["runs"][0], f"gate incomplete: {undetermined}", _undetermined_locations(report))
    return out


def _add_undetermined(run: dict[str, Any], text: str, locations: list[dict[str, Any]]) -> None:
    """The one `kube-noob/undetermined` result, for the gate's SARIF and the audit's alike.

    An `error`: `gate` exits 1 or 5 and `audit` exits 1 for an undetermined verdict whatever `--fail-on` says, and a
    code-scanning check decides from `level`. At `note` the uploaded file left the check green on a run the command
    itself would not call a pass (G520); and `audit --format sarif` carried no such result at all, so a rule that
    declined -- which is in no other result -- reached its SARIF only as a notification.
    """
    run["tool"]["driver"].setdefault("rules", []).append(
        {
            "id": UNDETERMINED_RULE,
            "name": "AuditUndetermined",
            "shortDescription": {"text": "The audit reached no verdict on part of the input"},
            "fullDescription": {
                "text": "Something was not read: a rule declined on an object, or an object no rule audited. "
                "The gate is incomplete, not passed."
            },
            "helpUri": INFO_URI,
            "defaultConfiguration": {"level": "error"},
            "properties": {"tags": ["kubernetes", "coverage"]},
        }
    )
    # A fingerprint like every other result's, over what the alert says, so a re-run with the same gap is the same
    # alert and a changed gap is a new one (G520).
    key = "\x1f".join([UNDETERMINED_RULE, text])
    run["results"].append(
        {
            "ruleId": UNDETERMINED_RULE,
            "ruleIndex": len(run["tool"]["driver"]["rules"]) - 1,
            **_gap("error"),
            "message": {"text": text},
            **({"locations": locations} if locations else {}),
            "partialFingerprints": {"kubeNoob/v1": hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]},
        }
    )


def write(report: dict[str, Any], *, sarif_path: str | None, summary: str | None, quality: str | None) -> None:
    if sarif_path:
        # json_document: a CI step that prints the file must not run a workflow command from it (G279); the gate's
        # SARIF carries the audit's caveats and the undetermined state (G272), and goes through the same boundary.
        Path(sarif_path).write_text(json_document(sarif_of_gate(report), indent=1) + "\n", encoding="utf-8")
    if summary:
        Path(summary).write_text(markdown(report), encoding="utf-8", errors="replace")
    if quality:
        Path(quality).write_text(json_document(codequality(report), indent=1) + "\n", encoding="utf-8")
