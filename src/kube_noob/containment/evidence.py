"""`posture contain --evidence DIR` (G506): every file in an evidence directory, routed to the reader that reads it.

A collection is a directory of exports -- an audit log, a sensor's output, CloudTrail files, the audit policy --
and naming each with its own flag is where one gets left out. Here each file's kind is told by the readers
themselves, never by its name or extension: its first lines are given to the audit-log, sensor and CloudTrail
readers, and the one reader that reads every one of them is its reader; when none reads them all, the one reader
that reads some of them (`kind_of`). A CloudTrail file written as one JSON value (pretty-printed) is given to the
CloudTrail reader whole, and an audit policy is a document of kind ``Policy`` in ``audit.k8s.io``. A gzip'd file is
read as every member it holds, streamed, never expanded past a bound.

What this decides is only which reader reads a file. The reader then reads every line of it, and counts any line it
cannot read, exactly as with the file's own flag: a file whose first lines are audit events and whose later lines
are not is an audit log with unread lines, and the report is undetermined.

A file no reader reads, or more than one reads, is UNRECOGNISED, and an unrecognised file makes the report
undetermined: evidence that was not read may be exactly what would have taken a verdict away (a sensor's alert in
a format kube-noob does not know). So is a link the walk did not follow, a link that points at nothing, an entry that
is not a regular file, and a file that changed while it was read. A file is skipped only when the command reads it
as something else: one given with its own flag, or -- when no reader reads it -- one the manifests or the profile
were read from (rt17 H2: a whole `-f` directory used to excuse every log in it, which nothing had read). A file the
caller names with ``--evidence-ignore`` is skipped and listed. A second name for a file is read once.

Evidence can only take a verdict away, so a kind with no file is listed (``notSupplied``) and changes nothing.
"""

from __future__ import annotations

import fnmatch
import hashlib
import io
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO

from kube_noob import limits
from kube_noob.errors import BudgetExceeded, ConfigError

KINDS = ("audit-log", "sensor-events", "cloud-events", "audit-policy")
#: The lines a file's kind is told from; the reader it goes to then reads all of it.
SNIFF_LINES = 20
#: The most of a file (expanded, when gzip'd) read to find those lines, unless its first line is longer.
SNIFF_BYTES = 1024 * 1024
#: An audit policy is a short document; a larger file is not read as one.
MAX_POLICY = 1024 * 1024
#: The most files one command reads as evidence; past it the command is refused, never answered from some of them.
MAX_FILES = 1000
MAX_LISTED = 50
NOTE = (
    "each file's kind is told from its first lines by the one reader that reads them all; that reader then reads "
    "every line, and evidence not supplied can take nothing away"
)
REMEDY = "remove it from the directory, or name it with --evidence-ignore if it is not evidence"
NOT_SUPPLIED = {
    "audit-log": "no API audit log: nothing done through the API since collection (a command in a pod, a token used "
    "elsewhere, a change) is in the verdict",
    "sensor-events": "no runtime sensor output: nothing a sensor saw in a pod or on the wire is in the verdict",
    "cloud-events": "no CloudTrail records: no cloud role a token was exchanged for is in the verdict",
    "audit-policy": "no audit policy: what the audit log leaves unwritten cannot be told",
}


@dataclass(frozen=True)
class File:
    path: Path
    shown: str
    kind: str
    size: int
    sha256: str
    mtime_ns: int


@dataclass
class Evidence:
    files: list[File] = field(default_factory=list)
    unrecognised: list[tuple[str, str]] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)

    def of(self, kind: str) -> list[File]:
        return [f for f in self.files if f.kind == kind]

    def recheck(self) -> None:
        """After the readers: a file whose size or modification time is not what was hashed changed while it was
        read, so its digest does not say what was read and the report is undetermined (rt17 L3)."""
        for f in self.files:
            try:
                st = f.path.stat()
            except OSError as exc:
                self.unrecognised.append((f.shown, f"gone while it was read ({type(exc).__name__})"))
                continue
            if (st.st_size, st.st_mtime_ns) != (f.size, f.mtime_ns):
                self.unrecognised.append(
                    (f.shown, "it changed while it was read, so its digest is not of what was read; read it again")
                )
        self.unrecognised.sort()

    def section(self, supplied: set[str]) -> dict[str, Any]:
        """The report's ``evidence``: each file and its kind, what was not read and why, and what was not given.
        ``supplied``: the kinds given with their own flags, which are not missing."""
        have = supplied | {f.kind for f in self.files}
        missing = [k for k in KINDS if k not in have and (k != "audit-policy" or "audit-log" in have)]
        reasons = [
            f"'{shown}' could not be read as evidence: {why}; {REMEDY}" for shown, why in self.unrecognised[:MAX_LISTED]
        ]
        if len(self.unrecognised) > MAX_LISTED:
            reasons.append(f"and {len(self.unrecognised) - MAX_LISTED} more files that could not be read as evidence")
        return {
            "files": [
                {"path": f.shown, "kind": f.kind, "bytes": f.size, "sha256": f.sha256} for f in self.files[:MAX_LISTED]
            ],
            "filesWithheld": max(0, len(self.files) - MAX_LISTED),
            "unrecognised": [{"path": p, "reason": r} for p, r in self.unrecognised[:MAX_LISTED]],
            "unrecognisedWithheld": max(0, len(self.unrecognised) - MAX_LISTED),
            "skipped": [{"path": p, "reason": r} for p, r in self.skipped[:MAX_LISTED]],
            "skippedWithheld": max(0, len(self.skipped) - MAX_LISTED),
            "notSupplied": [f"{k}: {NOT_SUPPLIED[k]}" for k in missing],
            "reasons": reasons,
            "note": NOTE,
        }


def _identity(path: Path) -> tuple[int, int] | None:
    """`(st_dev, st_ino)`, or None when the filesystem gives no inode (some FUSE and SMB mounts report 0 for all):
    an identity every file shares would make every file a second name for the first (rt17 M2)."""
    try:
        st = path.stat()
    except OSError:
        return None
    return _ident(st)


def _ident(st: Any) -> tuple[int, int] | None:
    return (int(st.st_dev), int(st.st_ino)) if st.st_ino else None


def _open(path: Path) -> BinaryIO:
    """The file's bytes, or every gzip member it expands to, streamed and bounded (rt17 H1, M1)."""
    from kube_noob.containment import cloud

    fh = path.open("rb")
    gz = fh.read(2) == b"\x1f\x8b"
    fh.seek(0)
    return cloud.gunzip(fh) if gz else fh


def _whole(path: Path) -> bytes:
    """All of the file, expanded when gzip'd; refused past the CloudTrail reader's bound."""
    from kube_noob.containment import cloud

    with _open(path) as fh:
        data = fh.read(cloud.MAX_EXPANDED + 1)
    if len(data) > cloud.MAX_EXPANDED:
        raise ValueError(f"larger than {cloud.MAX_EXPANDED // (1024 * 1024)} MiB")
    return data


def _head(path: Path) -> tuple[bytes, bool]:
    """The start of the file to tell its kind from, and whether that is all of it. A first line longer than
    SNIFF_BYTES (an `EventList` written by `kubectl get --raw` is one line) is read whole, bounded (rt17 L2)."""
    from kube_noob.containment import cloud

    with _open(path) as fh:
        head = fh.read(SNIFF_BYTES)
        if head and b"\n" not in head:
            head += fh.readline(cloud.MAX_EXPANDED + 1 - len(head))
        rest = fh.read(1)
    if len(head) > cloud.MAX_EXPANDED:
        raise ValueError(f"its first line is longer than {cloud.MAX_EXPANDED // (1024 * 1024)} MiB")
    return head, not rest


def _first_lines(data: bytes, complete: bool) -> list[str]:
    """Up to SNIFF_LINES non-blank lines; a last line the read cut short is not one (``complete``: the read got all,
    or ends at a newline)."""
    text = data.decode("utf-8-sig", errors="replace")
    parts = text.split("\n")
    if not complete and not text.endswith("\n") and len(parts) > 1:
        parts = parts[:-1]
    return [p for p in parts if p.strip()][:SNIFF_LINES]


def _policy(text: str) -> bool:
    """Whether ``text`` is one document of kind Policy in audit.k8s.io: its kind, not whether it is a good one."""
    from kube_noob.containment import auditpolicy
    from kube_noob.yamlio import load_documents

    try:
        docs = load_documents(text)
    except BudgetExceeded:
        # A budget run out is the run's own refusal, never this file's (G524, rt30 M2).
        raise
    except Exception:  # noqa: BLE001 -- anything unreadable as YAML is simply not a policy
        return False
    return (
        len(docs) == 1
        and isinstance(docs[0].data, dict)
        and docs[0].data.get("kind") == "Policy"
        and docs[0].data.get("apiVersion") in auditpolicy.API_VERSIONS
    )


def kinds_of(path: Path) -> tuple[list[str], list[str]]:
    """The kinds whose reader reads every one of ``path``'s first lines, and those whose reader reads some of them."""
    from kube_noob.containment import cloud, runtime, sensors

    data, complete = _head(path)
    lines = _first_lines(data, complete)
    whole: list[str] = []
    some: list[str] = []
    if lines:
        audit = runtime.read(lines)
        if not audit.unread:
            whole.append("audit-log")
        elif audit.total or audit.events:
            some.append("audit-log")
        sensed = sensors.read(lines)
        if not sensed.unread and sensed.lines:
            whole.append("sensor-events")
        elif sensed.lines > sensed.unread:
            some.append("sensor-events")
        trail = cloud.read("\n".join(lines))
        if not trail.unread and trail.records:
            whole.append("cloud-events")
        elif trail.records:
            some.append("cloud-events")
    stripped = data.lstrip().removeprefix(b"\xef\xbb\xbf").lstrip()
    if not whole and not some and stripped[:1] in (b"{", b"["):
        trail = cloud.read((data if complete else _whole(path)).decode("utf-8-sig", errors="replace"))
        if not trail.unread and trail.records:
            whole.append("cloud-events")
    if complete and len(data) <= MAX_POLICY and _policy(data.decode("utf-8-sig", errors="replace")):
        whole.append("audit-policy")
    return whole, some


def kind_of(path: Path) -> tuple[str | None, str]:
    """The one reader for ``path``, or None and why there is none.

    The reader that reads every one of its first lines, when exactly one does. When none does, the one reader that
    reads some of them: it reads the file and counts each line it cannot read, so the report is undetermined and
    what it did read still counts (a Falco alert beside a line it cannot read is still an alert). Two readers, either
    way, and nothing can tell which the file is."""
    whole, some = kinds_of(path)
    if len(whole) == 1:
        return whole[0], ""
    if len(whole) > 1:
        return None, f"more than one reader reads it whole ({', '.join(whole)}), so its kind cannot be told"
    if len(some) == 1:
        return some[0], ""
    if len(some) > 1:
        return None, f"more than one reader reads part of it ({', '.join(some)}), so its kind cannot be told"
    if path.stat().st_size == 0:
        return None, "it is empty, so what it was meant to hold cannot be told"
    return None, (
        "no reader reads its first lines (an audit log, Falco, Tetragon, Hubble, GKE or OVN output, CloudTrail "
        "records or an audit policy)"
    )


def _digest(path: Path) -> tuple[int, str, int]:
    """Size, SHA-256 and modification time of the file as stored. A gzip'd one is also expanded to its end, so one
    that is cut short, carries bytes that are not gzip or expands past the bound is refused here, not half-way
    through a reader."""
    before = path.stat()
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        gz = fh.read(2) == b"\x1f\x8b"
        fh.seek(0)
        for chunk in iter(lambda: fh.read(SNIFF_BYTES), b""):
            digest.update(chunk)
    if gz:
        with _open(path) as fh:
            while fh.read(SNIFF_BYTES):
                pass
    return before.st_size, digest.hexdigest(), before.st_mtime_ns


def _ignored(rel: str, globs: tuple[str, ...]) -> str | None:
    name = rel.rsplit("/", 1)[-1]
    return next((g for g in globs if fnmatch.fnmatchcase(rel, g) or fnmatch.fnmatchcase(name, g)), None)


def gather(
    given: list[str],
    *,
    flagged: dict[str, str],
    inputs: dict[str, str],
    written: str | None = None,
    ignore: tuple[str, ...] = (),
) -> Evidence:
    """The evidence in each file or directory ``given``.

    ``flagged``: a file given with its own flag (and which), skipped so it is read once. ``inputs``: the manifests
    and the profile (a directory covers the files `-f` reads from it), skipped only when no reader reads the file:
    a log beside the manifests was never read as one. ``written``: the --fix output, which may not be evidence (the
    run would overwrite what it read, rt17 M3). ``ignore``: globs, matched against a file's path under the directory
    and against its name, of files the caller says are not evidence."""
    from kube_noob.gate import loads_as_manifest, walk

    out = Evidence()
    flagged_ids = {i: what for spelt, what in flagged.items() if (i := _identity(Path(spelt))) is not None}
    input_ids: dict[tuple[int, int], str] = {}
    for spelt, what in inputs.items():
        p = Path(spelt)
        if p.is_dir():
            for f in walk(p)[0]:
                if loads_as_manifest(f) and (i := _identity(f)) is not None:
                    input_ids[i] = what
        elif (i := _identity(p)) is not None:
            input_ids[i] = what
    written_id = _identity(Path(written)) if written else None
    candidates: list[tuple[Path, str, str]] = []
    for root in given:
        r = Path(root)
        if r.is_dir():
            files, gaps = walk(r, any_dangling=True)
            candidates += [(f, str(r / f.relative_to(r)), f.relative_to(r).as_posix()) for f in files]
            for g, why in gaps:
                shown = str(r / g.relative_to(r))
                if (glob := _ignored(g.relative_to(r).as_posix(), ignore)) is not None:
                    out.skipped.append((shown, f"ignored by --evidence-ignore '{glob}'"))
                else:
                    out.unrecognised.append((shown, why))
        elif r.is_file():
            candidates.append((r, root, r.name))
        else:
            raise ConfigError(f"--evidence names a file or a directory of evidence: {root}")
    if len(candidates) > MAX_FILES:
        raise ConfigError(f"--evidence holds {len(candidates)} files, more than {MAX_FILES}; name fewer directories")
    seen: dict[tuple[int, int], str] = {}
    for path, shown, rel in candidates:
        limits.check_time(f"sorting the evidence ({shown})", evidence=True)
        ident = _identity(path)
        if written_id is not None and ident == written_id:
            raise ConfigError(f"--fix would overwrite '{shown}', which --evidence reads; write the fix elsewhere")
        if (glob := _ignored(rel, ignore)) is not None:
            out.skipped.append((shown, f"ignored by --evidence-ignore '{glob}'"))
            continue
        if ident is not None and (given_as := flagged_ids.get(ident)) is not None:
            out.skipped.append((shown, f"{given_as}, not evidence"))
            continue
        if ident is not None and (first := seen.get(ident)) is not None:
            out.skipped.append((shown, f"another name for '{first}', read once"))
            continue
        if ident is not None:
            seen[ident] = shown
        try:
            kind, why = kind_of(path)
            if kind is not None:
                size, sha, mtime = _digest(path)
        except (OSError, ValueError) as exc:
            out.unrecognised.append((shown, f"not readable ({' '.join(str(exc).split())[:200]})"))
            continue
        if kind is None:
            if ident is not None and (read_as := input_ids.get(ident)) is not None:
                out.skipped.append((shown, f"{read_as}, not evidence"))
            else:
                out.unrecognised.append((shown, why))
            continue
        out.files.append(File(path, shown, kind, size, sha, mtime))
    out.unrecognised.sort()
    return out


def lines(f: File, encoding: str) -> Iterator[str]:
    """Every line of an audit log or a sensor file, gzip'd or not, split as its own flag's text-mode read splits it
    (on newlines only, rt8 F6), streamed."""
    with io.TextIOWrapper(_open(f.path), encoding=encoding, errors="replace", newline=None) as fh:
        yield from limits.timed_lines(fh, f"reading the evidence {f.shown}")


def text(f: File) -> str:
    return _whole(f.path).decode("utf-8-sig", errors="replace")


def raw(f: File) -> bytes:
    """A CloudTrail file's bytes, expanded and bounded as `--cloud-events` reads them."""
    return _whole(f.path)


__all__ = ["KINDS", "Evidence", "File", "gather", "kind_of", "kinds_of", "lines", "raw", "text"]
