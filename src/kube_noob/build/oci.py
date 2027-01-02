"""Read a built image from an OCI image layout on disk (``skopeo copy docker://<image> oci:<dir>``, ``podman save
--format oci-dir``, ``buildah push <image> oci:<dir>``) and look for credentials in its config, history and layers.

Nothing is extracted: each layer is read as a tar stream in memory, every blob is checked against its digest, and
reading stops at fixed budgets (bytes, files, layers). A file deleted by a later layer is still in the layer that
added it, so a credential there is reported with the layer that deleted it. Values are never returned, only their
kind, path, layer and a masked preview.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import posixpath
import re
import tarfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import IO, Any

from kube_noob import gojson
from kube_noob.build import secrets
from kube_noob.build.filecaps import RECORD

MAX_MANIFEST = 4_000_000
MAX_LAYERS = 200
MAX_MEMBERS = 500_000
MAX_FILE_READ = 1_048_576  # bytes of one file that are scanned
MAX_SCANNED = 256 * 1_048_576  # bytes of file content scanned per image
MAX_UNPACKED = 4 * 1024 * 1_048_576  # uncompressed layer bytes read per image
_DIGEST = re.compile(r"^sha256:([a-f0-9]{64})\Z")
_INDEX_TYPES = {"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json"}
_TEXT_SUFFIX = re.compile(
    r"\.(?:env|ya?ml|json|properties|conf|cfg|ini|toml|sh|bash|txt|xml|npmrc|pypirc|netrc|pem|key|py|js|ts|rb|go|"
    r"java|config)$|(?:^|/)(?:\.[\w-]{2,30}rc|config|credentials|[\w.-]{0,40}secret[\w.-]{0,40})$",
    re.I,
)


class LayoutError(ValueError):
    """Not an OCI layout, a blob that does not match its digest, or a budget exceeded before anything was read."""


@dataclass
class ImageScan:
    manifest: str
    user: str
    env_names: list[str]
    labels: dict[str, str]
    layers: int
    hits: list[dict[str, Any]] = field(default_factory=list)
    config_hits: list[dict[str, Any]] = field(default_factory=list)
    not_read: list[str] = field(default_factory=list)
    #: Files that were looked at in part, or not because of their size. Who asks for every credential has to know
    cut: list[str] = field(default_factory=list)
    files: int = 0
    scanned_bytes: int = 0
    #: Where a credential is -> what is the same for the same value in this run. For `credentials`, and never shown
    same: dict[tuple[str, int, int, str], str] = field(default_factory=dict, repr=False)

    def keep(self, hit: secrets.Hit) -> None:
        self.config_hits.append(hit.as_dict())
        self.same[hit.where, 0, hit.line or 0, hit.kind] = hit.same

    def as_dict(self) -> dict[str, Any]:
        return {
            "manifest": self.manifest,
            "user": self.user or "(empty: root)",
            "envNames": self.env_names,
            "labels": self.labels,
            "layers": self.layers,
            "files": self.files,
            "scannedBytes": self.scanned_bytes,
            "layerSecrets": self.hits,
            "configSecrets": self.config_hits,
            "notRead": self.not_read,
        }


class _Counting(io.RawIOBase):
    """A read-only stream that hashes the bytes that pass through it."""

    def __init__(self, raw: IO[bytes]) -> None:
        self.raw, self.sha = raw, hashlib.sha256()

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        data = self.raw.read(len(b))
        self.sha.update(data)
        n = len(data)
        b[:n] = data
        return n


class _Budgeted(io.RawIOBase):
    def __init__(self, raw: IO[bytes], budget: list[int]) -> None:
        self.raw, self.budget = raw, budget

    def readable(self) -> bool:
        return True

    def readinto(self, b: Any) -> int:
        if self.budget[0] <= 0:
            raise LayoutError("uncompressed size budget reached")
        data = self.raw.read(min(len(b), self.budget[0]))
        self.budget[0] -= len(data)
        n = len(data)
        b[:n] = data
        return n


def _blob_path(root: Path, digest: Any) -> Path:
    m = _DIGEST.match(str(digest))
    if not m:
        raise LayoutError(f"unsupported or malformed digest {str(digest)[:80]!r}")
    path = root / "blobs" / "sha256" / m.group(1)
    if path.is_symlink() or not path.is_file():
        raise LayoutError(f"blob {digest} is missing or not a regular file")
    return path


def _small_blob(root: Path, digest: Any) -> bytes:
    path = _blob_path(root, digest)
    if path.stat().st_size > MAX_MANIFEST:
        raise LayoutError(f"blob {digest} is larger than {MAX_MANIFEST} bytes")
    data = path.read_bytes()
    if "sha256:" + hashlib.sha256(data).hexdigest() != digest:
        raise LayoutError(f"blob {digest} does not match its digest")
    return data


#: The fields read of each part of an image, as the image specification spells them.
_FIELDS = {
    "index": ("manifests", "annotations"),
    "manifest": ("config", "layers", "annotations"),
    "image config": ("config", "history", "rootfs", "os", "architecture"),
    "descriptor": ("digest", "mediaType", "platform", "annotations"),
    "platform": ("os", "architecture", "variant"),
    "config of the image config": ("User", "Env", "Entrypoint", "Cmd", "Labels", "WorkingDir", "Volumes"),
}


def _odd(o: object, what: str) -> list[str]:
    """Why a runtime reads ``o`` differently from this: see `kube_noob.gojson` (G641)."""
    bad = gojson.odd(o, _FIELDS[what])
    return [f"the {what} writes {', '.join(bad)} twice or in another spelling, and a runtime reads both"] if bad else []


def _json(data: bytes, what: str) -> dict[str, Any]:
    try:
        doc = gojson.loads(data)
    except (ValueError, RecursionError) as exc:
        raise LayoutError(f"{what} is not JSON") from exc
    if not isinstance(doc, dict):
        raise LayoutError(f"{what} is not a JSON object")
    return doc


def _pick(root: Path, index: dict[str, Any], platform: str | None, depth: int = 0) -> dict[str, Any]:
    manifests = [m for m in index.get("manifests") or [] if isinstance(m, dict)]
    if not manifests:
        raise LayoutError("index.json lists no manifests")
    want_os, _, want_arch = (platform or "linux/amd64").partition("/")
    chosen = None
    for m in manifests:
        p = m.get("platform") if isinstance(m.get("platform"), dict) else {}
        if not p or (p.get("os") == want_os and p.get("architecture") == want_arch):
            chosen = m
            break
    chosen = chosen or manifests[0]
    if chosen.get("mediaType") in _INDEX_TYPES:
        if depth > 2:
            raise LayoutError("image indexes nested too deeply")
        return _pick(root, _json(_small_blob(root, chosen.get("digest")), "image index"), platform, depth + 1)
    return chosen


def _opener(media: str, raw: IO[bytes]) -> IO[bytes]:
    if media.endswith("+gzip") or media.endswith(".tar.gzip") or media.endswith("tar+gzip"):
        return gzip.GzipFile(fileobj=raw)  # type: ignore[return-value]
    if media.endswith("+zstd"):
        try:
            from compression import zstd  # type: ignore[import-not-found]  # Python 3.14+

            return zstd.ZstdFile(raw)  # type: ignore[no-any-return]
        except ImportError:
            try:
                import zstandard  # type: ignore[import-not-found]

                return zstandard.ZstdDecompressor().stream_reader(raw)  # type: ignore[no-any-return]
            except ImportError as exc:
                raise LayoutError("zstd layer: needs Python 3.14 or the zstandard package") from exc
    return raw


def _norm(name: str) -> str:
    while name.startswith(("./", "/")):
        name = name[2:] if name.startswith("./") else name[1:]
    return str(PurePosixPath("/" + name)).lstrip("/")


def scan(layout: Path, platform: str | None = None) -> ImageScan:
    root = layout
    marker = root / "oci-layout"
    if not marker.is_file() or not (root / "index.json").is_file():
        raise LayoutError(f"{layout} is not an OCI image layout (no oci-layout and index.json)")
    if (root / "index.json").stat().st_size > MAX_MANIFEST:
        raise LayoutError("index.json is too large")
    index = _json((root / "index.json").read_bytes(), "index.json")
    desc = _pick(root, index, platform)
    manifest = _json(_small_blob(root, desc.get("digest")), "manifest")
    raw_desc = manifest.get("config")
    config_desc: dict[str, Any] = raw_desc if isinstance(raw_desc, dict) else {}
    config = _json(_small_blob(root, config_desc.get("digest")), "image config")
    raw_cfg = config.get("config")
    cfg: dict[str, Any] = raw_cfg if isinstance(raw_cfg, dict) else {}
    env = [e for e in cfg.get("Env") or [] if isinstance(e, str)]
    raw_labels = cfg.get("Labels")
    labels = {str(k): str(v) for k, v in raw_labels.items()} if isinstance(raw_labels, dict) else {}
    out = ImageScan(
        manifest=str(desc.get("digest")),
        user=str(cfg.get("User") or ""),
        env_names=[e.split("=", 1)[0] for e in env][:200],
        labels=dict(list(labels.items())[:100]),
        layers=0,
    )
    out.not_read += [
        *_odd(manifest, "manifest"),
        *_odd(config, "image config"),
        *_odd(raw_cfg, "config of the image config"),
    ]
    for e in env:
        name, _, value = e.partition("=")
        for hit in secrets.scan_text(f"{name}={value}", f"config Env {name}"):
            out.keep(hit)
    for k, v in labels.items():
        for hit in secrets.scan_text(f"{k}={v}", f"config Labels {k}"):
            out.keep(hit)
    history = [h for h in config.get("history") or [] if isinstance(h, dict)]
    for n, h in enumerate(history[:500], 1):
        created = str(h.get("created_by") or "")[:20_000]
        for hit in secrets.scan_text(created, f"history #{n}"):
            out.keep(hit)

    layers = [x for x in manifest.get("layers") or [] if isinstance(x, dict)]
    out.not_read += sorted({why for x in layers for why in _odd(x, "descriptor")})
    if len(layers) > MAX_LAYERS:
        out.not_read.append(f"{len(layers) - MAX_LAYERS} layers after the first {MAX_LAYERS}")
        layers = layers[:MAX_LAYERS]
    out.layers = len(layers)
    unpacked = [MAX_UNPACKED]
    scanned = [MAX_SCANNED]
    found: dict[str, list[dict[str, Any]]] = {}
    deleted: dict[str, int] = {}
    for li, layer in enumerate(layers, 1):
        try:
            _scan_layer(root, li, layer, out, unpacked, scanned, found, deleted)
        except LayoutError as exc:
            out.not_read.append(f"layer {li}: {exc}")
        except (tarfile.TarError, OSError, EOFError) as exc:
            out.not_read.append(f"layer {li}: not a readable tar ({type(exc).__name__})")
    for path, rows in found.items():
        for row in rows:
            later = [n for p, n in deleted.items() if (p == path or path.startswith(p + "/")) and n > row["layer"]]
            if later:
                row["deletedInLayer"] = min(later)
                row["note"] = (
                    f"deleted in layer {min(later)}, still in layer {row['layer']}: anyone who pulls the "
                    "image can read it"
                )
            out.hits.append(row)
    out.hits.sort(key=lambda h: (h["layer"], h["where"]))
    out.scanned_bytes = MAX_SCANNED - scanned[0]
    return out


def _settings(name: str, size: int) -> bool:
    """A small file without an ending and not where programs are: `/app/settings` is often one of settings."""
    top, _, _ = name.partition("/")
    return "." not in name.rpartition("/")[2] and 0 < size <= 65_536 and top not in _PROGRAMS


#: Folders of an image where a file without an ending is a program, or belongs to a package
_PROGRAMS = {"bin", "sbin", "lib", "lib64", "usr", "proc", "sys", "dev", "boot", "var"}


def _scan_layer(
    root: Path,
    li: int,
    layer: dict[str, Any],
    out: ImageScan,
    unpacked: list[int],
    scanned: list[int],
    found: dict[str, list[dict[str, Any]]],
    deleted: dict[str, int],
) -> None:
    digest = str(layer.get("digest"))
    media = str(layer.get("mediaType") or "application/vnd.oci.image.layer.v1.tar")
    if "nondistributable" in media or "foreign" in media:
        out.not_read.append(f"layer {li}: foreign layer, not in the layout")
        return
    path = _blob_path(root, digest)
    with path.open("rb") as fh:
        counted = _Counting(fh)  # hashes the stored bytes as they are read
        stream = io.BufferedReader(_Budgeted(_opener(media, io.BufferedReader(counted)), unpacked))
        members = 0
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for member in tar:
                members += 1
                if members > MAX_MEMBERS:
                    out.not_read.append(f"layer {li}: files after the first {MAX_MEMBERS}")
                    break
                name = _norm(member.name)
                base = name.rsplit("/", 1)[-1]
                if base.startswith(".wh."):
                    parent = name.rsplit("/", 1)[0] if "/" in name else ""
                    target = parent if base == ".wh..wh..opq" else f"{parent}/{base[4:]}".lstrip("/")
                    deleted.setdefault(target, li)
                    continue
                if not member.isfile():
                    continue
                out.files += 1
                kind = secrets.name_kind(name)
                texty = kind is not None or bool(_TEXT_SUFFIX.search(name)) or _settings(name, member.size)
                if texty and (member.size > MAX_FILE_READ or scanned[0] <= 0):
                    out.cut.append(f"layer {li}: /{name}, after its first {MAX_FILE_READ:,} bytes")
                if not texty or member.size > 16 * MAX_FILE_READ or scanned[0] <= 0:
                    if kind:
                        found.setdefault(name, []).append(
                            {"kind": kind, "where": f"/{name}", "layer": li, "preview": "****"}
                        )
                    continue
                f = tar.extractfile(member)
                if f is None:
                    continue
                data = f.read(min(MAX_FILE_READ, scanned[0]))
                scanned[0] -= len(data)
                if data[:2] in (b"\xff\xfe", b"\xfe\xff"):  # as Windows writes text
                    data = data.decode("utf-16", "replace").encode()
                if b"\x00" in data[:8192]:
                    if kind:
                        found.setdefault(name, []).append(
                            {"kind": kind, "where": f"/{name}", "layer": li, "preview": "****"}
                        )
                    continue
                hits = secrets.scan_text(data.decode("utf-8", "replace"), f"/{name}", assignments=True, limit=51)
                if len(hits) > 50:
                    out.cut.append(f"layer {li}: /{name}, after 50 credentials")
                if hits:
                    for h in hits[:50]:
                        found.setdefault(name, []).append({**h.as_dict(), "layer": li})
                        out.same[h.where, li, h.line or 0, h.kind] = h.same
                elif kind:
                    found.setdefault(name, []).append(
                        {"kind": kind, "where": f"/{name}", "layer": li, "preview": "****"}
                    )
        while counted.read(1 << 20):  # finish the hash over the rest of the blob
            pass
    # the digest covers the stored (compressed) bytes: compare it with what was read
    expected = digest.split(":", 1)[1]
    got = counted.sha.hexdigest()
    if got != expected:
        found_now = [k for k, v in found.items() if any(h["layer"] == li for h in v)]
        for k in found_now:
            found[k] = [h for h in found[k] if h["layer"] != li]
        raise LayoutError("does not match its digest; its findings were dropped")


# ------------------------------------------------------------------------------------ the image's own filesystem (G515)

#: Paths kept in the final view of one image; past this the view is incomplete and says so.
MAX_PATHS = 500_000
#: Symbolic links followed while resolving one path, as the kernel's own limit (path_resolution(7): 40).
MAX_HOPS = 40
MAX_LINK = 4096  # bytes of a link's target that Linux takes (PATH_MAX)
MAX_FOLLOWED = 10_000_000  # parts of paths looked at to follow the links of one image
MAX_UNPACK_HOPS = 255  # the same while a layer is unpacked (containerd/continuity, fs/path.go)
#: Bytes of the files a reader asks for by name, for one image. An rpm database of 500 packages has 60 MB.
MAX_KEPT = 256 * 1_048_576
#: Where a shell lives in an image that has one. An image with none of them is distroless for this purpose.
SHELL_PATHS = ("bin/sh", "bin/bash", "bin/ash", "bin/dash", "bin/busybox", "usr/bin/sh", "usr/bin/bash")


#: What a reader wants of the file at a path: nothing, all of it, or what a function makes of the open file
Keep = Callable[[str], "bool | Callable[[IO[bytes]], bytes]"]


@dataclass
class ImageFiles:
    """What an image's filesystem holds once every layer is applied in order, whiteouts honoured: the files (path ->
    whether any execute bit is set), the directories, the symbolic links, and the image's ENTRYPOINT and CMD.

    ``digests`` is every digest this image is known by: each index walked to its manifest, the manifest, and the
    config (the image ID a runtime may report instead of a digest). ``not_read`` names what could not be read; a
    view with anything in it is incomplete, and an absence from it proves nothing."""

    manifest: str
    digests: frozenset[str]
    entrypoint: tuple[str, ...]
    cmd: tuple[str, ...]
    files: dict[str, bool] = field(default_factory=dict)
    dirs: set[str] = field(default_factory=set)
    links: dict[str, str] = field(default_factory=dict)
    not_read: list[str] = field(default_factory=list)
    layers: int = 0
    #: `os/architecture[/variant]` from the index, "" when the layout names none.
    platform: str = ""
    #: The layout directory it was read from: every platform of one layout shares it.
    source: str = ""
    #: The rest is only filled for a reader that asked for it (`each(keep=...)`): USER, PATH, WORKDIR and the history of
    #: the config, (mode, uid, gid, size) of each file and directory, and what the files it named hold.
    user: str = ""
    path: str = ""
    cwd: str = ""
    #: Whether the config sets PATH at all: an empty one is not the same as none.
    path_set: bool = False
    #: The names of every variable the config sets
    env: frozenset[str] = frozenset()
    history: tuple[str, ...] = ()
    #: The config's labels, and the annotations of the manifest and of each index that led to it.
    labels: dict[str, str] = field(default_factory=dict)
    annotations: dict[str, str] = field(default_factory=dict)
    meta: dict[str, tuple[int, int, int, int]] = field(default_factory=dict)
    kept: dict[str, bytes] = field(default_factory=dict)
    #: The value of a few variables of the config, by the name the reader gave
    values: dict[str, str] = field(default_factory=dict)
    #: The file capabilities of each file that has some, as they are written; None where a second name of the file (a
    #: hard link) has none in its layer, and the runtime then decides
    caps: dict[str, bytes | None] = field(default_factory=dict)
    #: Of the paths a reader asked to follow: every (layer, size, what `keep` made of it) it had, first layer first
    was: dict[str, list[tuple[int, int, bytes]]] = field(default_factory=dict)
    #: The ports the config names, and the digest of each layer unpacked, which no compression changes
    ports: tuple[str, ...] = ()
    #: The paths of its VOLUME lines
    volumes: tuple[str, ...] = ()
    diff_ids: tuple[str, ...] = ()
    #: The layer each file is from, the first is 1; and, for a reader that asked for it, the SHA-256 of what it holds
    layer_of: dict[str, int] = field(default_factory=dict)
    hashes: dict[str, bytes] = field(default_factory=dict)
    #: What following its links has found so far, for as long as they stay as they are; and what is left to do of it for
    #: the layers
    walk: _Walk | None = field(default=None, repr=False, compare=False)
    unpacking: list[int] = field(default_factory=lambda: [MAX_FOLLOWED], repr=False, compare=False)

    @property
    def complete(self) -> bool:
        return not self.not_read

    def resolve(self, path: str) -> str | None:
        """``path`` with every symbolic link in it followed inside the image, as the kernel would in the container's
        root; None past :data:`MAX_HOPS` links (a loop)."""
        if self.walk is None:
            self.walk = _Walk(self.links.get, MAX_HOPS, [MAX_FOLLOWED])
        return self.walk.at(path)

    def has_file(self, path: str) -> bool:
        """Whether ``path`` names a file in the image once links are followed. False says only that this view does
        not hold it: read it with :attr:`complete`."""
        resolved = self.resolve(path)
        return resolved is not None and resolved in self.files

    @property
    def has_shell(self) -> bool:
        return any(self.has_file(p) for p in SHELL_PATHS)


class _Walk:
    """Follows the links in paths, and keeps where each folder leads, so that many files of one folder cost it once.
    ``most`` is how many links one path may have, as the kernel or a runtime counts them. ``work`` is shared by all that
    is asked of one image: a small layer can hold links that take hours."""

    def __init__(self, link: Callable[[str], str | None], most: int, work: list[int]) -> None:
        self.link, self.most, self.work = link, most, work
        #: a path as it is written -> where it leads and how many links that took; None past the most
        self.known: dict[str, tuple[str, int] | None] = {}
        #: every place that was looked at and held no link: one that comes there later changes what is known
        self.plain: set[str] = set()

    def forget(self) -> None:
        self.known.clear()
        self.plain.clear()

    def at(self, path: str) -> str | None:
        where, hops = "", 0
        written = ""
        for part in path.split("/"):
            if part in {"", "."}:
                continue
            written += f"/{part}"
            if written not in self.known:
                self._pay(1 + len(written) // 128)
                self.known[written] = self._step(where, hops, [part])
            found = self.known[written]
            if found is None:
                return None
            where, hops = found
        return where

    def _pay(self, much: int) -> None:
        self.work[0] -= much
        if self.work[0] < 0:
            raise LayoutError("its links take too long to follow")

    def _step(self, start: str, hops: int, parts: list[str]) -> tuple[str, int] | None:
        """From a folder that is resolved along some parts, the last first."""
        done = start.split("/") if start else []
        while parts:
            part = parts.pop()
            self._pay(1 + len(done) // 16)
            if part == "..":
                if done:
                    done.pop()
                continue
            here = "/".join([*done, part])
            target = self.link(here)
            if target is None:
                self.plain.add(here)
                done.append(part)
                continue
            hops += 1
            if hops > self.most:
                return None
            if target.startswith("/"):
                done = []
            parts += [p for p in target.split("/") if p not in {"", "."}][::-1]
        return "/".join(done), hops


def _words(value: Any) -> tuple[str, ...]:
    return tuple(str(v) for v in value if isinstance(v, str)) if isinstance(value, list) else ()


def _fs_name(name: str) -> str:
    """A tar member's name as a path under the image root: `..` cannot climb out of it, `.` and `//` are folded."""
    return posixpath.normpath("/" + name).lstrip("/")


def _leaves(
    root: Path,
    index: dict[str, Any],
    chain: tuple[str, ...],
    out: list[tuple[dict[str, Any], tuple[str, ...]]],
    odd: list[str],
) -> None:
    odd += _odd(index, "index")
    for m in index.get("manifests") or []:
        if not isinstance(m, dict):
            continue
        odd += [*_odd(m, "descriptor"), *_odd(m.get("platform"), "platform")]
        digest = str(m.get("digest"))
        if m.get("mediaType") in _INDEX_TYPES:
            if len(chain) >= 3:
                raise LayoutError("image indexes nested too deeply")
            _leaves(root, _json(_small_blob(root, digest), "image index"), (*chain, digest), out, odd)
        else:
            out.append((m, (*chain, digest)))


def filesystems(layout: Path) -> list[ImageFiles]:
    """The final filesystem of every image in an OCI layout (the format `build audit --image-layout` reads), one per
    platform, read offline from its layers in order: a whiteout (`.wh.NAME`) removes NAME and everything under it
    from the layers below, an opaque whiteout (`.wh..wh..opq`) everything below in its directory, and a directory, a
    file or a link replaces what a lower layer had at that path (OCI image spec, layer.md). No platform is guessed:
    each is read, and the caller picks by the digest a pod ran and the architecture of its node. An attestation, or
    an entry for an unknown or non-Linux platform, is not an image a pod runs and is left out; a layout with nothing
    else is refused. Each layer is checked against its digest; one that does not match, or that cannot be read, is
    named in ``not_read`` and that view is incomplete. Bounded as :func:`scan` is, and by :data:`MAX_PATHS`."""
    return list(each(layout))


def each(
    layout: Path,
    keep: Keep | None = None,
    platform: str | None = None,
    absent: list[str] | None = None,
    others: list[str] | None = None,
    variables: tuple[str, ...] = (),
    trace: Callable[[str], bool] | None = None,
    hashed: bool = False,
) -> Iterator[ImageFiles]:
    """:func:`filesystems` one image at a time, so that a reader of many holds one.

    With ``keep``, each file's mode, owner and size are kept too, and the content of the files it says yes to, or what
    the function it gives makes of them, up to :data:`MAX_KEPT` for the image. A file a later layer deleted stays in
    ``kept`` and is no longer in ``files``.
    ``variables`` are the ones of the config whose value is kept, and ``trace`` says of which paths every layer's own
    file is told (:attr:`ImageFiles.was`), the ones a later layer deletes or replaces included. ``hashed`` also takes
    the SHA-256 of each file.
    ``platform`` is the one to read, an entry without a platform included. An image whose manifest is not in the layout,
    as Docker leaves the platforms it did not pull, is named in ``absent`` when a list is given, else refused.
    An image for another operating system is left out, and named in ``others`` when a list is given."""
    root = layout
    if not (root / "oci-layout").is_file() or not (root / "index.json").is_file():
        raise LayoutError(f"{layout} is not an OCI image layout (no oci-layout and index.json)")
    if (root / "index.json").stat().st_size > MAX_MANIFEST:
        raise LayoutError("index.json is too large")
    leaves: list[tuple[dict[str, Any], tuple[str, ...]]] = []
    odd: list[str] = []
    top = _json((root / "index.json").read_bytes(), "index.json")
    _leaves(root, top, (), leaves, odd)
    found = False
    left_out: list[str] = []
    for desc, chain in leaves:
        plat = desc.get("platform")
        named = ""
        if isinstance(plat, dict):
            os_, arch, variant = _platform(plat)
            named = f"{os_}/{arch}" + (f"/{variant}" if variant else "")
            # BuildKit's provenance and SBOM statements are for `unknown/unknown`, which no node is. What only calls
            # itself one in an annotation is an image a node would run.
            if os_ != "linux" or arch in {"", "unknown"}:
                left_out.append(f"{chain[-1]} ({named})")
                notes = desc.get("annotations")
                said = isinstance(notes, dict) and notes.get("vnd.docker.reference.type") == "attestation-manifest"
                if others is not None and not (said and "unknown" in (os_, arch)):
                    others.append(named)
                continue
        if platform and named not in ("", platform) and not named.startswith(f"{platform}/"):
            left_out.append(f"{chain[-1]} ({named})")
            continue
        m = _DIGEST.match(str(desc.get("digest")))
        if absent is not None and m and not (root / "blobs" / "sha256" / m[1]).exists():
            absent.append(named or chain[-1])
            continue
        found = True
        out = _filesystem(root, desc, chain, named, str(layout), keep, variables, trace, hashed)
        out.not_read += odd
        # `crane push --index` pushes the layout's own list as the index of the image.
        out.annotations |= _pairs(top.get("annotations"))
        yield out
    if not found:
        why = ", ".join(left_out[:5]) or "no manifests"
        raise LayoutError(f"{layout} holds no Linux image a pod could run: {why}")


def _platform(p: dict[str, Any]) -> tuple[str, str, str]:
    """(os, architecture, variant) as containerd takes them (containerd/platforms, database.go): in any case, by the
    other names of an architecture, and its own system where none is named."""
    # Go lowers a capital I with a dot to a plain i, and Python to an i and a dot.
    os_, arch, variant = (str(p.get(k) or "").replace("\u0130", "i").lower() for k in ("os", "architecture", "variant"))
    also = {"x86_64": "amd64", "x86-64": "amd64", "aarch64": "arm64", "i386": "386"}
    if arch in ("armhf", "armel"):
        return os_ or "linux", "arm", "v7" if arch == "armhf" else "v6"
    return os_ or "linux", also.get(arch, arch), variant


def _pairs(v: object) -> dict[str, str]:
    return {str(k): str(x) for k, x in v.items()} if isinstance(v, dict) else {}


def _filesystem(
    root: Path,
    desc: dict[str, Any],
    chain: tuple[str, ...],
    platform: str,
    source: str,
    keep: Keep | None,
    variables: tuple[str, ...],
    trace: Callable[[str], bool] | None,
    hashed: bool = False,
) -> ImageFiles:
    manifest = _json(_small_blob(root, desc.get("digest")), "manifest")
    raw_desc = manifest.get("config")
    config_desc: dict[str, Any] = raw_desc if isinstance(raw_desc, dict) else {}
    config = _json(_small_blob(root, config_desc.get("digest")), "image config")
    raw_cfg = config.get("config")
    cfg: dict[str, Any] = raw_cfg if isinstance(raw_cfg, dict) else {}
    out = ImageFiles(
        manifest=str(desc.get("digest")),
        digests=frozenset({*chain, str(config_desc.get("digest"))}),
        entrypoint=_words(cfg.get("Entrypoint")),
        cmd=_words(cfg.get("Cmd")),
        platform=platform,
        source=source,
        not_read=[
            *_odd(manifest, "manifest"),
            *_odd(raw_desc, "descriptor"),
            *_odd(config, "image config"),
            *_odd(raw_cfg, "config of the image config"),
        ],
    )
    if keep:
        out.user = str(cfg.get("User") or "")
        out.cwd = str(cfg.get("WorkingDir") or "")
        # The runtime takes the last of two.
        paths = [e[5:] for e in _words(cfg.get("Env")) if e.startswith("PATH=")]
        out.path, out.path_set = paths[-1] if paths else "", bool(paths)
        out.env = frozenset(e.partition("=")[0] for e in _words(cfg.get("Env")))
        pairs = (e.partition("=") for e in _words(cfg.get("Env")))
        out.values = {name: value for name, _, value in pairs if name in variables}
        steps = [h for h in config.get("history") or [] if isinstance(h, dict)]
        out.history = tuple(str(h.get("created_by") or "")[:20_000] for h in steps[:500])
        out.labels = _pairs(cfg.get("Labels"))
        out.ports = tuple(sorted(_pairs(cfg.get("ExposedPorts")))[:1000])
        out.volumes = tuple(sorted(_pairs(cfg.get("Volumes")))[:1000])
        rootfs = config.get("rootfs")
        out.diff_ids = _words(rootfs.get("diff_ids")) if isinstance(rootfs, dict) else ()
        for held in (*(_json(_small_blob(root, d), "image index") for d in chain[:-1]), manifest):
            out.annotations |= _pairs(held.get("annotations"))
    layers = [x for x in manifest.get("layers") or [] if isinstance(x, dict)]
    out.not_read += sorted({why for x in layers for why in _odd(x, "descriptor")})
    if len(layers) > MAX_LAYERS:
        out.not_read.append(f"{len(layers) - MAX_LAYERS} layers after the first {MAX_LAYERS}")
        layers = layers[:MAX_LAYERS]
    out.layers = len(layers)
    unpacked = [MAX_UNPACKED]
    for li, layer in enumerate(layers, 1):
        try:
            _apply_layer(root, li, layer, out, unpacked, keep, trace, hashed)
        except LayoutError as exc:
            out.not_read.append(f"layer {li}: {exc}")
        except (tarfile.TarError, OSError, EOFError) as exc:
            out.not_read.append(f"layer {li}: not a readable tar ({type(exc).__name__})")
    return out


_NONE: Any = object()


def _apply_layer(
    root: Path,
    li: int,
    layer: dict[str, Any],
    out: ImageFiles,
    unpacked: list[int],
    keep: Keep | None,
    trace: Callable[[str], bool] | None,
    hashed: bool = False,
) -> None:
    digest = str(layer.get("digest"))
    media = str(layer.get("mediaType") or "application/vnd.oci.image.layer.v1.tar")
    if "nondistributable" in media or "foreign" in media:
        raise LayoutError("foreign layer, not in the layout")
    path = _blob_path(root, digest)
    gone: set[str] = set()  # NAME of `.wh.NAME`: it and everything under it, in the layers below
    opaque: set[str] = set()  # a directory whose children in the layers below are gone
    files: dict[str, bool] = {}
    dirs: set[str] = set()
    links: dict[str, str] = {}
    meta: dict[str, tuple[int, int, int, int]] = {}
    kept: dict[str, bytes] = {}
    hashes: dict[str, bytes] = {}
    caps: dict[str, bytes | None] = {}
    links_of: dict[str, int] = {}  # each name of a file with several -> its place in `shared`
    shared: list[Any] = []  # what such a file has: its capabilities, None where they may be lost, or nothing
    room = MAX_KEPT - sum(len(v) for v in out.kept.values())
    too_large: list[str] = []
    lost: list[str] = []  # what a runtime would refuse, or do in an order this does not follow

    def link(p: str) -> str | None:
        """The link at a path as it is at this point of the layer."""
        if p in links or p in files or p in dirs:
            return links.get(p)
        target = out.links.get(p)
        if target is None:
            return None
        parts = p.split("/")
        heads = ["/".join(parts[:n]) for n in range(1, len(parts) + 1)]
        return None if gone.intersection(heads) or opaque.intersection(["", *heads[:-1]]) else target

    walk = _Walk(link, MAX_UNPACK_HOPS, out.unpacking)

    def place(p: str) -> str:
        """Where a member goes: every runtime follows the links in its folder first (containerd, pkg/archive/tar.go),
        so bin/su in a layer over bin -> usr/bin writes usr/bin/su."""
        folder, _, last = p.rpartition("/")
        if not folder:
            return p
        at = walk.at(folder)
        if at is None:
            lost.append(f"layer {li}: the links in the folder of /{p} have no end")
            return p
        return f"{at}/{last}".lstrip("/")

    with path.open("rb") as fh:
        counted = _Counting(fh)
        whole = _Counting(_opener(media, io.BufferedReader(counted)))
        stream = io.BufferedReader(_Budgeted(whole if hashed else whole.raw, unpacked))  # type: ignore[arg-type]
        members = 0
        with tarfile.open(fileobj=stream, mode="r|") as tar:
            for member in tar:
                members += 1
                if members > MAX_MEMBERS:
                    raise LayoutError(f"more than {MAX_MEMBERS} files")
                name = place(_fs_name(member.name))
                gone_link = name in links or name in out.links or name.rpartition("/")[2].startswith(".wh.")
                if gone_link or (member.issym() and name in walk.plain):
                    walk.forget()
                parent, _, base = name.rpartition("/")
                if base == ".wh..wh..opq":
                    opaque.add(parent)
                elif base.startswith(".wh."):
                    gone.add(f"{parent}/{base[4:]}".lstrip("/"))
                elif not name:
                    continue  # the root itself
                elif member.isdir():
                    links.pop(name, None)
                    files.pop(name, None)
                    dirs.add(name)
                elif member.issym():
                    files.pop(name, None)
                    if len(member.linkname) >= MAX_LINK:
                        lost.append(f"layer {li}: the link /{name} is longer than a path can be")
                        continue
                    links[name] = member.linkname
                elif member.isfile() or member.islnk():
                    links.pop(name, None)
                    files[name] = bool(member.mode & 0o111)
                if name in dirs and not member.isdir():
                    lost.append(f"layer {li}: /{name} is a folder in it and then something else")
                if keep is None or not name or member.issym() or base.startswith(".wh."):
                    continue
                meta[name] = (member.mode, member.uid, member.gid, member.size)
                if name in files:
                    held_caps = member.pax_headers.get(RECORD)
                    raw = held_caps.encode("utf-8", "surrogateescape") if held_caps is not None else None
                    links_of.pop(name, None)
                    caps.pop(name, None)
                    if member.islnk():
                        # One file with several names: what a link says is written to all of them.
                        first = place(_fs_name(member.linkname))
                        if first not in links_of:
                            links_of[first] = len(shared)
                            shared.append(caps.get(first, _NONE) if first in files else out.caps.get(first, _NONE))
                        links_of[name] = links_of[first]
                        if raw is not None or shared[links_of[first]] is not _NONE:
                            shared[links_of[first]] = raw
                    elif raw is not None:
                        caps[name] = raw
                wants = keep(name) if name in files else False
                if hashed and name in files and member.islnk():
                    source = place(_fs_name(member.linkname))
                    if (same := hashes.get(source, out.hashes.get(source))) is not None:
                        hashes[name] = same
                body: Any = None
                if hashed and name in files and not member.islnk():
                    raw_body = tar.extractfile(member)
                    body = _Counting(raw_body) if raw_body is not None else None
                if wants is False:
                    if body is not None:
                        hashes[name] = _rest_of(body)
                    continue
                size = member.size if wants is True else 0
                # What a layer writes anew takes the place of what was kept of the file: each layer of an image that
                # installs something has the whole database of packages again.
                before = len(kept.get(name, out.kept.get(name, b"")))
                if member.islnk():
                    source = place(_fs_name(member.linkname))
                    held = kept.get(source, out.kept.get(source))
                    if held is None:
                        too_large.append(name)
                    else:
                        kept[name] = held
                elif size > room + before:
                    too_large.append(name)
                else:
                    stream_of = io.BufferedReader(body) if body is not None else tar.extractfile(member)
                    kept[name] = b"" if stream_of is None else stream_of.read() if wants is True else wants(stream_of)
                    room += before - len(kept[name])
                if body is not None:
                    hashes[name] = _rest_of(body)
        while hashed and stream.read(1 << 20):  # and the one of the layer unpacked
            pass
        while counted.read(1 << 20):  # finish the hash over the rest of the blob
            pass
    if counted.sha.hexdigest() != digest.split(":", 1)[1]:
        raise LayoutError("does not match its digest; its files were not applied")
    if hashed:
        named = out.diff_ids[li - 1] if li <= len(out.diff_ids) else ""
        if named and named != (real := f"sha256:{whole.sha.hexdigest()}"):
            out.diff_ids = (*out.diff_ids[: li - 1], real, *out.diff_ids[li:])
            out.not_read.append(f"layer {li}: is not the one the image's config names, and a runtime refuses it")
    # What this layer puts at a path replaces what was there below: a directory over a link or a file, a file or a
    # link over a directory (and everything under it). A directory over a directory merges.
    gone |= {d for d in dirs if d in out.links or d in out.files}
    gone |= {p for p in (*files, *links) if p in out.dirs}
    if gone or opaque:
        _remove_below(out, gone, opaque)
    for p in files:
        out.links.pop(p, None)
    for p in links:
        out.files.pop(p, None)
    out.files.update(files)
    out.links.update(links)
    for p in files:
        out.kept.pop(p, None)
        out.caps.pop(p, None)
        out.hashes.pop(p, None)
        out.layer_of[p] = li
    linked = {name: held for name, n in links_of.items() if (held := shared[n]) is not _NONE}
    out.caps.update(caps | linked)
    for p in filter(trace, meta.keys() & files.keys()) if trace else ():
        out.was.setdefault(p, []).append((li, meta[p][3], kept.get(p, b"")))
    out.meta.update(meta)
    out.kept.update(kept)
    out.hashes.update(hashes)
    out.not_read += [
        f"layer {li}: /{p} was not read: too large, or a link to a file that was not" for p in too_large[:10]
    ]
    out.not_read += dict.fromkeys(lost[:10])
    out.dirs |= dirs
    out.walk = None  # its links are others now
    if len(out.files) + len(out.links) + len(out.dirs) > MAX_PATHS:
        raise LayoutError(f"the image holds more than {MAX_PATHS} paths; the rest were not kept")


def _rest_of(body: _Counting) -> bytes:
    """The SHA-256 of a file that a reader may have read a part of."""
    while body.read(1 << 20):
        pass
    return body.sha.digest()


def _remove_below(out: ImageFiles, gone: set[str], opaque: set[str]) -> None:
    """Remove from the layers below each path in ``gone`` with everything under it, and everything under each
    directory in ``opaque``. One pass over the view, each path checked by its own ancestors."""
    if "" in opaque:
        out.files.clear()
        out.links.clear()
        out.dirs.clear()
        out.meta.clear()
        return

    def removed(p: str) -> bool:
        parts = p.split("/")
        for n in range(1, len(parts) + 1):
            head = "/".join(parts[:n])
            if head in gone or (n < len(parts) and head in opaque):
                return True
        return False

    for view in (out.files, out.links):
        for p in [p for p in view if removed(p)]:
            del view[p]
    out.dirs -= {d for d in out.dirs if removed(d)}
    for p in [p for p in out.meta if removed(p)]:
        del out.meta[p]
