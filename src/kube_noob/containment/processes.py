"""What ran in each reviewed pod, against what its image and its manifest say should run (G515).

Dropping a new binary into a running container and executing it is a step of almost every container intrusion (MITRE
ATT&CK T1105 Ingress Tool Transfer, then T1059.004 Unix Shell). No manifest shows it, and no audit log does. A sensor
that records every exec does, and kube-noob reads it offline next to the image the pod was meant to run.

Read: Tetragon's `process_exec` events, one JSON object per line from its export file or `export-stdout`, as the
Tetragon API defines them (https://tetragon.io/docs/reference/grpc-api/, `ProcessExec` in
https://github.com/cilium/tetragon/blob/main/api/v1/tetragon/tetragon.proto): `process_exec.process.binary` (the
absolute path of the executed binary), `.arguments`, `.start_time`, `.flags`, `.pod.namespace`, `.pod.name`,
`.pod.container.name`, `.pod.container.image.id` (the registry path and its sha256) and `.image.name`, and
`.binary_properties.file` (set when the binary is a memfd or shared-memory file, or was deleted from the disk), and
the immediate parent at `process_exec.parent.binary` -- not under `process`. Falco has no stock rule that fires on
every exec (`spawned_process` is a macro, not a rule), so it cannot export this ledger without a rule the operator
writes; its alerts are read by `containment.sensors` as before.

What each workload is held to, per container:

- **expected**: the manifest's `command` (else the image's ENTRYPOINT, else `args` or the image's CMD), its exec
  probes and lifecycle hooks; and, when `--image-layout` supplies the image the pod ran, every file in that image.
- **drift that takes RC-1 away** (undetermined, never proven): a binary that is not in the image (layout given and
  read whole); a binary run from a writable path (`/tmp`, `/dev/shm`, `/var/tmp`, an emptyDir mount) or from memory
  or a deleted file; a shell or network tool in a container declared readOnlyRootFilesystem or whose image has no
  shell; a binary whose path Tetragon did not record whole; a pod that ran an image other than the digest its
  manifest pins.
- **listed only**: a shell or network tool anywhere else; an image referenced by tag only, or one the runtime named
  by an ID no layout links to a digest (not compared, which is not a pass); a container the spec does not name; a
  reviewed workload with no process seen while other pods have some (silence is not a clean bill).

Evidence only takes a verdict away: a pod that ran only what was expected changes nothing.
"""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from kube_noob.build.oci import ImageFiles
    from kube_noob.containment.model import Edge

BASIS = "Tetragon process_exec events against the image and the manifest, as read by kube_noob.containment.processes"
NOTE = "a pod with no process seen is not a pod where nothing ran: the sensor may not export it"
#: Distinct (pod, container, binary) records kept; the rest are counted and leave the report undetermined.
MAX_KEYS = 50_000
MAX_LISTED = 50
#: Parents kept per record.
MAX_PARENTS = 5

#: Paths a container can write to whatever its image holds (emptyDir mounts are added per container).
WRITABLE = ("/tmp/", "/dev/shm/", "/var/tmp/")  # noqa: S108 - paths inside a container, compared, never opened
SHELLS = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh", "mksh", "busybox"})
NET_TOOLS = frozenset({"nc", "ncat", "netcat", "socat", "curl", "wget", "telnet", "ssh", "scp", "nmap", "tftp"})
#: Interpreters counted as a tool only when handed code on the command line (`python -c`, `perl -e`).
_INTERPRETER = re.compile(r"^(?:python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|node|nodejs|lua[0-9.]*)\Z")
_INLINE = frozenset({"-c", "-e", "-E", "-r", "--eval", "-p", "--print"})
#: Where a bare command word is looked up in an image (the default PATH of most base images).
_PATH = ("usr/local/sbin", "usr/local/bin", "usr/sbin", "usr/bin", "sbin", "bin")
_DIGEST = re.compile(r"sha256:[a-f0-9]{64}")


@dataclass(frozen=True)
class Exec:
    """One `process_exec` event in a pod."""

    ns: str
    pod: str
    container: str
    binary: str
    at: str
    parent: str
    image_id: str
    image_name: str
    inline: bool
    #: Why the binary is not a file on the disk ("a memfd file", "deleted"), "" when it is.
    fileless: str
    #: Tetragon says the path was truncated or could not be read.
    unrecorded: bool


@dataclass
class Ran:
    count: int = 0
    first: str = ""
    last: str = ""
    parents: set[str] = field(default_factory=set)
    images: set[str] = field(default_factory=set)
    image_names: set[str] = field(default_factory=set)
    inline: bool = False
    fileless: str = ""
    unrecorded: bool = False


@dataclass
class Ledger:
    """Every exec in a pod, by (namespace, pod, container, binary). Order-free: times are kept as min and max, sets
    are sorted when written out, so the same events in another order give the same ledger."""

    ran: dict[tuple[str, str, str, str], Ran] = field(default_factory=dict)
    events: int = 0
    #: Execs that name no pod: the node's own processes, not a pod's.
    host: int = 0
    #: Execs not kept past :data:`MAX_KEYS`.
    dropped: int = 0

    def add(self, e: Exec) -> None:
        self.events += 1
        if not (e.ns and e.pod):
            self.host += 1
            return
        key = (e.ns, e.pod, e.container, e.binary)
        r = self.ran.get(key)
        if r is None:
            if len(self.ran) >= MAX_KEYS:
                self.dropped += 1
                return
            r = self.ran[key] = Ran()
        r.count += 1
        if e.at:
            r.first = min(r.first, e.at) if r.first else e.at
            r.last = max(r.last, e.at)
        if e.parent and (len(r.parents) < MAX_PARENTS or e.parent in r.parents):
            r.parents.add(e.parent)
        if e.image_id:
            r.images.add(e.image_id)
        if e.image_name:
            r.image_names.add(e.image_name)
        r.inline = r.inline or e.inline
        r.fileless = max(r.fileless, e.fileless)
        r.unrecorded = r.unrecorded or e.unrecorded

    @property
    def reasons(self) -> list[str]:
        if not self.dropped:
            return []
        return [
            f"{self.dropped} process event(s) past the first {MAX_KEYS} distinct binaries per pod were not kept: "
            "what they ran is not in the verdict"
        ]


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _obj(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def exec_of(event: dict[str, Any], at: str, k8s: Any) -> Exec | None:
    """An :class:`Exec` from the body of a `process_exec` event, or None when it has no process. ``k8s`` checks a
    namespace or pod name as Kubernetes writes one (the sensors module's)."""
    process = event.get("process")
    if not isinstance(process, dict):
        return None
    pod = _obj(process.get("pod"))
    container = _obj(pod.get("container"))
    image = _obj(container.get("image"))
    parent = _obj(event.get("parent"))
    props = process.get("binary_properties")
    file = props.get("file") if isinstance(props, dict) else None
    fileless = ""
    if isinstance(file, dict):
        where = _text(file.get("path"))
        fileless = f"a file not on the disk ({where or 'no path'})"
    binary = _text(process.get("binary"))
    flags = set(_text(process.get("flags")).split())
    args = _text(process.get("arguments")).split()
    return Exec(
        ns=k8s(pod.get("namespace")),
        pod=k8s(pod.get("name")),
        container=_text(container.get("name")),
        binary=binary or "(no path recorded)",
        at=_text(process.get("start_time")) or at,
        parent=_text(parent.get("binary")),
        image_id=_text(image.get("id")),
        image_name=_text(image.get("name")),
        inline=bool(args) and args[0] in _INLINE,
        fileless=fileless,
        unrecorded=not binary or bool(flags & {"truncFilename", "errorFilename"}),
    )


# ------------------------------------------------------------------------------------------------------ judging


def _containers(spec: dict[str, Any]) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for key in ("initContainers", "containers", "ephemeralContainers"):
        items = spec.get(key)
        for c in items if isinstance(items, list) else []:
            if isinstance(c, dict) and isinstance(c.get("name"), str):
                out.setdefault(c["name"], c)
    return out


def _exec_command(handler: Any) -> str:
    run = handler.get("exec") if isinstance(handler, dict) else None
    cmd = run.get("command") if isinstance(run, dict) else None
    return str(cmd[0]) if isinstance(cmd, list) and cmd and isinstance(cmd[0], str) else ""


def _declared(c: dict[str, Any]) -> dict[str, str]:
    """command word -> where the manifest declares it (a probe, a lifecycle hook)."""
    out: dict[str, str] = {}
    for key in ("livenessProbe", "readinessProbe", "startupProbe"):
        word = _exec_command(c.get(key))
        if word:
            out.setdefault(word, "probe")
    life = c.get("lifecycle")
    for key in ("postStart", "preStop"):
        word = _exec_command(life.get(key)) if isinstance(life, dict) else ""
        if word:
            out.setdefault(word, "lifecycle hook")
    return out


def _entry(c: dict[str, Any], image: ImageFiles | None) -> str:
    """The first word the container runs, as Kubernetes builds it; "" when it cannot be known from what was given."""
    command, args = c.get("command"), c.get("args")
    if isinstance(command, list) and command and isinstance(command[0], str):
        return command[0]
    if image is None:
        return ""
    if image.entrypoint:
        return image.entrypoint[0]
    if isinstance(args, list) and args and isinstance(args[0], str):
        return args[0]
    return image.cmd[0] if image.cmd else ""


def _matches(binary: str, word: str, image: ImageFiles | None) -> bool:
    """Whether ``binary`` (an absolute path) is what the command word ``word`` runs."""
    if not word:
        return False
    if "/" in word:
        if posixpath.normpath(word) == binary:
            return True
        return image is not None and image.resolve(word) == image.resolve(binary)
    if posixpath.basename(binary) == word:
        return True
    if image is None:
        return False
    target = image.resolve(binary)
    return target is not None and any(image.resolve(f"{d}/{word}") == target for d in _PATH)


def _tool(binary: str, inline: bool) -> str:
    base = posixpath.basename(binary)
    if base in SHELLS:
        return "a shell"
    if base in NET_TOOLS:
        return "a network tool"
    if inline and _INTERPRETER.match(base):
        return "an interpreter handed code on its command line"
    return ""


def _empty_dirs(spec: dict[str, Any], c: dict[str, Any]) -> list[str]:
    vols = spec.get("volumes")
    empty = {
        v.get("name")
        for v in (vols if isinstance(vols, list) else [])
        if isinstance(v, dict) and isinstance(v.get("emptyDir"), dict)
    }
    mounts = c.get("volumeMounts")
    return sorted(
        str(m["mountPath"]).rstrip("/") + "/"
        for m in (mounts if isinstance(mounts, list) else [])
        if isinstance(m, dict) and m.get("name") in empty and isinstance(m.get("mountPath"), str)
    )


def _digest(ref: str) -> str:
    found = _DIGEST.search(ref)
    return found.group(0) if found else ""


def _read_only(c: dict[str, Any]) -> bool:
    sc = c.get("securityContext")
    return isinstance(sc, dict) and sc.get("readOnlyRootFilesystem") is True


@dataclass
class _Finding:
    kind: str
    container: str
    pod: str
    binary: str
    what: str
    decides: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "container": self.container,
            "pod": self.pod,
            "binary": self.binary,
            "what": self.what,
            "decides": self.decides,
        }


def _classify(
    binary: str,
    r: Ran,
    c: dict[str, Any] | None,
    spec: dict[str, Any],
    image: ImageFiles | None,
    cname: str,
    pod: str,
) -> tuple[str, list[_Finding]]:
    """Where one binary a container ran came from, and the drift it shows."""
    out: list[_Finding] = []

    def add(kind: str, what: str, decides: bool) -> None:
        out.append(_Finding(kind, cname, pod, binary, what, decides))

    entry, declared, writable, read_only = "", {}, list(WRITABLE), False
    if c is None:
        add("unnamed-container", f"ran in container '{cname or '(none named)'}', which the spec does not name", False)
    else:
        entry, declared = _entry(c, image), _declared(c)
        writable = [*WRITABLE, *_empty_dirs(spec, c)]
        read_only = _read_only(c)
    origin = "not compared"
    hooks = [where for word, where in declared.items() if _matches(binary, word, image)]
    if _matches(binary, entry, image):
        origin = "the entrypoint"
    elif hooks:
        origin = "a " + hooks[0]
    elif image is not None and image.complete:
        origin = "the image" if image.has_file(binary) else "not in the image"
    if r.unrecorded:
        add("unrecorded-path", "Tetragon did not record this binary's path whole", True)
    elif origin == "not in the image" and image is not None:
        add("not-in-image", f"a binary not in its image ({image.manifest}) ran", True)
    if r.fileless:
        add("fileless", f"ran from {r.fileless}", True)
    spot = next((p for p in writable if binary.startswith(p)), "")
    if spot:
        add("writable-path", f"ran from {spot.rstrip('/')}, which the container can write to", True)
    tool = _tool(binary, r.inline)
    # An entrypoint that is a shell, or a shell script, runs a shell as part of what it is.
    shell_entry = posixpath.basename(entry) in SHELLS or entry.endswith(".sh")
    declared_here = origin in {"the entrypoint", "a probe", "a lifecycle hook"}
    if tool and not declared_here and not (tool == "a shell" and shell_entry):
        why = ""
        if read_only:
            why = "declared readOnlyRootFilesystem"
        elif image is not None and image.complete and not image.has_shell:
            why = "whose image has no shell"
        text = f"{tool} ran in a container whose entrypoint is {entry or 'not known'}"
        add("shell-or-tool", f"{text}, {why}" if why else text, bool(why))
    return origin, out


#: How informative each origin is, worst first: a workload's binary takes the worst its pods gave it.
_FROM_RANK = ("not in the image", "not compared", "the image", "a lifecycle hook", "a probe", "the entrypoint")


def judge(
    ledger: Ledger,
    named: list[tuple[str, Any]],
    images: list[ImageFiles],
    *,
    digest: str,
) -> tuple[dict[str, list[Edge]], dict[str, Any]]:
    """The RC-1 edges each reviewed workload's process drift puts on it, and the report's `processes` section."""
    from kube_noob import attack_paths as ap
    from kube_noob.containment import runtime
    from kube_noob.containment.model import Edge, Source

    w = runtime._Workloads(named)
    site_of = dict(named)
    reviewed = {ap._ns(site.obj) for _, site in named}
    by_digest: dict[str, ImageFiles] = {}
    for img in images:
        for d in img.digests:
            by_digest.setdefault(d, img)
    used: set[str] = set()
    findings: dict[str, list[_Finding]] = {}
    binaries: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}
    pods: dict[str, set[str]] = {}
    unmatched: set[str] = set()
    out_of_scope = 0
    images_seen: dict[tuple[str, str, str], set[str]] = {}
    for (ns, pod, cname, binary), r in sorted(ledger.ran.items()):
        owners = w.of_pod(ns, pod)
        if not owners:
            if ns in reviewed:
                unmatched.add(f"{ns}/{pod}")
            else:
                out_of_scope += 1
            continue
        for ref in owners:
            pods.setdefault(ref, set()).add(f"{ns}/{pod}")
            images_seen.setdefault((ref, pod, cname), set()).update(r.images)
            site = site_of[ref]
            c = _containers(site.spec).get(cname)
            found = findings.setdefault(ref, [])
            # The image this container ran: the layout whose digests hold what the runtime reported, else the one the
            # manifest pins when the runtime reported nothing.
            ran_digests = {_digest(i) or i for i in r.images}
            pinned = _digest(str(c.get("image", ""))) if c else ""
            image = next((by_digest[d] for d in sorted(ran_digests) if d in by_digest), None)
            if image is None and not ran_digests and pinned:
                image = by_digest.get(pinned)
            if image is not None:
                used.add(image.manifest)
            origin, rows = _classify(binary, r, c, site.spec, image, cname, f"{ns}/{pod}")
            found.extend(rows)
            kinds = [f.kind for f in rows]
            entry_row = binaries.setdefault(ref, {}).setdefault(
                (cname, binary),
                {
                    "path": binary,
                    "container": cname,
                    "count": 0,
                    "first": "",
                    "last": "",
                    "parents": set(),
                    "from": [],
                    "drift": set(),
                },
            )
            entry_row["count"] += r.count
            if r.first:
                entry_row["first"] = min(entry_row["first"], r.first) if entry_row["first"] else r.first
            entry_row["last"] = max(entry_row["last"], r.last)
            entry_row["parents"] |= r.parents
            entry_row["from"].append(origin)
            entry_row["drift"] |= set(kinds)
    # (d) per container of each pod: the image it ran against the one its manifest names.
    for (ref, pod, cname), ran in sorted(images_seen.items()):
        site = site_of[ref]
        c = _containers(site.spec).get(cname)
        if c is None:
            continue
        ns = ap._ns(site.obj)
        named_image = str(c.get("image", ""))
        pinned = _digest(named_image)
        found = findings.setdefault(ref, [])
        if not pinned:
            found.append(
                _Finding(
                    "tag-only",
                    cname,
                    f"{ns}/{pod}",
                    "",
                    f"the manifest names image '{named_image}' by tag only: the digest the pod ran could not be "
                    "compared with it",
                    False,
                )
            )
            continue
        if not ran:
            found.append(
                _Finding(
                    "not-compared", cname, f"{ns}/{pod}", "", "the sensor named no image for this container", False
                )
            )
            continue
        known = by_digest.get(pinned)
        for image_id in sorted(ran):
            got = _digest(image_id)
            if not got:
                found.append(
                    _Finding("not-compared", cname, f"{ns}/{pod}", "", f"the runtime named image '{image_id}'", False)
                )
            elif got == pinned or (known is not None and got in known.digests):
                continue
            elif "@" in image_id:
                found.append(
                    _Finding(
                        "other-image",
                        cname,
                        f"{ns}/{pod}",
                        "",
                        f"the pod ran {image_id}, not the {pinned} its manifest pins",
                        True,
                    )
                )
            else:
                # A bare image ID is the config's digest, not the manifest's: only a layout links the two.
                found.append(
                    _Finding(
                        "not-compared",
                        cname,
                        f"{ns}/{pod}",
                        "",
                        f"the runtime named the image by its ID {image_id}, which no --image-layout links to {pinned}",
                        False,
                    )
                )
    edges: dict[str, list[Edge]] = {}
    workloads: list[dict[str, Any]] = []
    for ref in sorted(set(findings) | set(binaries)):
        rows = sorted(
            findings.get(ref, []),
            key=lambda f: (not f.decides, f.kind, f.container, f.binary, f.pod, f.what),
        )
        # One edge per container, binary and kind: the path is the same however many pods took it.
        firsts: dict[tuple[str, str, str], _Finding] = {}
        for f in rows:
            if f.decides:
                firsts.setdefault((f.kind, f.container, f.binary), f)
        for (kind, cname, binary), f in sorted(firsts.items()):
            what = f"{binary}: {f.what}" if binary else f.what
            dst = f"running:{kind} in container {cname} (pod {f.pod}): {what}"
            source = Source("export", digest, f"tetragon process_exec, pod {f.pod}")
            edges.setdefault(ref, []).append(Edge(f"workload:{ref}", dst, "can", "undetermined", source, BASIS))
        bins = []
        for (_cname, _path), b in sorted(binaries.get(ref, {}).items()):
            worst = min(b["from"], key=lambda o: _FROM_RANK.index(o) if o in _FROM_RANK else 0)
            bins.append(
                {
                    **b,
                    "parents": sorted(b["parents"])[:MAX_PARENTS],
                    "from": worst,
                    "drift": sorted(b["drift"]),
                }
            )
        bins.sort(key=lambda b: (not b["drift"], b["container"], b["path"]))
        held = sorted(pods.get(ref, set()))
        workloads.append(
            {
                "workload": ref,
                "pods": held[:MAX_LISTED],
                "podsWithheld": max(0, len(held) - MAX_LISTED),
                "binaries": bins[:MAX_LISTED],
                "binariesWithheld": max(0, len(bins) - MAX_LISTED),
                "drift": [f.as_dict() for f in rows[:MAX_LISTED]],
                "driftWithheld": max(0, len(rows) - MAX_LISTED),
            }
        )

    # Worst first: a workload whose drift takes RC-1 away, then one with drift listed, then the rest.
    def rank(x: dict[str, Any]) -> tuple[int, str]:
        deciding = [d for d in x["drift"] if d["decides"]]
        return (0 if deciding else 1 if x["drift"] else 2, x["workload"])

    workloads.sort(key=rank)
    silent = sorted({ref for ref, _ in named} - set(pods)) if pods else []
    layouts = [
        {
            "manifest": img.manifest,
            "digests": sorted(img.digests),
            "files": len(img.files),
            "complete": img.complete,
            "notRead": img.not_read[:MAX_LISTED],
            "matched": img.manifest in used,
        }
        for img in sorted(images, key=lambda i: i.manifest)
    ]
    section = {
        "events": ledger.events,
        "hostEvents": ledger.host,
        "pods": len({(k[0], k[1]) for k in ledger.ran}),
        "workloads": workloads[:MAX_LISTED],
        "workloadsWithheld": max(0, len(workloads) - MAX_LISTED),
        "noProcessSeen": silent[:MAX_LISTED],
        "noProcessSeenWithheld": max(0, len(silent) - MAX_LISTED),
        "unmatched": sorted(unmatched)[:MAX_LISTED],
        "unmatchedWithheld": max(0, len(unmatched) - MAX_LISTED),
        "outOfScope": out_of_scope,
        "imageLayouts": layouts,
        "reasons": ledger.reasons,
        "note": NOTE,
    }
    return edges, section
