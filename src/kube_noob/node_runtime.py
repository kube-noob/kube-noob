"""``kube-noob posture runtime``: what a node's container runtime lets through, whatever a pod asks for (G654).

A manifest says what a container may do, and the runtime on the node has settings of its own that no manifest shows: a
TCP address without a sign-in, a device that every container gets, a registry whose certificate nobody checks. This
reads what the runtimes print of themselves:

- containerd: ``containerd config dump``, its files with every import and every default in one, the way it reads them,
  and ``crictl info``, what the running one uses;
- CRI-O: ``crio status config``, what the running one uses;
- the directory of ``hosts.toml`` files that containerd's ``config_path`` names, and CRI-O's ``registries.conf``;
- ``policy.json``, which says for CRI-O of which images a signature is asked (containers-policy.json(5)).

A configuration file as it lies on the disk is judged for what it says, and what it leaves out is not determined.
"""

from __future__ import annotations

import hashlib
import ipaddress
import posixpath
import re
import shlex
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from kube_noob.applied import CAPS, DEFAULT_CAPS
from kube_noob.build.filecaps import CRIO_CAPS
from kube_noob.sanitize import has_invisible, loads_bounded, visible

Obj = dict[str, Any]

_ORDER = ("critical", "high", "medium", "low")
_CTD = "https://github.com/containerd/containerd/blob/main/docs/cri/config.md"
_CRIO = "https://github.com/cri-o/cri-o/blob/main/docs/crio.conf.5.md"
_HOSTS = "https://github.com/containerd/containerd/blob/main/docs/hosts.md"
_REG = "https://github.com/containers/image/blob/main/docs/containers-registries.conf.5.md"
_POLICY = "https://github.com/containers/image/blob/main/docs/containers-policy.json.5.md"
_CRI1, _RUN, _IMG = "io.containerd.grpc.v1.cri", "io.containerd.cri.v1.runtime", "io.containerd.cri.v1.images"
#: Devices CRI-O lets a pod ask for out of the box, and the annotation it asks with
_DEVICES, _ASK = {"/dev/fuse", "/dev/net/tun"}, "io.kubernetes.cri-o.Devices"
#: Annotations of CRI-O that loosen something of the container
_LOOSEN = {
    _ASK: "a device of the node", "io.kubernetes.cri-o.cgroup2-mount-hierarchy-rw": "its cgroups to write to",
    "io.kubernetes.cri-o.UnifiedCgroup": "cgroup settings", "seccomp-profile.kubernetes.cri-o.io": "a seccomp profile",
    "io.kubernetes.cri-o.PlatformRuntimePath": "the program that starts it",
}  # fmt: skip
#: Settings of containerd that the running one fills in itself where the files leave them empty
_FILLED_IN = {"sandboxer", "sandbox_mode", "snapshotter", "io_type"}
#: Settings of the runtime part that are judged here (_plain): the running one has to show them, or it stays open
_JUDGED = {
    "disableapparmor", "enableselinux", "unsetseccompprofile", "defaultruntimename", "runtimetype", "runtimepath",
    "podannotations", "containerannotations", "baseruntimespec", "cgroupwritable",
}  # fmt: skip
_CDI = "devices and hooks for containers come from the files in"
_ANYBODYS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/run/user/", "/var/run/user/")  # noqa: S108
_SECRET = ("password", "auth", "identitytoken")
_SIGN_IN = {"authorization", "proxy-authorization", "cookie"}
_MANY = 20
_POLICY_FILE = "/etc/containers/policy.json"

_LIMITS = [
    "It judges settings, not the runtime's version: `posture nodes` names published holes.",
    "It says what the files given say. That they are from the node and of the runtime that runs is up to you, and a "
    "file from the disk that happens to hold every setting is taken for a dump.",
    "`crictl info` does not show at which TCP address the running containerd takes commands or who owns its socket, "
    "and since containerd 2.0 neither whether it answers there nor its registries.",
    "Settings that are not named here are not judged, among them those of other plugins of containerd.",
    "CRI-O's policy files per namespace (signature_policy_dir) are not read, and the files in registries.conf.d count "
    "too: an alias there decides which registry a short name means.",
    "containerd has no signature policy of its own. Programs in its image verifier's directory may refuse an image, "
    "and whether there are any is not known here.",
]


class NotRead(Exception):
    """Something that cannot be judged, and why."""


class Twice(NotRead):
    """One setting under two spellings: which of them counts is not known here."""


@dataclass
class _Report:
    findings: list[Obj] = field(default_factory=list)
    unsettled: list[Obj] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    whole: bool = True  # it is a dump, which names every handler there is
    short_dump: bool = False  # containerd 2.0 leaves a file of version 2 out of what it prints

    def find(self, key: str, severity: str, title: str, detail: str, fix: str, source: str) -> None:
        held = {"key": key, "severity": severity, "title": title, "detail": detail, "fix": fix, "source": source}
        self.findings.append(held)

    def open(self, key: str, what: str) -> None:
        self.unsettled.append({"key": key, "what": what})


@dataclass
class Sources:
    """What was given, each as (its name, its text). ``hosts`` has one entry for each directory that config_path names:
    the text of every registry's hosts.toml by the name of the registry's directory, None where that has no such file.
    """

    containerd: tuple[str, str] | None = None
    info: tuple[str, str] | None = None
    crio: tuple[str, str] | None = None
    hosts: Sequence[Mapping[str, str | None]] = ()
    registries: Sequence[tuple[str, str]] = ()
    policy: tuple[str, str] | None = None
    images: Sequence[str] = ()


def _digest(v: object) -> str:
    return hashlib.sha256(repr(v).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _utf8(name: str, text: str) -> str:
    if re.search("[\udc80-\udcff]", text):  # how the command hands on bytes that are no UTF-8
        raise NotRead(f"{name} is not UTF-8")
    return text


def _toml(name: str, text: str) -> Obj:
    try:
        held = tomllib.loads(_utf8(name, text))
        rest: list[Any] = [held]
        while rest:
            one = rest.pop()
            if isinstance(one, int) and not -(2**63) <= one < 2**63:
                raise ValueError("a number is larger than TOML has them")
            rest += one.values() if isinstance(one, dict) else one if isinstance(one, list) else []
        return held
    except (ValueError, RecursionError) as exc:  # a date or a number there is none of is a plain ValueError
        raise NotRead(f"{name} is not TOML: {str(exc)[:200]}") from exc


def _folded(o: Obj, but: Sequence[str] = ()) -> Obj:
    """A table with its settings in lower case: the readers of hosts.toml and registries.conf take any."""
    out: Obj = {}
    for k, v in o.items():
        key = k if k in but else k.casefold()
        if key in out:
            raise Twice(f"it has {key} under two spellings")
        out[key] = v
    return out


def _get(o: Any, *path: str, kind: type | tuple[type, ...] = str) -> Any:
    """The value at ``path``, None when it is absent; one of another kind is not taken for an absent one."""
    for n, key in enumerate(path):
        if o is None:
            return None
        if not isinstance(o, dict):
            raise NotRead(f"{_no_login('.'.join(path[:n]))} is no table")
        o = o.get(key)
    if o is not None and (not isinstance(o, kind) or (isinstance(o, bool) and kind is int)):
        raise NotRead(f"{_no_login('.'.join(path))} has a value of another kind than it takes")
    return o


def _table(o: Any, *path: str) -> Obj:
    return _get(o, *path, kind=dict) or {}


def _texts(o: Any, *path: str) -> list[str]:
    return [str(x) for x in _get(o, *path, kind=list) or []]


def _local(address: str) -> bool:
    """Whether only the node itself reaches an address (host, host:port or [host]:port)."""
    host = address.strip()
    if host.startswith("["):
        host = host[1:].partition("]")[0]
    elif host.count(":") == 1:
        host = host.partition(":")[0]
    return host in ("localhost", "::1") or re.fullmatch(r"127(?:\.\d{1,3}){3}", host, re.ASCII) is not None


def _plain_http(url: str) -> bool:
    if not url.lower().startswith("http://"):
        return False
    try:
        return not _local(urlsplit(url).hostname or "")
    except ValueError:
        return True


def _no_login(url: str) -> str:
    """An address without what may be a secret in it: all before the last @, and what follows ? or #."""
    scheme, sep, rest = url.partition("://")
    if not sep or not re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*", scheme):
        scheme, sep, rest = "", "", url
    rest = re.split(r"[?#]", f"(not shown)@{rest.rpartition('@')[2]}" if "@" in rest else rest, maxsplit=1)[0]
    return f"{scheme}{sep}{rest}"


def _anybodys(path: str) -> bool:
    """Whether a program, or a directory of programs, lies where others than root usually may write."""
    return f"{posixpath.normpath('/' + path.lstrip('/'))}/".startswith(_ANYBODYS) if path.startswith("/") else False


# -- containerd --------------------------------------------------------------------------------------------------------


def _plain(name: str) -> str:
    """The name of a setting as its file, `crictl info` and the program itself have it, which write it apart."""
    return name.replace("_", "").casefold()


def _effective(runtime: Obj) -> Obj:
    """The runtime part with its old tables read as containerd 1.x reads them (ValidatePluginConfig)."""
    held = _table(runtime, "containerd")
    runtimes = dict(_table(held, "runtimes"))
    name = _get(held, "default_runtime_name")
    if _get(old := _table(held, "untrusted_workload_runtime"), "runtime_type"):
        runtimes["untrusted"] = old
    if _get(old := _table(held, "default_runtime"), "runtime_type"):
        name, runtimes["default"] = "default", old
    named = {"default_runtime_name": name} if name is not None else {}
    return {**runtime, "containerd": {**held, **named, "runtimes": runtimes}}


def _whole(d: Obj) -> bool:
    """Whether this is all that `containerd config dump` prints, from its first table to its last."""
    plugins = _table(d, "plugins")
    old = _table(plugins, _CRI1)
    if d.get("version") == 4:
        served = [
            (_table(plugins, f"io.containerd.server.v1.{k}"), v) for k, v in (("grpc", "uid"), ("grpc-tcp", "address"))
        ]
    else:
        served = [(_table(d, "grpc"), "uid"), (_table(d, "grpc"), "tcp_address")]
    runtime = _table(plugins, _RUN) or old
    if d.get("version") == 2:
        served.append((_table(d, "ttrpc"), "uid"))  # the last line of all
    needed = [
        *served, *((d, k) for k in ("version", "root", "timeouts", "stream_processors")),
        (old, "disable_tcp_service"), (old, "stream_server_address"), (runtime, "disable_apparmor"),
        (_table(runtime, "containerd"), "runtimes"), (_table(_table(plugins, _IMG) or old, "registry"), "config_path"),
    ]  # fmt: skip
    return all(k in held for held, k in needed)


def _containerd(st: _Report, name: str, d: Obj, hosts: Sequence[Mapping[str, str | None]]) -> Obj:
    """Judge one configuration, and give back the part that ``crictl info`` shows of the running one."""
    plugins = _table(d, "plugins")
    old = _table(plugins, _CRI1)
    runtime, images = (_table(plugins, new) or old for new in (_RUN, _IMG))
    if set(_texts(d, "disabled_plugins")) & {_CRI1, _RUN, _IMG, "cri"}:
        st.open("containerd:no-cri", f"{name} switches off the plugin that serves Kubernetes: is it the node's own?")
    st.whole = _whole(d)
    if not st.whole:
        st.open(
            f"containerd:not-a-dump@{_digest(d)}",
            f"what {name} leaves out, and what the files say that it imports: give all of the output of `containerd "
            "config dump` on the node, which holds every setting",
        )
    elif d["version"] == 3 and "use_local_image_pull" not in images:
        st.short_dump = True
        st.open(
            f"containerd:dump-of-2.0@{_digest(d)}",
            "what a file of version 2 says of pods and images: containerd 2.0 leaves that out of its dump and uses it. "
            "Look whether the file on the node says version = 3; from 2.1 on the dump holds it",
        )
    _containerd_server(st, d, plugins)
    runtime = _effective(runtime)
    if _get(runtime, "disable_apparmor", kind=bool):
        st.find(
            "containerd:apparmor", "medium", "containerd puts no container under AppArmor",
            "disable_apparmor is true. A pod that asks for a profile, or for none, runs without one.",
            "Set disable_apparmor = false.", _CTD,
        )  # fmt: skip
    if not _get(runtime, "enable_selinux", kind=bool):
        st.notes.append("containerd gives containers no SELinux label (enable_selinux is not on): it matters on a node "
                        "whose system enforces SELinux")  # fmt: skip
    unset = _get(runtime, "unset_seccomp_profile")
    if unset:
        st.notes.append(f"a pod that names no seccomp profile gets {unset} (unset_seccomp_profile)")
    default = _get(runtime, "containerd", "default_runtime_name")
    runtimes = _table(runtime, "containerd", "runtimes")
    for handler in sorted(runtimes)[:200]:
        _handler(st, handler, _table(runtimes, handler), handler == default)
    _containerd_registries(st, images, hosts)
    cni = _table(runtime, "cni")
    for at in filter(None, [_get(cni, "bin_dir"), *_texts(cni, "bin_dirs")]):
        _program(st, _CTD, "containerd:program:cni", "the network of pods is set up by the programs in", at, False)
    if _get(runtime, "enable_cdi", kind=bool) is not False:  # since 2.4 it is always on
        for at in _texts(runtime, "cdi_spec_dirs"):
            _program(st, _CTD, "containerd:program:cdi", _CDI, at, False)
    streams = _table(d, "stream_processors")
    for key in sorted(streams)[:200]:
        if at := _get(streams, key, "path"):
            _program(st, _CTD, f"containerd:program:stream:{key}", "layers of images are unpacked by", at, False)
    verifier = _get(plugins, "io.containerd.image-verifier.v1.bindir", "bin_dir")
    shims = _get(plugins, "io.containerd.internal.v1.opt", "path")
    for key, what, at in (
        ("verifier", "whether an image may run is decided by the programs in", verifier),
        ("opt", "programs that start containers are also looked for in", shims),
    ):
        if at:
            _program(st, _CTD, f"containerd:program:{key}", what, at, False)
    nri = _table(plugins, "io.containerd.nri.v1.nri")
    if nri and not _get(nri, "disable", kind=bool):
        at = _get(nri, "plugin_path") or ""
        if not _anybodys(at):
            st.notes.append(
                f"NRI is on: a program in {at or 'its plugin directory'} on the node, and one that reaches "
                f"{_get(nri, 'socket_path') or 'its socket'}, changes every container before it starts"
            )
        _program(st, _CTD, "containerd:program:nri", "every container is changed by the programs in", at, False)
    if proxies := _table(d, "proxy_plugins"):
        shown = ", ".join(f"{k} at {_get(v, 'address')}" for k, v in sorted(proxies.items())[:_MANY])
        st.notes.append(f"parts of containerd are other programs (proxy_plugins): {shown}")
    return runtime


def _containerd_server(st: _Report, d: Obj, plugins: Obj) -> None:
    new = _table(plugins, "io.containerd.server.v1.grpc-tcp")
    old = _table(d, "grpc")
    cri = _table(plugins, _CRI1)
    tcp = _get(new, "address") or _get(old, "tcp_address")
    # Without its own certificate and key it speaks plaintext, and the CA does nothing.
    cert, key, ca = (_get(new, f"tls_{k}") or _get(old, f"tcp_tls_{k}") for k in ("cert", "key", "ca"))
    if tcp and cert and key and ca:
        st.notes.append(f"containerd takes commands at {tcp} from holders of a certificate of {ca}")
    elif tcp and _get(cri, "disable_tcp_service", kind=bool) is False:
        lacks = ", ".join(k for k, v in (("tls_cert", cert), ("tls_key", key), ("tls_ca", ca)) if not v)
        st.find(
            f"containerd:tcp@{tcp}", "high" if _local(tcp) else "critical",
            f"containerd takes commands at {tcp} from anybody who reaches it",
            f"disable_tcp_service is false, and it asks for no client certificate there (no {lacks}; it takes all "
            "three). Whoever can start containers with it is root on the node."
            + (" Pods in the node's own network reach that address." if _local(tcp) else ""),
            "Take the TCP address out: the kubelet uses the socket.", _CTD,
        )  # fmt: skip
    elif tcp:
        st.notes.append(f"containerd listens at {tcp} without a sign-in, and takes no command there that starts a "
                        "container as long as disable_tcp_service is true")  # fmt: skip
    for part in ("grpc", "ttrpc"):
        held = _table(plugins, f"io.containerd.server.v1.{part}") or _table(d, part)
        for who in ("uid", "gid"):
            if number := _get(held, who, kind=int):
                kind = "user" if who == "uid" else "group"
                st.find(
                    f"containerd:{part}-{who}@{number}", "high", f"{kind} {number} may give containerd commands",
                    f"The {part} socket belongs to {kind} {number}. Whoever can start containers with it is root on "
                    "the node.",
                    f"Set {who} = 0 for {part}.", _CTD,
                )  # fmt: skip
    metrics = _get(_table(plugins, "io.containerd.server.v1.metrics") or _table(d, "metrics"), "address")
    if metrics and not _local(metrics):
        st.notes.append(f"containerd shows its metrics at {metrics} without a sign-in")
    stream = _get(cri, "stream_server_address")
    if stream is not None and not _local(stream) and not _get(cri, "enable_tls_streaming", kind=bool):
        st.notes.append(_stream("containerd", stream))


def _stream(runtime: str, at: str) -> str:
    return (
        f"{runtime} serves what kubectl exec sends at {at or 'every address of the node'} without TLS. Each session "
        "needs a token that is good for once, and the kubelet asks for it from the node itself: 127.0.0.1 is enough"
    )


def _program(st: _Report, source: str, key: str, what: str, path: str, tell: bool = True) -> None:
    """A program that runs as root for containers, or a directory of them, and whether others may put another there."""
    if _anybodys(path):
        st.find(
            f"{key}@{path}", "high", f"{what} {path}",
            "It runs as root on the node, and lies where others than root usually may write.",
            "Put it where only root may write, and check what is there now.", source,
        )  # fmt: skip
    elif tell:
        st.notes.append(f"{what} {path}")


def _handler(st: _Report, handler: str, r: Obj, default: bool) -> None:
    who = f"every container without a runtimeClassName ({handler})" if default else f"a pod with the handler {handler}"
    at = f"{handler}@default" if default else handler  # what is fine for one kind of pod is not for every one
    if _get(r, "cgroup_writable", kind=bool):
        st.find(
            f"containerd:cgroups:{at}", "medium", f"{who} may write to its cgroups",
            "cgroup_writable is true. It can then change its own limits, and more of the kernel is open to it.",
            "Set cgroup_writable = false, or keep it on a handler of its own for the pods that need it.", _CTD,
        )  # fmt: skip
    if _get(r, "privileged_without_host_devices_all_devices_allowed", kind=bool):
        st.notes.append(f"a privileged container of {handler} may use any device it makes a file for")
    if spec := _get(r, "base_runtime_spec"):
        st.open(
            f"containerd:base:{at}@{spec}",
            f"what {who} starts with: {spec} on the node takes the place of containerd's own defaults and is not read",
        )
    passed = sorted({*_texts(r, "pod_annotations"), *_texts(r, "container_annotations")})
    if "*" in passed:
        st.find(
            f"containerd:annotations:{at}", "medium", f"{who} hands every annotation of its pod to the runtime",
            "Some runtimes take their own settings from annotations, and whoever makes the pod writes them.",
            "Name the annotations that are needed.", _CTD,
        )  # fmt: skip
    elif passed:
        st.notes.append(f"{handler} takes these annotations of a pod: {', '.join(passed[:_MANY])}")
    kind = _get(r, "runtime_type") or ""
    programs = [_get(r, "options", "BinaryName"), _get(r, "options", "CriuPath"), _get(r, "runtime_path"),
                _get(r, "runtime_engine"), kind if kind.startswith("/") else ""]  # fmt: skip
    for program in dict.fromkeys(filter(None, programs)):
        _program(st, _CTD, f"containerd:program:{handler}", f"containers of the handler {handler} are started by",
                 program)  # fmt: skip
    if kind and kind != "io.containerd.runc.v2" and not kind.startswith("/"):
        st.notes.append(f"containers of the handler {handler} are started by {kind}")


def _insecure(st: _Report, key: str, whose: str, why: str, fix: str, source: str) -> None:
    st.find(
        key, "high", f"images of {_no_login(whose)} are taken from whoever answers",
        f"{why} Whoever is on the way to the registry can put another image in. One that is named by digest is safe "
        "from that.",
        fix, source,
    )  # fmt: skip


def _containerd_registries(st: _Report, images: Obj, hosts: Sequence[Mapping[str, str | None]]) -> None:
    registry = _table(images, "registry")
    configs, auths = _table(registry, "configs"), _table(registry, "auths")
    logins = [k for k in configs if any(_get(configs, k, "auth", s) for s in _SECRET)]
    logins += [k for k in auths if any(_get(auths, k, s) for s in _SECRET)]
    if any(k.casefold() in _SIGN_IN for k in _table(registry, "headers")):
        logins.append("every registry (headers)")
    _logins(st, logins, "containerd's configuration", _CTD)
    if path := _get(registry, "config_path"):
        _hosts(st, path, hosts)
        return
    if hosts:
        st.notes.append("containerd does not read the hosts.toml files: its config_path is empty")
    unchecked, plain = _old_registries(registry)
    for host in unchecked:
        _insecure(st, f"containerd:unchecked:{_no_login(host)}", host, "insecure_skip_verify is true: the registry's "
                  "certificate is not checked.", "Give it the registry's CA with ca_file.", _CTD)  # fmt: skip
    for host, url in plain:
        whose = "every registry without a mirror of its own" if host == "*" else host
        _insecure(st, f"containerd:http:{_no_login(host)}@{_no_login(url)}", whose, f"They come from {_no_login(url)}, "
                  "without TLS.", "Use an address with https.", _CTD)  # fmt: skip


def _logins(st: _Report, whose: Iterable[str], where: str, source: str) -> None:
    if names := sorted({_no_login(k) for k in whose}):
        st.find(
            f"containerd:login@{_digest([where, names])}", "medium",
            f"the login to {', '.join(names[:_MANY])} is in {where}",
            "Every pod on the node can then use what it opens, and whoever reads the file has it.",
            "Give pods an imagePullSecret, or the kubelet a credential provider.", source,
        )  # fmt: skip


def _old_registries(registry: Obj) -> tuple[list[str], list[tuple[str, str]]]:
    """(the registries whose certificate is not checked, those with a mirror over plain HTTP) in the older tables."""
    configs, mirrors = _table(registry, "configs"), _table(registry, "mirrors")
    unchecked = [h for h in configs if _get(configs, h, "tls", "insecure_skip_verify", kind=bool)]
    return unchecked, [(h, u) for h in mirrors for u in _texts(mirrors, h, "endpoint") if _plain_http(u)]


# -- the hosts.toml files ----------------------------------------------------------------------------------------------


def _hosts(st: _Report, path: str, given: Sequence[Mapping[str, str | None]]) -> None:
    """The directories of config_path, the first of which with one for a registry, or a _default, decides on it."""
    roots = [p for p in path.split(":") if p]
    for root in roots[len(given) :]:
        st.open(f"containerd:hosts@{root}", f"what the hosts.toml files in {root} say: give a copy with --hosts, an "
                "empty directory where the node has none")  # fmt: skip
    if len(given) > len(roots):
        st.open(f"containerd:hosts-more@{path}", f"which directory each --hosts is a copy of: config_path is {path}")
        return
    seen: set[str] = set()
    for root, held in zip(roots, given, strict=False):
        names = {folder: _registry_of(folder) for folder in held}
        for folder, whose in names.items():
            written_so = whose != folder  # r_5000_ is looked for before r:5000
            if whose in seen or "_default" in seen or (not written_so and whose in {
                w for f, w in names.items() if f != folder}):  # fmt: skip
                continue
            if text := held[folder]:
                _hosts_file(st, f"{root}/{folder}/hosts.toml", whose, text)
        seen |= set(names.values())


def _registry_of(folder: str) -> str:
    """The registry a directory is for: r_5000_ is r:5000."""
    with_port = re.fullmatch(r"(.+)_(\d{1,5})_", folder, re.ASCII)
    return f"{with_port[1]}:{with_port[2]}" if with_port else folder


def _strings(v: Any) -> bool:
    return isinstance(v, str) or (isinstance(v, list) and all(isinstance(x, str) for x in v))


def _takes(held: Obj) -> None:
    """Refuse what containerd refuses in one host of a hosts.toml, which makes it pass over the whole file."""
    for one in _texts(held, "capabilities"):
        if one.lower() not in ("pull", "resolve", "push", "referrers"):
            raise NotRead(f"there is no capability {one[:40]}")
    _get(held, "override_path", kind=bool)
    client = held.get("client", "")
    pairs = client if isinstance(client, list) else [client]
    if not all(isinstance(p, str) or (_strings(p) and len(p) == 2) for p in pairs):
        raise NotRead("client is no file and no pair of files")
    if not _strings(held.get("ca", "")):
        raise NotRead("ca is no file and no list of files")
    if not all(_strings(v) for v in _table(held, "header").values()):
        raise NotRead("a header has a value that is no text")
    wait = _get(held, "dial_timeout") or "0"
    units = {"ns": 1.0, "us": 1e3, "\u00b5s": 1e3, "\u03bcs": 1e3, "ms": 1e6, "s": 1e9, "m": 6e10, "h": 3.6e12}
    parts = re.findall(r"(\d+\.?\d*|\.\d+)(ns|us|\u00b5s|\u03bcs|ms|s|m|h)", wait[:200], re.ASCII)
    if wait.lstrip("+-") != "0" and (
        not parts or "".join(map("".join, parts)) != re.sub(r"^[-+]", "", wait)
        or sum(float(n) * units[u] for n, u in parts) >= 2**63
    ):  # fmt: skip
        raise NotRead("dial_timeout is no length of time")


def _an_address(url: str) -> None:
    """Refuse an address that Go's url.Parse refuses, as far as a registry's may go wrong."""
    host = re.split(r"[/?#]", url.partition("://")[2] or url, maxsplit=1)[0].rpartition("@")[2]
    port = host.rpartition("]")[2] if "[" in host else host[host.find(":") :] if ":" in host else ""
    if (
        has_invisible(url)
        or re.search(r"%(?![0-9A-Fa-f]{2})", url) or re.search(r"[ <>\"]", host)
        or ("[" in host) != ("]" in host) or not re.fullmatch(r"(:\d*)?", port, re.ASCII)
    ):  # fmt: skip
        raise NotRead("an address in it is none")


def _hosts_file(st: _Report, name: str, whose: str, text: str) -> None:
    """One hosts.toml (core/remotes/docker/config/hosts.go)."""
    whose = "every registry without a file of its own" if whose == "_default" else whose
    found, logins = [], []
    try:
        d = _folded(_toml(name, text), ("host",))
        for url, given in [*_table(d, "host").items(), (_get(d, "server") or "", d)]:
            shown = _no_login(url) or "the registry itself"
            if not isinstance(given, dict):
                raise NotRead(f"what it says of {shown} is no table")
            _an_address(url)
            held = _folded(given)
            _takes(held)
            if any(k.casefold() in _SIGN_IN for k in _table(held, "header")) or "@" in url:
                logins.append(whose if not url else shown.replace("(not shown)@", ""))
            if _get(held, "skip_verify", kind=bool):
                found.append((f"containerd:unchecked:{whose}@{shown}", f"skip_verify is true for {shown} in {name}: "
                              "its certificate is not checked."))  # fmt: skip
            elif url.startswith("http") and _plain_http(url):  # HTTP:// is not taken for a scheme
                found.append((f"containerd:http:{whose}@{shown}", f"{name} takes them from {shown}, without TLS."))
    except Twice as exc:
        st.open(f"containerd:twice:{name}@{_digest(text)}", f"what {name} says: {exc}")
        return
    except NotRead as exc:
        st.find(
            f"containerd:unused:{name}@{_digest(text)}", "medium", f"containerd passes over {name}",
            f"It cannot use it ({exc}), writes that to its log, and goes to {whose} as if the file were not there.",
            "Correct the file.", _HOSTS,
        )  # fmt: skip
        return
    _logins(st, logins, name, _HOSTS)
    for key, why in found:
        _insecure(st, key, whose, why, "Use https, and give the registry's CA with ca.", _HOSTS)


# -- the running containerd --------------------------------------------------------------------------------------------


def _started_since(st: _Report, runtime: Obj, info: Obj) -> None:
    """Hold what the files say to what ``crictl info`` says of the running containerd, setting by setting."""
    running = _get(info, "config", kind=dict)
    held = {_plain(k) for k in _table(running, "containerd")} if running else set()
    if not {"defaultruntimename", "runtimes"} <= held:
        raise NotRead("it has no config.containerd with its handlers, as containerd's `crictl info` has")
    cni = _table(runtime, "cni")
    if _get(cni, "bin_dir") and "bin_dirs" in cni:  # containerd 2.1 and later moves the older one over
        runtime = {**runtime, "cni": {**cni, "bin_dir": "", "bin_dirs": [cni["bin_dir"]]}}
    unseen: set[str] = set()

    def walk(a: Obj, b: Obj, at: str) -> Iterable[tuple[str, Any, Any]]:
        named = at == "containerd.runtimes."  # the names of handlers are no settings
        theirs = b if named else {_plain(k): v for k, v in b.items()}
        for key, value in a.items():
            other = key if named else _plain(key)
            if at == "" and key == "registry":
                continue
            if other not in theirs:
                if named:
                    yield f"{at}{key}", "a handler", "none"
                elif other in _JUDGED or (key == "BinaryName" and value):
                    unseen.add(key)
                elif key == "options" and isinstance(value, dict) and value.get("BinaryName"):
                    unseen.add("BinaryName")
                continue
            now = theirs[other]
            if isinstance(value, dict):
                if now is None or isinstance(now, dict):
                    yield from walk(value, now or {}, f"{at}{key}.")
                else:
                    unseen.add(key)
            elif not (key in _FILLED_IN and not value) and (value or None) != (now or None):
                yield f"{at}{key}", value, now
        if named and st.whole:
            yield from ((f"{at}{key}", "none", "a handler") for key in b if key not in a)

    apart = sorted((k, repr(x), repr(y)) for k, x, y in walk(runtime, running or {}, ""))
    if "registry" in (running or {}) and _reg(runtime.get("registry")) != _reg((running or {})["registry"]):
        apart.append(("registry", "something else", "something else"))
    if apart:
        shown = "; ".join(
            "the registries differ" if k == "registry" else
            f"{k} is {y[:60]} in the running one and {x[:60]} in the files" for k, x, y in apart[:5]
        )  # fmt: skip
        st.find(
            f"containerd:running@{_digest(apart)}", "medium",
            "the running containerd uses other settings than its files",
            f"{shown}{f'; and {len(apart) - 5} more' if len(apart) > 5 else ''}. It reads them when it starts"
            + (", and the dump of containerd 2.0 leaves out what a file of version 2 says." if st.short_dump else "."),
            "Look into which of the two is meant, and start containerd again.", _CTD,
        )  # fmt: skip
    if unseen:
        named = ", ".join(sorted(unseen)[:_MANY])
        st.open(
            f"containerd:unseen@{_digest(sorted(unseen))}",
            f"whether the running containerd uses the same {named}: its `crictl info` does not show that",
        )


def _reg(registry: Any) -> Any:
    """What is judged of the registries, under the names that both the files and containerd 1.x's `crictl info` have."""

    def plain(o: Any) -> Any:
        return {_plain(str(k)): v for k, v in o.items()} if isinstance(o, dict) else {}

    held = plain(registry)
    configs, mirrors = held.get("configs") or {}, held.get("mirrors") or {}
    if not isinstance(configs, dict) or not isinstance(mirrors, dict):
        raise NotRead("its registry has a value of another kind than it takes")
    return (
        held.get("configpath") or "",
        sorted(h for h, v in configs.items() if plain(plain(v).get("tls")).get("insecureskipverify")),
        sorted((h, tuple(map(str, plain(v).get("endpoint") or []))) for h, v in mirrors.items()),
    )


# -- CRI-O -------------------------------------------------------------------------------------------------------------


def _crio(st: _Report, name: str, d: Obj, policy: tuple[str, str] | None, images: Sequence[str]) -> None:
    run, image, api = (_table(d, "crio", k) for k in ("runtime", "image", "api"))
    crio = _table(d, "crio")
    needed = [(run, "default_capabilities"), (run, "runtimes"), (run, "allowed_devices"), (api, "stream_address"),
              (image, "default_transport"), (image, "insecure_registries"), (crio, "stats"),
              (_table(crio, "nri"), "nri_plugin_dir")]  # fmt: skip
    if not all(k in held for held, k in needed):
        st.open(
            f"crio:not-a-dump@{_digest(d)}",
            f"what {name} leaves out, and what the files beside it say: give all of the output of `crio status config` "
            "on the node, which holds every setting of the running CRI-O",
        )
    own = _get(image, "signature_policy") or _POLICY_FILE
    if policy and own not in (_POLICY_FILE, policy[0]):
        st.open(
            f"crio:signature-policy@{own}",
            f"whether {policy[0]} is a copy of {own}: that is the policy this CRI-O uses (signature_policy)",
        )
    if not policy:
        why = f"whether CRI-O asks for a signature: give its {own} with --signature-policy"
        st.open("policy", why) if images else st.notes.append(why)
    given = {c.upper().removeprefix("CAP_") for c in _texts(run, "default_capabilities")}
    if more := given - DEFAULT_CAPS:
        named = ", ".join(sorted(more))
        odd = "" if more <= set(CAPS) else " Not all of these are names of capabilities."
        st.find(
            f"crio:capabilities@{'+'.join(sorted(more))}", "high", f"CRI-O gives every container {named}",
            f"default_capabilities holds them, and a pod has them without asking.{odd} No manifest shows that.",
            "Take them out, and let the pods that need them ask with capabilities.add.", _CRIO,
        )  # fmt: skip
    if more := (given & DEFAULT_CAPS) - CRIO_CAPS:
        st.notes.append(f"CRI-O gives every container {', '.join(sorted(more))}, as containerd does and CRI-O by "
                        "itself does not")  # fmt: skip
    if _get(run, "add_inheritable_capabilities", kind=bool):
        st.find(
            "crio:inheritable", "low", "CRI-O hands a container's capabilities on to the programs it starts",
            "add_inheritable_capabilities is true. A program whose file has inheritable capabilities then gets them "
            "for a user that is not root (CVE-2022-27652 was this).",
            "Set add_inheritable_capabilities = false.", _CRIO,
        )  # fmt: skip
    if devices := _texts(run, "additional_devices"):
        st.find(
            f"crio:devices@{_digest(sorted(devices))}", "high", "CRI-O gives every container devices of the node",
            f"additional_devices: {', '.join(devices[:_MANY])}. A pod has them unasked, and no manifest says so.",
            "Take them out, and give devices with a device plugin.", _CRIO,
        )  # fmt: skip
    handlers = _table(run, "runtimes")
    default = _get(run, "default_runtime")
    asks: dict[str, set[str]] = {}
    for kind, held in (("handler", handlers), ("workload", _table(run, "workloads"))):
        for key in sorted(held)[:200]:
            for word in _texts(held, key, "allowed_annotations"):
                every = kind == "handler" and key == default
                asks.setdefault(word, set()).add(f"{kind} {key}{' (the default)' * every}")
    allowed = [x for x in _texts(run, "allowed_devices") if x.partition(":")[0] not in _DEVICES]
    if allowed and _ASK in asks:
        st.find(
            f"crio:asked-devices@{_digest([sorted(allowed), sorted(asks[_ASK])])}", "high",
            "an annotation gives a pod devices of the node",
            f"allowed_devices: {', '.join(allowed[:_MANY])}. A pod gets them with the annotation {_ASK}, on "
            f"{', '.join(sorted(asks[_ASK])[:5])}, and no policy on its securityContext sees that.",
            "Take them out of allowed_devices, and give devices with a device plugin.", _CRIO,
        )  # fmt: skip
    for word in sorted(set(asks) & set(_LOOSEN)):
        st.notes.append(
            f"a pod can take {_LOOSEN[word]} with the annotation {word}, on {', '.join(sorted(asks[word])[:5])}"
        )
    for where, seccomp in [
        ("", _get(run, "seccomp_profile")),
        *((k, _get(handlers, k, "seccomp_profile")) for k in handlers),
    ]:
        on = f" of the handler {where}" if where else ""
        if seccomp == "unconfined":
            every = "@default" if where and where == default else ""
            st.find(
                f"crio:seccomp:{where}{every}", "high",
                f"the runtime's own seccomp profile{on} lets every call through",
                "seccomp_profile is unconfined. A pod that asks for RuntimeDefault gets that.",
                'Set seccomp_profile = "", for the profile CRI-O brings.', _CRIO,
            )  # fmt: skip
        elif seccomp:
            st.notes.append(f"RuntimeDefault{on} is the profile {seccomp} on the node: `posture seccomp` reads it")
    if _get(run, "apparmor_profile") == "unconfined":
        st.find(
            "crio:apparmor", "medium", "CRI-O puts no container under AppArmor", "apparmor_profile is unconfined.",
            "Set apparmor_profile to crio-default.", _CRIO,
        )  # fmt: skip
    if not _get(run, "selinux", kind=bool):
        st.notes.append("CRI-O gives containers no SELinux label (selinux is not on): it matters on a node whose "
                        "system enforces SELinux")  # fmt: skip
    elif _get(run, "hostnetwork_disable_selinux", kind=bool):
        st.notes.append(
            "a pod in the node's own network runs without SELinux confinement (hostnetwork_disable_selinux)"
        )
    for handler in sorted(handlers)[:200]:
        r = _table(handlers, handler)
        others = _table(r, "platform_runtime_paths")
        programs = [
            _get(r, "runtime_path"),
            _get(r, "monitor_path"),
            _get(r, "runtime_config_path"),
            *(_get(others, k) for k in others),
        ]
        for program in dict.fromkeys(filter(None, programs)):
            _program(st, _CRIO, f"crio:program:{handler}", f"containers of the handler {handler} are started by",
                     program, program == programs[0])  # fmt: skip
    network, nri = _table(crio, "network"), _table(crio, "nri")
    hooks = _texts(run, "hooks_dir")
    for key, what, places in (
        ("conmon", "containers are watched over by", [_get(run, "conmon")]),
        ("pinns", "the namespaces of pods are made by", [_get(run, "pinns_path")]),
        ("cni", "the network of pods is set up by the programs in",
         [_get(network, "plugin_dir"), *_texts(network, "plugin_dirs")]),
        ("cdi", _CDI, _texts(run, "cdi_spec_dirs")),
        ("hooks", "what runs as root for each container is named by the files in", hooks),
        ("nri", "every container is changed by the programs in",
         [_get(nri, "nri_plugin_dir") if _get(nri, "enable_nri", kind=bool) else ""]),
    ):  # fmt: skip
        for at in dict.fromkeys(filter(None, places)):
            _program(st, _CRIO, f"crio:program:{key}", what, at, False)
    if hooks:
        st.notes.append(f"CRI-O runs what the files in {', '.join(hooks[:_MANY])} name, as root and for each container")
    stream = _get(api, "stream_address")
    if stream is not None and not _local(stream) and not _get(api, "stream_enable_tls", kind=bool):
        st.notes.append(_stream("CRI-O", stream))
    for host in dict.fromkeys(_texts(image, "insecure_registries")):
        if _only_local(host):
            continue  # CRI-O brings 127.0.0.0/8 along
        _insecure(st, f"crio:unchecked:{_no_login(host)}", host, "It is in insecure_registries: CRI-O checks no "
                  "certificate and also takes plain HTTP.", "Take it out, and put the registry's CA in "
                  "/etc/containers/certs.d.", _CRIO)  # fmt: skip


def _only_local(host: str) -> bool:
    """Whether an entry of insecure_registries, a host or a range of addresses, is the node itself."""
    try:
        return ipaddress.ip_network(host, strict=False).is_loopback
    except ValueError:
        return _local(host)


@dataclass
class _Search:
    """Where CRI-O looks for an image without a registry in its name; ``hosts`` is None when that is not known."""

    hosts: list[str] | None = None
    aliases: dict[str, str] = field(default_factory=dict)


_REG_KEYS = {
    "unqualified-search-registries", "registry", "registries", "credential-helpers", "short-name-mode", "aliases",
    "additional-layer-store-auth-helper",
}  # fmt: skip


def _registries_file(name: str, text: str) -> Obj:
    d = _toml(name, text)
    d = _folded(d)
    if odd := sorted(set(d) - _REG_KEYS):
        raise NotRead(f"it has {', '.join(odd[:5])}, which no registries.conf has")

    def tables(o: Obj, key: str) -> list[Obj]:
        held = _get(o, key, kind=list) or []
        if not all(isinstance(r, dict) for r in held):
            raise NotRead(f"{key} is no list of tables")
        return [_folded(r) for r in held]

    older = {k: _folded(v) if isinstance(v, dict) else v for k, v in _folded(_table(d, "registries")).items()}
    return {**d, "registries": older, "registry": [{**r, "mirror": tables(r, "mirror")} for r in tables(d, "registry")]}


def _registries(st: _Report, files: Sequence[tuple[str, Obj]]) -> _Search:
    """All files in the order CRI-O reads them: a later entry takes the place of one with the same prefix."""
    fix = "Take insecure out, and put the registry's CA in /etc/containers/certs.d."
    why = "insecure is true in {}: no certificate is checked, and plain HTTP is taken too."
    entries: dict[str, list[tuple[str, Obj]]] = {}
    search = _Search()
    for name, d in files:
        own: dict[str, list[tuple[str, Obj]]] = {}
        for r in _get(d, "registry", kind=list) or []:
            own.setdefault(_get(r, "prefix") or _get(r, "location") or "?", []).append((name, r))
        for host in _texts(d, "registries", "insecure", "registries"):
            own.setdefault(host, []).append((name, {"insecure": True}))
        entries.update(own)
        for path in (("unqualified-search-registries",), ("registries", "search", "registries")):
            if _get(d, *path, kind=list) is not None:
                search.hosts = _texts(d, *path)
        search.aliases.update({k: _get(d, "aliases", k) or "" for k in _table(d, "aliases")})
    for whose, held_in in entries.items():
        for name, r in held_in:
            if _get(r, "blocked", kind=bool):
                continue
            mirrors = [(m, _no_login(_get(m, "location") or "?")) for m in _get(r, "mirror", kind=list) or []]
            for held, at in [(r, ""), *mirrors]:
                if _get(held, "insecure", kind=bool):
                    key = f"registries:unchecked:{_no_login(whose)}" + (f"@{at}" if at else "")
                    how = (f"They may come from the mirror {at}. " if at else "") + why.format(name)
                    _insecure(st, key, whose, how, fix, _REG)
    search.hosts = search.hosts or []
    if len(search.hosts) > 1:
        shown = ", ".join(map(_no_login, search.hosts[:_MANY]))
        st.notes.append(f"an image without a registry in its name is looked for at {shown}, "
                        "one after the other")  # fmt: skip
    return search


# -- the signature policy ----------------------------------------------------------------------------------------------


def _pairs(pairs: list[tuple[str, Any]]) -> Obj:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key is written twice")
    return out


def _qualified(image: str) -> bool:
    """Whether an image's name says which registry it is from."""
    host, slash, _ = image.partition("@")[0].partition("/")
    return bool(slash) and (host == "localhost" or "." in host or ":" in host)


def reference(image: str) -> tuple[str, str]:
    """(the repository, ":tag" or "@digest") of an image's full name, with what it leaves out filled in."""
    name, at, digest = image.strip().partition("@")
    host, _, rest = name.partition("/")
    path, colon, tag = rest.partition(":")
    host = "docker.io" if host == "index.docker.io" else host
    if host == "docker.io" and "/" not in path:
        path = f"library/{path}"
    return f"{host}/{path}", f"@{digest}" if at else f":{tag if colon else 'latest'}"


def _wider(scope: str) -> list[str]:
    """The scopes of ``transports.docker`` around one, the closest first (docker/policyconfiguration/naming.go)."""
    if not scope:
        return []
    if scope.startswith("*."):
        labels, out = scope[2:].split("."), []
    else:
        name = scope.partition("@")[0]
        head, slash, last = name.rpartition("/")
        name = f"{head}/{last.partition(':')[0]}" if slash else name
        parts = name.split("/")
        out = ["/".join(parts[:n]) for n in range(len(parts), 0, -1)]
        out = [x for x in out if x != scope]
        labels = parts[0].partition(":")[0].split(".")
    return [*out, *(f"*.{'.'.join(labels[n:])}" for n in range(1, len(labels))), ""]


def _scopes(image: str) -> list[str]:
    """The scopes that an image is looked for under, the closest first (signature/policy_eval.go)."""
    whole = "".join(reference(image))
    return [whole, *_wider(whole)]


def _asks(rules: Any) -> str:
    """What a list of requirements comes to: every one of them has to hold."""
    kinds = [_get(r, "type") for r in rules] if isinstance(rules, list) else []
    known = {"insecureAcceptAnything", "reject", "signedBy", "signedBaseLayer", "sigstoreSigned"}
    if not kinds or not set(kinds) <= known:
        raise NotRead("a list of requirements is empty or holds one that is not known, and CRI-O refuses such a file")
    return "reject" if "reject" in kinds else "any" if set(kinds) == {"insecureAcceptAnything"} else "signed"


def _signatures(st: _Report, name: str, text: str, images: Sequence[str], search: _Search) -> None:
    try:
        d = loads_bounded(_utf8(name, text), object_pairs_hook=_pairs)
    except (ValueError, RecursionError) as exc:
        raise NotRead(f"it is no JSON that CRI-O takes: {str(exc)[:200]}") from exc
    if not isinstance(d, dict) or "default" not in d:
        raise NotRead("it has no default, and CRI-O refuses such a file")
    default = _asks(d["default"])
    scopes = {k: _asks(v) for k, v in _table(d, "transports", "docker").items()}

    def around(scope: str) -> tuple[str, str]:
        """The next wider scope there is, and what it asks."""
        wider = [s for s in _wider(scope) if s in scopes]
        return (wider[0] or "every other registry", scopes[wider[0]]) if wider else ("everything else", default)

    for scope, asks in sorted(scopes.items()):
        by, wider = around(scope)
        if asks == "any" and wider != "any":
            what = "an image of any registry" if not scope else f"an image under {scope}"
            st.find(
                f"policy:exception:{scope}", "medium", f"{what} needs no signature",
                f"{name} accepts anything there (insecureAcceptAnything), and for {by} it "
                + ("refuses every image." if wider == "reject" else "asks for a signature."),
                "Ask for a signature there too, or take the entry out.", _POLICY,
            )  # fmt: skip
    signed = sorted(k for k, v in scopes.items() if v == "signed")
    if default == "any" and scopes.get("", "any") == "any":
        only = f", except under {', '.join(signed[:_MANY])}" if signed else ""
        st.notes.append(f"{name} accepts an image without a signature{only}. Name your images with --image or -f to "
                        "see which are checked")  # fmt: skip
    unchecked: dict[str, str] = {}
    short: list[str] = []
    for image in dict.fromkeys(images):
        full = [(image, "")]
        if not _qualified(image):
            bare = re.sub(r"(:[^:/@]*)?(@.*)?$", "", image)
            if search.aliases.get(bare):
                alias, tail = search.aliases[bare], image[len(bare) :]
                full = [(alias + tail, _no_login(alias) + tail)]
            elif search.hosts is None:
                short.append(image)
                continue
            else:
                full = [(f"{host}/{image}", f"{_no_login(host)}/{image}") for host in search.hosts]
        for one, shown in full:
            hit = next((s for s in _scopes(one) if s in scopes), None)
            if (default if hit is None else scopes[hit]) == "any":
                unchecked[image] = (f"the entry {hit}" if hit else "the default") + (f", as {shown}," if shown else "")
                break
    if short:
        st.open(
            f"policy:short-names@{_digest(sorted(short))}",
            f"from which registry these come, and so whether a signature is asked: {', '.join(short[:_MANY])}. Give "
            "registries.conf with --registries, or name the registry in the image",
        )
    rows = sorted(unchecked.items())
    for image, rule in rows[:_MANY]:
        st.find(
            f"policy:unsigned:{image}", "medium", f"{image} runs without anybody having signed it",
            f"By {rule} of {name} CRI-O takes it as it is.",
            "Ask for a signature of its registry or repository in the policy.", _POLICY,
        )  # fmt: skip
    if more := rows[_MANY:]:
        st.find(
            f"policy:unsigned:more@{_digest(more)}", "medium", f"{len(more)} more images run unsigned",
            ", ".join(i for i, _ in more[:_MANY]), "See the ones above.", _POLICY,
        )  # fmt: skip


# -- the report --------------------------------------------------------------------------------------------------------


def report(given: Sources, accepted: Iterable[str] = ()) -> Obj:
    st = _Report()

    def part(key: str, held: tuple[str, str], judge: Callable[[], None]) -> None:
        try:
            judge()
        except NotRead as exc:
            st.open(f"{key}@{_digest(held[1])}", f"{held[0]} is not judged whole: {exc}")

    runtime: Obj = {}
    search = _Search()

    def containerd() -> None:
        if given.containerd is not None:
            runtime.update(_containerd(st, given.containerd[0], _toml(*given.containerd), given.hosts))

    if given.containerd is not None:
        part("containerd", given.containerd, containerd)
        if given.info is None:
            st.open(
                "containerd:running",
                "whether the containerd that runs uses this: it reads its files when it starts. Give the output of "
                "`crictl info` with --crictl-info",
            )
    if (info := given.info) is not None and runtime:

        def since() -> None:
            try:
                held = loads_bounded(_utf8(*info))
            except (ValueError, RecursionError) as exc:
                raise NotRead("it is no JSON") from exc
            _started_since(st, runtime, held if isinstance(held, dict) else {})

        part("containerd:running", info, since)
    if (crio := given.crio) is not None:
        part("crio", crio, lambda: _crio(st, crio[0], _toml(*crio), given.policy, given.images))
        if not given.registries:
            st.open("crio:registries", "whether CRI-O checks the certificate of each registry: /etc/containers/"
                    "registries.conf says so too. Give it with --registries")  # fmt: skip
    files: list[tuple[str, Obj]] = []
    for one in given.registries:
        part(f"registries:{one[0]}", one, lambda one=one: files.append((one[0], _registries_file(*one))))  # type: ignore[misc]
    if files:

        def registries() -> None:
            found = _registries(st, files)
            if len(files) == len(given.registries):
                search.hosts, search.aliases = found.hosts, found.aliases

        part("registries", ("the registries' files", repr(files)), registries)
    if (policy := given.policy) is not None:
        part("policy", policy, lambda: _signatures(st, policy[0], policy[1], given.images, search))
    elif given.images and given.crio is None:
        st.open("policy", f"whether CRI-O asks for a signature: give {_POLICY_FILE} with --signature-policy")
    return settled(st, accepted, _LIMITS)


def settled(st: _Report, accepted: Iterable[str], limits: list[str]) -> Obj:
    """What was found, less what is accepted, as every report of this shape gives it."""
    asked = {str(a) for a in accepted}
    unsettled = list({u["key"]: u for u in st.unsettled}.values())
    keys = {x["key"] for x in (*st.findings, *unsettled)}
    strays = sorted(a for a in asked if a not in keys and a not in {visible(k) for k in keys})

    def taken(x: Obj) -> bool:
        return x["key"] in asked or visible(x["key"]) in asked

    counted = [f for f in st.findings if not taken(f)]
    left = [u for u in unsettled if not taken(u)]
    rows = sorted(st.findings, key=lambda f: (taken(f), _ORDER.index(f["severity"]), f["key"]))
    out = {
        "verdict": "at-risk" if counted else "not-determined" if left or strays else "ok",
        "findings": [
            {**{("acceptAs" if k == "key" else k): v for k, v in f.items()}, "accepted": taken(f)} for f in rows
        ],
        "notDetermined": [{"what": u["what"], "acceptAs": u["key"], "accepted": taken(u)} for u in unsettled],
        "notAccepted": [f"nothing here is accepted as {a}: give it exactly as the report prints it" for a in strays],
        "notes": st.notes,
        "limits": limits,
    }

    def clean(v: Any) -> Any:
        if isinstance(v, str):
            return visible(v)
        if isinstance(v, dict):
            return {k: clean(x) for k, x in v.items()}
        return [clean(x) for x in v] if isinstance(v, list) else v

    answer: Obj = clean(out)
    return answer


def exit_code(r: Obj) -> int:
    return {"ok": 0, "at-risk": 1}.get(str(r["verdict"]), 5)


def text(r: Obj, command: str = "runtime") -> str:
    lines = [f"kube-noob posture {command}: {r['verdict']}"]
    for f in r["findings"]:
        lines += [f"{'kept' if f['accepted'] else f['severity'].upper()} {f['title']}", f"  {f['detail']}"]
        if f["accepted"]:
            lines.append("  accepted with --accept: not counted")
        else:
            lines += [f"  fix: {f['fix']}", f"  looked into and fine? --accept {shlex.quote(f['acceptAs'])}"]
        lines.append(f"  source: {f['source']}")
    for u in r["notDetermined"]:
        lines.append(f"not determined{', accepted and not counted' if u['accepted'] else ''}: {u['what']}")
        if not u["accepted"]:
            lines.append(f"  looked into and fine? --accept {shlex.quote(u['acceptAs'])}")
    lines += [f"not determined: {x}" for x in r["notAccepted"]]
    lines += [f"worth knowing: {n}" for n in r["notes"]]
    return "\n".join([*lines, "limits:", *(f"  - {x}" for x in r["limits"])])
