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
import re
import shlex
import tomllib
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from kube_noob.applied import CAPS, DEFAULT_CAPS
from kube_noob.build.filecaps import CRIO_CAPS
from kube_noob.sanitize import loads_bounded, visible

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
_FILLED_IN = {"sandboxer", "snapshotter", "io_type"}
_ANYBODYS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/home/")  # noqa: S108
_SECRET = ("password", "auth", "identitytoken")
_MANY = 20

_LIMITS = [
    "It judges settings, not the runtime's version: `posture nodes` names published holes.",
    "It says what the files given say. That they are from the node and of the runtime that runs is up to you.",
    "Settings that are not named here are not judged, among them those of other plugins of containerd.",
    "CRI-O's policy files per namespace (signature_policy_dir) are not read.",
    "containerd has no signature policy of its own: its verifier programs are named and not judged.",
]


class NotRead(Exception):
    """Something that cannot be judged, and why."""


@dataclass
class _Report:
    findings: list[Obj] = field(default_factory=list)
    unsettled: list[Obj] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def find(self, key: str, severity: str, title: str, detail: str, fix: str, source: str) -> None:
        held = {"key": key, "severity": severity, "title": title, "detail": detail, "fix": fix, "source": source}
        self.findings.append(held)

    def open(self, key: str, what: str) -> None:
        self.unsettled.append({"key": key, "what": what})


@dataclass
class Sources:
    """What was given, each as (its name, its text). ``hosts`` holds every hosts.toml by its path in the directory."""

    containerd: tuple[str, str] | None = None
    info: tuple[str, str] | None = None
    crio: tuple[str, str] | None = None
    hosts: Sequence[tuple[str, str]] | None = None
    registries: Sequence[tuple[str, str]] = ()
    policy: tuple[str, str] | None = None
    images: Sequence[str] = ()


def _digest(v: object) -> str:
    return hashlib.sha256(repr(v).encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _toml(name: str, text: str) -> Obj:
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise NotRead(f"{name} is not TOML: {str(exc)[:200]}") from exc


def _get(o: Any, *path: str, kind: type | tuple[type, ...] = str) -> Any:
    """The value at ``path``, None when it is absent; one of another kind is not taken for an absent one."""
    for n, key in enumerate(path):
        if o is None:
            return None
        if not isinstance(o, dict):
            raise NotRead(f"{'.'.join(path[:n])} is no table")
        o = o.get(key)
    if o is not None and (not isinstance(o, kind) or (isinstance(o, bool) and kind is int)):
        raise NotRead(f"{'.'.join(path)} has a value of another kind than it takes")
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
    return re.sub(r"//[^/@]*@", "//(not shown)@", url)


# -- containerd --------------------------------------------------------------------------------------------------------


def _containerd(st: _Report, name: str, d: Obj, hosts: Sequence[tuple[str, str]] | None) -> Obj:
    """Judge one configuration, and give back the part that ``crictl info`` shows of the running one."""
    plugins = _table(d, "plugins")
    old = _table(plugins, _CRI1)
    runtime, images = (_table(plugins, new) or old for new in (_RUN, _IMG))
    if set(_texts(d, "disabled_plugins")) & {_CRI1, _RUN, _IMG, "cri"}:
        st.open("containerd:no-cri", f"{name} switches off the plugin that serves Kubernetes: is it the node's own?")
    if "disable_apparmor" not in runtime or "registry" not in images or "root" not in d:
        st.open(
            f"containerd:not-a-dump@{_digest(d)}",
            f"what {name} leaves out, and what the files say that it imports: give the output of `containerd config "
            "dump` on the node, which holds every setting",
        )
    _containerd_server(st, d, plugins)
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
    nri = _table(plugins, "io.containerd.nri.v1.nri")
    if nri and not _get(nri, "disable", kind=bool):
        st.notes.append(
            f"NRI is on: a program in {_get(nri, 'plugin_path') or 'its plugin directory'} on the node, and one that "
            f"reaches {_get(nri, 'socket_path') or 'its socket'}, changes every container before it starts"
        )
    if proxies := _table(d, "proxy_plugins"):
        shown = ", ".join(f"{k} at {_get(v, 'address')}" for k, v in sorted(proxies.items())[:_MANY])
        st.notes.append(f"parts of containerd are other programs (proxy_plugins): {shown}")
    return runtime


def _containerd_server(st: _Report, d: Obj, plugins: Obj) -> None:
    new = _table(plugins, "io.containerd.server.v1.grpc-tcp")
    old = _table(d, "grpc")
    tcp = _get(new, "address") or _get(old, "tcp_address")
    signs_in = _get(new, "tls_ca") or _get(old, "tcp_tls_ca")
    if tcp and not signs_in:
        st.find(
            f"containerd:tcp@{tcp}", "high" if _local(tcp) else "critical",
            f"containerd takes commands at {tcp} from anybody who reaches it",
            "It asks for no client certificate there (no tls_ca). Whoever can start containers with it is root on the "
            "node." + (" Pods in the node's own network reach that address." if _local(tcp) else ""),
            "Take the TCP address out: the kubelet uses the socket.", _CTD,
        )  # fmt: skip
    elif tcp:
        st.notes.append(f"containerd takes commands at {tcp} from holders of a certificate of {signs_in}")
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
    cri = _table(plugins, _CRI1)
    stream = _get(cri, "stream_server_address")
    if stream is not None and not _local(stream) and not _get(cri, "enable_tls_streaming", kind=bool):
        st.find(
            f"containerd:stream@{stream}", "medium", "what kubectl exec sends crosses the network unencrypted",
            f"containerd serves it at {stream or 'every address of the node'} without TLS. The kubelet asks for "
            "it from the node itself.",
            'Set stream_server_address = "127.0.0.1".', _CTD,
        )  # fmt: skip


def _program(st: _Report, runtime: str, handler: str, program: str) -> None:
    if program.startswith(_ANYBODYS):
        st.find(
            f"{runtime}:program:{handler}@{program}", "high",
            f"containers of the handler {handler} are started by {program}",
            "It runs as root on the node, and lies where others than root usually may write.",
            "Put the program where only root may write, and check what it is.", _CTD if runtime != "crio" else _CRIO,
        )  # fmt: skip
    else:
        st.notes.append(f"containers of the handler {handler} are started by {program}")


def _handler(st: _Report, handler: str, r: Obj, default: bool) -> None:
    who = f"every container without a runtimeClassName ({handler})" if default else f"a pod with the handler {handler}"
    if _get(r, "cgroup_writable", kind=bool):
        st.find(
            f"containerd:cgroups:{handler}", "medium", f"{who} may write to its cgroups",
            "cgroup_writable is true. It can then change its own limits, and more of the kernel is open to it.",
            "Set cgroup_writable = false, or keep it on a handler of its own for the pods that need it.", _CTD,
        )  # fmt: skip
    if _get(r, "privileged_without_host_devices_all_devices_allowed", kind=bool):
        st.notes.append(f"a privileged container of {handler} may use any device it makes a file for")
    if spec := _get(r, "base_runtime_spec"):
        st.open(
            f"containerd:base:{handler}@{spec}",
            f"what {who} starts with: {spec} on the node takes the place of containerd's own defaults and is not read",
        )
    passed = sorted({*_texts(r, "pod_annotations"), *_texts(r, "container_annotations")})
    if "*" in passed:
        st.find(
            f"containerd:annotations:{handler}", "medium", f"{who} hands every annotation of its pod to the runtime",
            "Some runtimes take their own settings from annotations, and whoever makes the pod writes them.",
            "Name the annotations that are needed.", _CTD,
        )  # fmt: skip
    elif passed:
        st.notes.append(f"{handler} takes these annotations of a pod: {', '.join(passed[:_MANY])}")
    program = _get(r, "options", "BinaryName") or _get(r, "runtime_path")
    kind = _get(r, "runtime_type") or ""
    if program:
        _program(st, "containerd", handler, program)
    elif kind and kind != "io.containerd.runc.v2":
        st.notes.append(f"containers of the handler {handler} are started by {kind}")


def _insecure(st: _Report, key: str, whose: str, why: str, fix: str, source: str) -> None:
    st.find(
        key, "high", f"images of {whose} are taken from whoever answers",
        f"{why} Whoever is on the way to the registry can put another image in. One that is named by digest is safe "
        "from that.",
        fix, source,
    )  # fmt: skip


def _containerd_registries(st: _Report, images: Obj, hosts: Sequence[tuple[str, str]] | None) -> None:
    registry = _table(images, "registry")
    configs, auths = _table(registry, "configs"), _table(registry, "auths")
    logins = [k for k in configs if any(_get(configs, k, "auth", s) for s in _SECRET)]
    logins += [k for k in auths if any(_get(auths, k, s) for s in _SECRET)]
    if logins:
        shown = ", ".join(sorted(set(logins))[:_MANY])
        st.find(
            f"containerd:login@{_digest(sorted(set(logins)))}", "medium",
            f"the login to {shown} is in containerd's configuration",
            "Every pod on the node can then use what it opens, and whoever reads the file has it.",
            "Give pods an imagePullSecret, or the kubelet a credential provider.", _CTD,
        )  # fmt: skip
    path = _get(registry, "config_path")
    if path:
        if hosts is None:
            st.open(f"containerd:hosts@{path}", f"what the hosts.toml files in {path} say: give a copy with --hosts")
        else:
            for name, text in hosts:
                _hosts_file(st, name, text)
        return
    if hosts:
        st.notes.append("containerd does not read the hosts.toml files: its config_path is empty")
    for host in configs:
        if _get(configs, host, "tls", "insecure_skip_verify", kind=bool):
            _insecure(st, f"containerd:unchecked:{host}", host, "insecure_skip_verify is true: the "
                      "registry's certificate is not checked.", "Give it the registry's CA with ca_file.",
                      _CTD)  # fmt: skip
    mirrors = _table(registry, "mirrors")
    for host in mirrors:
        for url in _texts(mirrors, host, "endpoint"):
            if _plain_http(url):
                whose = "every registry without a mirror of its own" if host == "*" else host
                _insecure(st, f"containerd:http:{host}@{_no_login(url)}", whose, f"They come from {_no_login(url)}, "
                          "without TLS.", "Use an address with https.", _CTD)  # fmt: skip


def _hosts_file(st: _Report, name: str, text: str) -> None:
    """One hosts.toml, for the registry its directory is named after (core/remotes/docker/config/hosts.go)."""
    folder = name.rpartition("/")[0].rpartition("/")[2]
    with_port = re.fullmatch(r"(.+)_(\d{1,5})_", folder)
    whose = f"{with_port[1]}:{with_port[2]}" if with_port else folder
    whose = "every registry without a file of its own" if folder == "_default" else whose or "?"
    try:
        d = _toml(name, text)
        found = []
        for url, held in [*_table(d, "host").items(), (_get(d, "server") or "", d)]:
            if not isinstance(held, dict):
                raise NotRead(f"host.{url} is no table")
            shown = _no_login(url) or "the registry itself"
            if _get(held, "skip_verify", kind=bool):
                found.append((f"containerd:unchecked:{whose}@{shown}", f"skip_verify is true for {shown} in {name}: "
                              "its certificate is not checked."))  # fmt: skip
            elif _plain_http(url):
                found.append((f"containerd:http:{whose}@{shown}", f"{name} takes them from {shown}, without TLS."))
    except NotRead as exc:
        st.find(
            f"containerd:unused:{name}@{_digest(text)}", "medium", f"containerd passes over {name}",
            f"It cannot read it ({exc}), writes that to its log, and goes to {whose} as if the file were not there.",
            "Correct the file.", _HOSTS,
        )  # fmt: skip
        return
    for key, why in found:
        _insecure(st, key, whose, why, "Use https, and give the registry's CA with ca.", _HOSTS)


def _camel(name: str) -> str:
    head, *rest = name.split("_")
    return head + "".join(w.capitalize() for w in rest)


def _started_since(st: _Report, files: Obj, info: Obj) -> None:
    """Hold what the files say to what ``crictl info`` says of the running containerd, setting by setting."""
    running = _get(info, "config", kind=dict)
    if not running or "containerd" not in running:
        raise NotRead("it has no config.containerd, as containerd's `crictl info` has")

    def walk(a: Obj, b: Obj, at: str) -> Iterable[tuple[str, Any, Any]]:
        for key, value in a.items():
            other = key if at.endswith(("runtimes.", "options.")) else _camel(key)
            if other not in b or (key in _FILLED_IN and not value):
                continue
            if isinstance(value, dict) and isinstance(b[other], dict):
                yield from walk(value, b[other], f"{at}{key}.")
            elif (value or None) != (b[other] or None) and not isinstance(value, dict):
                yield f"{at}{key}", value, b[other]
        if at.endswith("runtimes."):
            yield from ((f"{at}{key}", "none", "a handler") for key in b if key not in a)

    apart = sorted((k, repr(x), repr(y)) for k, x, y in walk(files, running, "") if not k.startswith("registry."))
    if apart:
        shown = "; ".join(f"{k} is {y[:60]} in the running one and {x[:60]} in the files" for k, x, y in apart[:5])
        st.find(
            f"containerd:running@{_digest(apart)}", "medium",
            "the running containerd uses other settings than its files",
            f"{shown}{f'; and {len(apart) - 5} more' if len(apart) > 5 else ''}. It reads them when it starts.",
            "Look into which of the two is meant, and start containerd again.", _CTD,
        )  # fmt: skip


# -- CRI-O -------------------------------------------------------------------------------------------------------------


def _crio(st: _Report, name: str, d: Obj) -> None:
    run, image, api = (_table(d, "crio", k) for k in ("runtime", "image", "api"))
    if "default_capabilities" not in run or "default_transport" not in image or "stream_address" not in api:
        st.open(
            f"crio:not-a-dump@{_digest(d)}",
            f"what {name} leaves out, and what the files beside it say: give the output of `crio status config` on the "
            "node, which holds every setting of the running CRI-O",
        )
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
    asks: dict[str, set[str]] = {}
    for kind, held in (("handler", handlers), ("workload", _table(run, "workloads"))):
        for key in sorted(held)[:200]:
            for word in _texts(held, key, "allowed_annotations"):
                asks.setdefault(word, set()).add(f"{kind} {key}")
    allowed = [x for x in _texts(run, "allowed_devices") if x.partition(":")[0] not in _DEVICES]
    if allowed and _ASK in asks:
        st.find(
            f"crio:asked-devices@{_digest(sorted(allowed))}", "high", "an annotation gives a pod devices of the node",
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
            st.find(
                f"crio:seccomp:{where}", "high", f"the runtime's own seccomp profile{on} lets every call through",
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
        if program := _get(handlers, handler, "runtime_path"):
            _program(st, "crio", handler, program)
    if hooks := _texts(run, "hooks_dir"):
        st.notes.append(f"CRI-O runs what the files in {', '.join(hooks[:_MANY])} name, as root and for each container")
    stream = _get(api, "stream_address")
    if stream is not None and not _local(stream) and not _get(api, "stream_enable_tls", kind=bool):
        st.find(
            f"crio:stream@{stream}", "medium", "what kubectl exec sends crosses the network unencrypted",
            f"CRI-O serves it at {stream or 'every address of the node'} without TLS.",
            'Set stream_address = "127.0.0.1".', _CRIO,
        )  # fmt: skip
    for host in dict.fromkeys(_texts(image, "insecure_registries")):
        if _local(host.partition("/")[0]):
            continue  # CRI-O brings 127.0.0.0/8 along
        _insecure(st, f"crio:unchecked:{host}", host, "It is in insecure_registries: CRI-O checks no certificate and "
                  "also takes plain HTTP.", "Take it out, and put the registry's CA in /etc/containers/certs.d.",
                  _CRIO)  # fmt: skip


def _registries(st: _Report, name: str, d: Obj) -> None:
    fix = "Take insecure out, and put the registry's CA in /etc/containers/certs.d."
    why = "insecure is true in {}: no certificate is checked, and plain HTTP is taken too."
    for r in _get(d, "registry", kind=list) or []:
        whose = _get(r, "prefix") or _get(r, "location") or "?"
        if _get(r, "blocked", kind=bool):
            continue
        for held, at in [(r, ""), *((m, _get(m, "location") or "?") for m in _get(r, "mirror", kind=list) or [])]:
            if _get(held, "insecure", kind=bool):
                key = f"registries:unchecked:{whose}" + (f"@{at}" if at else "")
                _insecure(
                    st,
                    key,
                    whose,
                    (f"They may come from the mirror {at}. " if at else "") + why.format(name),
                    fix,
                    _REG,
                )
    for host in _texts(d, "registries", "insecure", "registries"):
        _insecure(st, f"registries:unchecked:{host}", host, why.format(name), fix, _REG)
    search = _texts(d, "unqualified-search-registries") or _texts(d, "registries", "search", "registries")
    if len(search) > 1:
        st.notes.append(f"an image without a registry in its name is looked for at {', '.join(search[:_MANY])}, one "
                        "after the other")  # fmt: skip


# -- the signature policy ----------------------------------------------------------------------------------------------


def _pairs(pairs: list[tuple[str, Any]]) -> Obj:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise ValueError("a key is written twice")
    return out


def reference(image: str) -> tuple[str, str]:
    """(the repository, ":tag" or "@digest") of an image's name with what it leaves out filled in."""
    name, at, digest = image.strip().partition("@")
    host, slash, rest = name.partition("/")
    if not slash or not (host == "localhost" or "." in host or ":" in host):
        host, rest = "docker.io", name if slash else f"library/{name}"
    path, colon, tag = rest.partition(":")
    return f"{host}/{path}", f"@{digest}" if at else f":{tag if colon else 'latest'}"


def _scopes(image: str) -> list[str]:
    """The scopes of ``transports.docker`` that an image is looked for under, the closest first
    (signature/policy_eval.go, docker/policyconfiguration/naming.go)."""
    name, tail = reference(image)
    out = [name + tail]
    parts = name.split("/")
    out += ["/".join(parts[:n]) for n in range(len(parts), 0, -1)]
    labels = parts[0].partition(":")[0].split(".")
    return [*out, *(f"*.{'.'.join(labels[n:])}" for n in range(1, len(labels))), ""]


def _asks(rules: Any) -> str:
    """What a list of requirements comes to: every one of them has to hold."""
    kinds = [_get(r, "type") for r in rules] if isinstance(rules, list) else []
    known = {"insecureAcceptAnything", "reject", "signedBy", "signedBaseLayer", "sigstoreSigned"}
    if not kinds or not set(kinds) <= known:
        raise NotRead("a list of requirements is empty or holds one that is not known, and CRI-O refuses such a file")
    return "reject" if "reject" in kinds else "any" if set(kinds) == {"insecureAcceptAnything"} else "signed"


def _signatures(st: _Report, name: str, text: str, images: Sequence[str]) -> None:
    try:
        d = loads_bounded(text, object_pairs_hook=_pairs)
    except (ValueError, RecursionError) as exc:
        raise NotRead(f"it is no JSON that CRI-O takes: {str(exc)[:200]}") from exc
    if not isinstance(d, dict) or "default" not in d:
        raise NotRead("it has no default, and CRI-O refuses such a file")
    default = _asks(d["default"])
    scopes = {k: _asks(v) for k, v in _table(d, "transports", "docker").items()}

    def around(scope: str) -> tuple[str, str]:
        """The next wider scope there is, and what it asks."""
        wider = [s for s in _scopes(scope)[2:] if s in scopes and s != scope] if scope else []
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
    for image in dict.fromkeys(images):
        hit = next((s for s in _scopes(image) if s in scopes), None)
        if (default if hit is None else scopes[hit]) == "any":
            unchecked[image] = f"the entry {hit}" if hit else "the default"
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
    if (info := given.info) is not None and given.containerd is not None:

        def since() -> None:
            try:
                held = loads_bounded(info[1])
            except (ValueError, RecursionError) as exc:
                raise NotRead("it is no JSON") from exc
            _started_since(st, runtime, held if isinstance(held, dict) else {})

        part("containerd:running", info, since)
    if (crio := given.crio) is not None:
        part("crio", crio, lambda: _crio(st, crio[0], _toml(*crio)))
        if not given.registries:
            st.open("crio:registries", "whether CRI-O checks the certificate of each registry: /etc/containers/"
                    "registries.conf says so too. Give it with --registries")  # fmt: skip
    for one in given.registries:
        part(f"registries:{one[0]}", one, lambda one=one: _registries(st, one[0], _toml(*one)))  # type: ignore[misc]
    if (policy := given.policy) is not None:
        part("policy", policy, lambda: _signatures(st, policy[0], policy[1], given.images))
    elif given.images or given.crio is not None:
        why = "whether CRI-O asks for a signature: give /etc/containers/policy.json with --signature-policy"
        st.notes.append(why) if not given.images else st.open("policy", why)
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
        "limits": _LIMITS,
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


def text(r: Obj) -> str:
    lines = [f"kube-noob posture runtime: {r['verdict']}"]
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
