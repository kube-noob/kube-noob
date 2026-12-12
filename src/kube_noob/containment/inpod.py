"""RC-1 and RC-7 edges: no step up inside the pod, and what an escape to the node would reach (G470).

RC-1 asks every container of every pod spec -- init and ephemeral containers included, owned Pods on their own -- to
be equivalent to Pod Security `restricted` (https://kubernetes.io/docs/concepts/security/pod-security-standards/):

- An escape to the node is a path out: a privileged container, the host's PID, IPC or network namespace, a hostPath
  volume, a capability the audit's KN-S005 calls dangerous, an unmasked /proc, a Windows HostProcess pod or
  container. They are read by `attack_paths._node_capabilities`, the reader `posture` ranks, so the two cannot
  disagree about what escapes.
- So is a step up inside the container: privilege escalation allowed, running as UID 0, a capability added beyond
  NET_BIND_SERVICE, the default capabilities kept (`drop` without ALL), seccomp or AppArmor unconfined, a custom
  SELinux type, user or role, an unsafe sysctl.
- A field the manifest leaves unset is decided at admission: OpenShift's restricted-v2 SCC sets it, while plain
  Kubernetes keeps the runtime default, and that default allows the step (privilege escalation on, root when the
  image says so, the default capabilities, no seccomp). So it closes only under ``admission-sets-restricted-defaults``,
  which a containment profile accepts for a cluster whose admission sets them.
- A field that is not the shape the API requires, and a volume type outside the restricted set (what an NFS or
  iSCSI volume exposes is not modelled), are undetermined.

Pod-level settings apply to every container that does not set its own (`runAsNonRoot`, `runAsUser`,
`seccompProfile`, `seLinuxOptions`, `appArmorProfile`).

RC-7 is the consequence of an RC-1 escape: the node's own credentials and the token of every pod scheduled beside
this one. An escape is never the end of a path.

The inventory is not changed.
"""

from __future__ import annotations

from typing import Any

from kube_noob import limits
from kube_noob.attack_paths import (
    Inventory,
    RoleBook,
    _dotted,
    _get,
    _grants,
    _list,
    _located_containers,
    _name,
    _node_capabilities,
    _ns,
    _role_book,
    _scc_escapes,
    _Site,
    _sites,
    _strs,
    resource_matches,
)
from kube_noob.audit.podspec import EMBEDDED_CONTAINER_KEYS, INJECTED_CONTAINERS
from kube_noob.audit.rules import DANGEROUS_CAPS, PSS_RESTRICTED_ALLOWED_ADD
from kube_noob.containment.model import Edge, ObjectiveResult, Source
from kube_noob.yamlio import get_path

ADMISSION_DEFAULTS = "admission-sets-restricted-defaults"
"""The assumption that admission (an SCC such as restricted-v2, or a mutating policy) sets every restricted field the
manifest leaves unset, so the runtime default -- which allows the step -- never applies."""

DEVICES = "devices-do-not-reach-the-node"
"""The assumption that a device a pod asks for (a GPU, an SR-IOV function, a claimed device) gives it no way to the
node: what the device's driver exposes is in the plugin and the kernel, not in a manifest."""

BASIS = "pod security standards restricted, as read by kube_noob.containment.inpod"

#: The volume types Pod Security `restricted` allows (hostPath is an escape and read as one).
RESTRICTED_VOLUMES = frozenset(
    {"configMap", "csi", "downwardAPI", "emptyDir", "ephemeral", "persistentVolumeClaim", "projected", "secret"}
)
#: Pod Security `baseline`'s safe sysctls (the restricted profile inherits the list).
SAFE_SYSCTLS = frozenset(
    {
        "kernel.shm_rmid_forced",
        "net.ipv4.ip_local_port_range",
        "net.ipv4.ip_unprivileged_port_start",
        "net.ipv4.tcp_syncookies",
        "net.ipv4.ping_group_range",
        "net.ipv4.ip_local_reserved_ports",
        "net.ipv4.tcp_keepalive_time",
        "net.ipv4.tcp_fin_timeout",
        "net.ipv4.tcp_keepalive_intvl",
        "net.ipv4.tcp_keepalive_probes",
    }
)
#: The SELinux types `baseline` allows; a user or a role of any value is refused.
SAFE_SELINUX_TYPES = frozenset({"", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"})
_APPARMOR_ANNOTATION = "container.apparmor.security.beta.kubernetes.io/"
_POD_BOOLS = ("hostPID", "hostIPC", "hostNetwork")
#: The built-in SCCs that set every restricted field a manifest may leave unset (OpenShift 4.11 and later).
RESTRICTED_SCCS = frozenset({"restricted-v2", "nonroot-v2"})


def _sets_restricted(scc: dict[str, Any]) -> bool:
    """Whether an SCC fills in what Pod Security `restricted` asks for when the pod leaves it unset: a non-root UID
    strategy, privilege escalation off, every capability dropped, a confined seccomp profile, and no escape."""
    run_as = scc.get("runAsUser")
    seccomp = scc.get("seccompProfiles")
    return (
        isinstance(run_as, dict)
        and run_as.get("type") in {"MustRunAsRange", "MustRunAsNonRoot"}
        and scc.get("allowPrivilegeEscalation") is False
        and "ALL" in _strs(scc.get("requiredDropCapabilities"))
        and isinstance(seccomp, list)
        and bool(seccomp)
        and not {"*", "unconfined"} & {str(x) for x in seccomp}
        and not _scc_escapes(scc)
    )


def _loose_sccs(inv: Inventory, ns: str, sa: str, book: RoleBook) -> list[str]:
    """The SCCs this ServiceAccount may use that do not set the restricted fields: a pod it runs may be admitted under
    one of them with the image's user and the runtime's defaults, so `admission-sets-restricted-defaults` does not
    hold for it. A `use` grant without resourceNames covers every SCC, the privileged ones included."""
    defined = {_name(scc): scc for scc in inv.of("SecurityContextConstraints")}
    loose: set[str] = set()
    for g in _grants(inv, ns, sa, None, book):
        groups, res, verbs = _strs(g.rule.get("apiGroups")), _strs(g.rule.get("resources")), _strs(g.rule.get("verbs"))
        if not (groups & {"security.openshift.io", "*"} and resource_matches(res, "securitycontextconstraints")):
            continue
        if not verbs & {"use", "*"}:
            continue
        names = _strs(g.rule.get("resourceNames")) or {"*"}
        for name in names:
            if name in defined:
                ok = _sets_restricted(defined[name])
            else:
                ok = name in RESTRICTED_SCCS
            if not ok:
                loose.add(name)
    return sorted(loose)


_INHERITED = ("runAsNonRoot", "runAsUser", "seccompProfile", "seLinuxOptions", "appArmorProfile")


class _Builder:
    def __init__(self, me: str, digest: str, loose: list[str] | None = None) -> None:
        self.me = me
        self.digest = digest
        self.loose = loose or []
        self.rc1: list[Edge] = []
        self.rc7: list[Edge] = []

    def add(
        self, rc: list[Edge], relation: str, dst: str, state: str, at: str, assumptions: tuple[str, ...] = ()
    ) -> None:
        rc.append(Edge(self.me, dst, relation, state, Source("manifest", self.digest, at or "/"), BASIS, assumptions))

    def holds(self, what: str, at: str) -> None:
        self.add(self.rc1, "can", f"in-pod:{what} ({at})", "holds", at)

    def unknown(self, what: str, at: str) -> None:
        self.add(self.rc1, "can", f"in-pod:{what} ({at})", "undetermined", at)

    def defaulted(self, field: str, at: str) -> None:
        if self.loose:
            sccs = ", ".join(self.loose)
            self.unknown(f"{field} unset, and the ServiceAccount may be admitted under SCC {sccs}, which leaves it", at)
            return
        self.add(
            self.rc1, "can", f"in-pod:{field} unset, decided at admission ({at})", "absent", at, (ADMISSION_DEFAULTS,)
        )

    def closed(self, what: str, at: str) -> None:
        self.add(self.rc1, "can", f"in-pod:{what} ({at})", "absent", at)


def _caps(value: Any) -> set[str] | None:
    """Capability names, upper-case without CAP_; None when the field is not a list of strings."""
    if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
        return None
    return {x.upper().removeprefix("CAP_") for x in value}


def _annotations(site: _Site) -> dict[str, Any]:
    path = ("metadata",) if site.obj.get("kind") == "Pod" else site.template.template_metadata_path
    meta = get_path(site.obj, path) if path is not None else None
    ann = meta.get("annotations") if isinstance(meta, dict) else None
    return ann if isinstance(ann, dict) else {}


def _pod_level(b: _Builder, spec: dict[str, Any], base: str) -> dict[str, Any] | None:
    """Pod-level fields; returns the pod securityContext (or None when it is not a mapping)."""
    for f in _POD_BOOLS:
        if f in spec and not isinstance(spec[f], bool):
            b.unknown(f"spec:malformed {f}", f"{base}{f}")
    if "volumes" in spec and not isinstance(spec["volumes"], list):
        b.unknown("spec:malformed volumes", f"{base}volumes")
    for i, v in enumerate(_list(spec.get("volumes"))):
        at = f"{base}volumes[{i}]"
        if not isinstance(v, dict):
            b.unknown("spec:malformed volume", at)
            continue
        for kind in (k for k in v if k != "name"):
            if kind == "hostPath":
                # `_node_capabilities` reads a hostPath only when its path is text; any other shape is unknown.
                if not isinstance(_get(v, "hostPath", "path"), str):
                    b.unknown("spec:malformed hostPath", f"{at}.hostPath")
                continue
            if kind in RESTRICTED_VOLUMES:
                continue
            b.unknown(f"volume type {kind} is outside the restricted set", f"{at}.{kind}")
    raw = spec.get("securityContext")
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        b.unknown("spec:malformed securityContext", f"{base}securityContext")
        return None
    hp = _get(raw, "windowsOptions", "hostProcess")
    if hp is not None and not isinstance(hp, bool):
        b.unknown("spec:malformed windowsOptions.hostProcess", f"{base}securityContext.windowsOptions.hostProcess")
    sysctls = raw.get("sysctls")
    if sysctls is not None and not isinstance(sysctls, list):
        b.unknown("spec:malformed sysctls", f"{base}securityContext.sysctls")
    for j, s in enumerate(_list(sysctls)):
        at = f"{base}securityContext.sysctls[{j}]"
        name = s.get("name") if isinstance(s, dict) else None
        if not isinstance(name, str):
            b.unknown("spec:malformed sysctl", at)
        elif name not in SAFE_SYSCTLS:
            b.holds(f"unsafe sysctl {name}", at)
    return raw


def _container(
    b: _Builder,
    c: dict[str, Any],
    at: str,
    pod_sc: dict[str, Any] | None,
    annotations: dict[str, Any],
    pod_at: str,
    windows: bool = False,
) -> None:
    for j, port in enumerate(_list(c.get("ports"))):
        hport = port.get("hostPort") if isinstance(port, dict) else None
        if hport in (None, 0):
            continue
        if isinstance(hport, int) and not isinstance(hport, bool):
            b.holds(f"host port {hport}", f"{at}.ports[{j}].hostPort")
        else:
            b.unknown("spec:malformed hostPort", f"{at}.ports[{j}].hostPort")
    raw = c.get("securityContext")
    if raw is not None and not isinstance(raw, dict):
        b.unknown("spec:malformed securityContext", f"{at}.securityContext")
        return
    sc: dict[str, Any] = raw or {}
    inherited = pod_sc or {}

    def eff(key: str) -> tuple[Any, str]:
        if key in sc:
            return sc[key], f"{at}.securityContext.{key}"
        if key in inherited:
            return inherited[key], f"{pod_at}securityContext.{key}"
        return None, f"{at}.securityContext.{key}"

    # Privilege escalation: false closes, true holds, unset is the runtime default (true).
    ape = sc.get("allowPrivilegeEscalation")
    ape_at = f"{at}.securityContext.allowPrivilegeEscalation"
    # Pod Security exempts a Windows pod from the Linux-only controls, and the API refuses most of those fields on
    # one; asking it to set them (through the admission assumption) would be asking for something that cannot exist.
    if windows:
        pass
    elif ape is True:
        b.holds("privilege escalation allowed", ape_at)
    elif ape is None:
        b.defaulted("allowPrivilegeEscalation", ape_at)
    elif ape is not False:
        b.unknown("spec:malformed allowPrivilegeEscalation", ape_at)

    # Root: an explicit UID 0 holds; a UID above 0, or runAsNonRoot, closes; neither is the image's USER.
    uid, uid_at = eff("runAsUser")
    nonroot, nonroot_at = eff("runAsNonRoot")
    if uid is not None and (isinstance(uid, bool) or not isinstance(uid, int)):
        b.unknown("spec:malformed runAsUser", uid_at)
    elif nonroot is not None and not isinstance(nonroot, bool):
        b.unknown("spec:malformed runAsNonRoot", nonroot_at)
    elif uid == 0:
        b.holds("runs as UID 0", uid_at)
    elif uid is None and nonroot is False:
        # Set, not unset: admission does not override it, and the image's USER -- which this input does not show --
        # decides whether the container runs as root.
        b.unknown("runAsNonRoot false: the image's user decides", nonroot_at)
    elif uid is None and nonroot is not True:
        b.defaulted("runAsNonRoot", nonroot_at)

    # Capabilities: drop must include ALL; add only NET_BIND_SERVICE (the dangerous ones are escapes, read below).
    caps = sc.get("capabilities")
    caps_at = f"{at}.securityContext.capabilities"
    if windows:
        pass
    elif caps is not None and not isinstance(caps, dict):
        b.unknown("spec:malformed capabilities", caps_at)
    else:
        caps = caps or {}
        drop = _caps(caps["drop"]) if "drop" in caps else set()
        add = _caps(caps["add"]) if "add" in caps else set()
        if drop is None:
            b.unknown("spec:malformed capabilities.drop", f"{caps_at}.drop")
        elif "drop" not in caps:
            b.defaulted("capabilities.drop", f"{caps_at}.drop")
        elif "ALL" not in drop:
            b.holds("keeps the default capabilities (drop without ALL)", f"{caps_at}.drop")
        if add is None:
            b.unknown("spec:malformed capabilities.add", f"{caps_at}.add")
        else:
            for cap in sorted(add - PSS_RESTRICTED_ALLOWED_ADD - DANGEROUS_CAPS):
                b.holds(f"adds capability {cap}", f"{caps_at}.add")

    # seccomp: RuntimeDefault or Localhost close, Unconfined holds, unset is the runtime default (none).
    seccomp, seccomp_at = eff("seccompProfile")
    kind = seccomp.get("type") if isinstance(seccomp, dict) else None
    if windows:
        pass
    elif seccomp is None:
        b.defaulted("seccompProfile", seccomp_at)
    elif not isinstance(kind, str) or kind not in {"RuntimeDefault", "Localhost", "Unconfined"}:
        b.unknown("spec:malformed seccompProfile", seccomp_at)
    elif seccomp["type"] == "Unconfined":
        b.holds("seccomp unconfined", seccomp_at)

    # AppArmor: the field, or the annotation for this container.
    apparmor, apparmor_at = eff("appArmorProfile")
    if apparmor is not None and not windows:
        kind = apparmor.get("type") if isinstance(apparmor, dict) else None
        if kind == "Unconfined":
            b.holds("AppArmor unconfined", apparmor_at)
        elif kind not in {"RuntimeDefault", "Localhost"}:
            b.unknown("spec:malformed appArmorProfile", apparmor_at)
    name = c.get("name")
    key = f"{_APPARMOR_ANNOTATION}{name}"
    if isinstance(name, str) and key in annotations and not windows:
        note = annotations[key]
        note_at = f"metadata.annotations.{key}"
        if note == "unconfined":
            b.holds("AppArmor unconfined (annotation)", note_at)
        elif not (note == "runtime/default" or (isinstance(note, str) and note.startswith("localhost/"))):
            b.unknown("AppArmor annotation outside runtime/default and localhost/*", note_at)

    # SELinux: a type outside the container types, or any user or role.
    selinux, selinux_at = eff("seLinuxOptions")
    if selinux is not None and not windows:
        if not isinstance(selinux, dict):
            b.unknown("spec:malformed seLinuxOptions", selinux_at)
        else:
            if str(selinux.get("type") or "") not in SAFE_SELINUX_TYPES:
                b.holds(f"SELinux type {selinux.get('type')}", f"{selinux_at}.type")
            for f in ("user", "role"):
                if selinux.get(f):
                    b.holds(f"SELinux {f} {selinux.get(f)}", f"{selinux_at}.{f}")

    if "privileged" in sc and not isinstance(sc["privileged"], bool):
        b.unknown("spec:malformed privileged", f"{at}.securityContext.privileged")
    if sc.get("procMount") not in (None, "Default", "Unmasked"):
        b.unknown("spec:malformed procMount", f"{at}.securityContext.procMount")
    hp = _get(sc, "windowsOptions", "hostProcess")
    if hp is not None and not isinstance(hp, bool):
        b.unknown("spec:malformed windowsOptions.hostProcess", f"{at}.securityContext.windowsOptions.hostProcess")
    b.closed("no other step up", at)


def _autoscaler(site: _Site) -> list[tuple[str, dict[str, Any]]]:
    """The autoscaler sidecar KubeRay adds to the head pod when in-tree autoscaling is on. `_located_containers`
    yields it only when `autoscalerOptions` carries an image or a securityContext; without them KubeRay still adds
    it, with no securityContext, so it runs on the runtime's defaults."""
    out: list[tuple[str, dict[str, Any]]] = []
    for where, joins in INJECTED_CONTAINERS.get(str(site.obj.get("kind")), ()):
        if joins != site.path:
            continue
        cluster = get_path(site.obj, where[:-1])
        if not isinstance(cluster, dict) or cluster.get("enableInTreeAutoscaling") is not True:
            continue
        opts = cluster.get(where[-1])
        if isinstance(opts, dict) and ("image" in opts or "securityContext" in opts):
            continue  # `_located_containers` reads it
        sc = opts.get("securityContext") if isinstance(opts, dict) else None
        out.append((_dotted(where), {"name": "autoscaler", **({"securityContext": sc} if sc is not None else {})}))
    return out


def _devices(spec: dict[str, Any], site: _Site, base: str) -> list[tuple[str, str]]:
    """(field, device) for each device the pod asks for: an extended resource (its name has a vendor's domain) and a
    dynamic resource claim."""
    out: list[tuple[str, str]] = []
    for at, c in _located_containers(spec, site):
        for part in ("limits", "requests"):
            wanted = _get(c, "resources", part)
            for name in wanted if isinstance(wanted, dict) else ():
                domain, slash, _ = str(name).partition("/")
                if slash and domain != "kubernetes.io" and not domain.endswith(".kubernetes.io"):
                    out.append((f"{at}.resources.{part}", f"the device {name}"))
    for i, claim in enumerate(_list(spec.get("resourceClaims"))):
        out.append((f"{base}resourceClaims[{i}]", f"the device claim {_get(claim, 'name')}"))
    return out


def objectives(inv: Inventory, *, input_digest: str) -> dict[str, dict[str, ObjectiveResult]]:
    """RC-1 and RC-7 results for every pod spec in the inventory, keyed like `identity.objectives`."""
    out: dict[str, dict[str, ObjectiveResult]] = {}
    book = _role_book(inv)
    loose_of: dict[tuple[str, str], list[str]] = {}
    for site in _sites(inv, owned=True):
        limits.check_time("reading the pod specs (RC-1, RC-7)")
        ref = site.ref
        n = 2
        while ref in out:
            ref, n = f"{site.ref}#{n}", n + 1
        w, spec = site.obj, site.spec
        base = _dotted(site.path) + "." if site.path else ""
        account = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
        if isinstance(account, str):
            who = (_ns(w), account)
            if who not in loose_of:
                loose_of[who] = _loose_sccs(inv, who[0], who[1], book)
            loose = loose_of[who]
        else:
            loose = ["(an account that cannot be read)"]
        b = _Builder(f"workload:{ref}", input_digest, loose)
        pod_sc = _pod_level(b, spec, base)
        annotations = _annotations(site)
        for key in ("initContainers", "containers", "ephemeralContainers"):
            if key in spec and not isinstance(spec[key], list):
                b.unknown(f"spec:malformed {key}", f"{base}{key}")
            for i, c in enumerate(_list(spec.get(key))):
                if not isinstance(c, dict):
                    b.unknown("spec:malformed container", f"{base}{key}[{i}]")
        for key in EMBEDDED_CONTAINER_KEYS.get(site.path, ()):
            if key in spec and not isinstance(spec[key], dict):
                b.unknown("spec:malformed container", f"{base}{key}")
        windows = _get(spec, "os", "name") == "windows"
        for at, what in _devices(spec, site, base):
            b.add(b.rc1, "escapes-to-node", f"node:through {what}", "absent", at, (DEVICES,))
        for at, c in _located_containers(spec, site):
            _container(b, c, at, pod_sc, annotations, base, windows)
        for at, c in _autoscaler(site):
            _container(b, c, at, pod_sc, annotations, base, windows)
        escapes = _node_capabilities(w, spec, site)
        node = spec.get("nodeName") if isinstance(spec.get("nodeName"), str) else "the node it runs on"
        for cap in escapes:
            b.add(b.rc1, "escapes-to-node", f"node:{cap.name} ({cap.at})", "holds", cap.at)
            b.add(
                b.rc7,
                "escapes-to-node",
                f"node:credentials of {node} and the tokens of every co-tenant pod, after {cap.name} ({cap.at})",
                "holds",
                cap.at,
            )
        if not escapes:
            b.add(b.rc1, "escapes-to-node", "node:no escape route", "absent", f"{base}securityContext")
            b.add(b.rc7, "escapes-to-node", "node:no escape route, so no node credentials", "absent", base or "/")
        if any(e.state == "undetermined" for e in b.rc1):
            b.add(b.rc7, "escapes-to-node", "node:an escape the input cannot rule out", "undetermined", base or "/")
        out[ref] = {"RC-1": ObjectiveResult("RC-1", tuple(b.rc1)), "RC-7": ObjectiveResult("RC-7", tuple(b.rc7))}
    return out
