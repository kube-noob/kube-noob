"""File capabilities: rights of root that a program's file carries, as the kernel reads them (G652).

``setcap cap_net_raw=ep /bin/ping`` writes them to the extended attribute ``security.capability``, an image layer holds
that as the PAX record ``SCHILY.xattr.security.capability``, and a runtime writes it back. Two things follow:

- whoever starts the program gets the capability, as with a setuid program, unless the container may not have it;
- a program that says "I need this from the start" (the effective flag) does not start at all in a container whose
  bounding set lacks it: ``execve`` gives EPERM (security/commoncap.c, ``bprm_caps_from_vfs_caps``).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any

from kube_noob.applied import CAPS, DEFAULT_CAPS

#: The PAX record of a layer's file that holds them
RECORD = "SCHILY.xattr.security.capability"
#: What containerd gives one that asks for nothing
CONTAINERD_CAPS = DEFAULT_CAPS
#: What CRI-O gives a container that asks for nothing (internal/config/capabilities/capabilities_linux.go)
CRIO_CAPS = DEFAULT_CAPS - {"MKNOD", "NET_RAW", "SETFCAP", "SYS_CHROOT", "AUDIT_WRITE"}
#: What a container has without asking, and that makes whoever starts such a program root or as good as that
POWER = {
    "SETUID": "become root",
    "SETGID": "take any group",
    "DAC_OVERRIDE": "read and write every file",
    "CHOWN": "take over any file",
    "FOWNER": "change the rights of any file",
    "SETFCAP": "give any program every capability",
}
_EFFECTIVE = 1
_REVISION = 0xFF000000


@dataclass(frozen=True)
class FileCaps:
    permitted: frozenset[str]
    #: Whether the program needs them from its start: without all of them it is not started
    effective: bool
    #: The user of the node that is root in the user namespace these are for; 0 for every container
    root: int = 0


def decode(raw: bytes) -> FileCaps | None:
    """What the kernel makes of the attribute, None where it takes it for none of its forms (it refuses to store or to
    start such a file; the oldest form it still reads, and no longer stores)."""
    if len(raw) < 4:
        return None
    (magic,) = struct.unpack_from("<I", raw)
    size = {0x02000000: 20, 0x03000000: 24}.get(magic & _REVISION)
    if size != len(raw) or magic & ~_REVISION & ~_EFFECTIVE:
        return None
    low, _, high, _ = struct.unpack_from("<4I", raw, 4)
    held = low | high << 32
    root = struct.unpack_from("<I", raw, 20)[0] if size == 24 else 0
    return FileCaps(frozenset(c for i, c in enumerate(CAPS) if held >> i & 1), bool(magic & _EFFECTIVE), root)


def named(caps: frozenset[str] | set[str]) -> str:
    return ", ".join(sorted(caps))


def _asked(name: object, crio: bool) -> str:
    """A name under ``capabilities`` as a runtime takes it, "" where it means nothing there. Both add ``CAP_`` to it.
    containerd adds it to a name that has it already too (internal/cri/opts/spec_opts.go): nothing is then given or
    dropped. CRI-O leaves such a name as it is written (toCAPPrefixed, internal/factory/container), and capitals count.
    """
    text = str(name)
    if not text.upper().startswith("CAP_"):
        return text.upper()
    return text[4:] if crio and text.isupper() and text != "CAP_ALL" else ""


def bounding(box: dict[str, Any], crio: bool = False) -> frozenset[str]:
    """The most a container's programs can ever hold, by its spec and the runtime."""
    own = box.get("securityContext")
    own = own if isinstance(own, dict) else {}
    if own.get("privileged") is True:
        return frozenset(CAPS)
    asked = own.get("capabilities")
    asked = asked if isinstance(asked, dict) else {}
    lists = [v if isinstance(v := asked.get(k), list) else [] for k in ("add", "drop")]
    add, drop = ({_asked(c, crio) for c in held} for held in lists)
    given = set(CAPS) if "ALL" in add else set(CRIO_CAPS if crio else CONTAINERD_CAPS)
    if "ALL" in drop:
        given = set()
    return frozenset((given | (add & set(CAPS))) - drop)
