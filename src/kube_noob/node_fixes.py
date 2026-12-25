"""Which upstream versions carry the fix, for what a Node object says it runs (G618).

Every range is copied from the advisory named beside it, read on ``CHECKED``. A release line outside the ranges an
advisory prints is not affected. Where an advisory prints no range for a line that existed, or two sources disagree,
the line is in ``silent`` and is not determined. Fixes the kubelet and the
runtime cannot show (runc, the NVIDIA toolkit) are not here, because a Node object does not carry their versions.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

CHECKED = date(2026, 12, 23)
#: After this many days the list is old: a node with nothing against it is then not determined.
FRESH_DAYS = 90
#: The newest release line that existed when the advisories were read. They say nothing about a later one.
NEWEST = {"containerd": (2, 4), "cri-o": (1, 37)}

_OSS = "https://www.openwall.com/lists/oss-security/"
_GITLAB = "https://advisories.gitlab.com/golang/github.com/cri-o/cri-o/"
_CONTAINERD = "https://github.com/containerd/containerd/security/advisories/"
_K8S = "https://github.com/kubernetes/kubernetes/issues/"


@dataclass(frozen=True)
class Fix:
    cve: str
    component: str  # kubelet | containerd | cri-o
    severity: str  # as the advisory prints it, or from its printed CVSS score
    what: str
    needs: str
    #: (first affected, first fixed). "0" is every version before the fix; a span starts with its pre-releases.
    affected: tuple[tuple[str, str], ...]
    source: str
    #: Release lines the advisory says nothing about, as (from, before); "" is without end.
    silent: tuple[tuple[str, str], ...] = ()
    windows_only: bool = False
    note: str = ""


FIXES: tuple[Fix, ...] = (
    Fix(
        "CVE-2026-53488",
        "containerd",
        "critical",
        "a label on an image can run a command on the node",
        "an image with a crafted label",
        (("1.7.0", "1.7.33"), ("2.0.0", "2.0.10"), ("2.1.0", "2.1.9"), ("2.2.0", "2.2.5"), ("2.3.0", "2.3.2")),
        _CONTAINERD + "GHSA-xhf5-7wjv-pqxp",
        # The advisory starts at 1.7.0. 1.6.39 copies labels the same way (pkg/cri/server/helpers.go, buildLabels).
        (("0", "1.7.0"),),
        note="The advisory does not mention containerd before 1.7, whose code copies labels the same way.",
    ),
    Fix(
        "CVE-2026-95837",
        "containerd",
        "critical",
        "a container restored from a checkpoint keeps the checkpoint's privileges, not the pod's",
        "a crafted checkpoint image, with checkpoint restore available",
        (("2.1.0", "2.2.7"), ("2.3.0", "2.3.4")),
        _CONTAINERD + "GHSA-p7v4-vr35-mj6f",
    ),
    Fix(
        "CVE-2026-50195",
        "containerd",
        "critical",
        "a checkpoint image can replace another image on the node under its own name",
        "the right to create a pod",
        (("2.1.0", "2.1.9"), ("2.2.0", "2.2.5"), ("2.3.0", "2.3.2")),
        _OSS + "2026/06/19/2",
        (("0", "2.1.0"),),
    ),
    Fix(
        "CVE-2026-53492",
        "containerd",
        "critical",
        "a checkpoint image can ask for host devices",
        "the right to create a pod, with device injection (CDI) in use on the node",
        (("2.1.0", "2.1.9"), ("2.2.0", "2.2.5"), ("2.3.0", "2.3.2")),
        _CONTAINERD + "GHSA-33vj-92qq-66hc",
    ),
    Fix(
        "CVE-2026-53489",
        "containerd",
        "high",
        "a checkpoint image can show a file of the node through the pod's logs",
        "a crafted checkpoint image",
        (("2.1.0", "2.1.9"), ("2.2.0", "2.2.5"), ("2.3.0", "2.3.2")),
        _CONTAINERD + "GHSA-rgh6-rfwx-v388",
    ),
    Fix(
        "CVE-2024-25621",
        "containerd",
        "high",
        "containerd's directories can be read or changed by other users of the node",
        "an account on the node",
        (("0", "1.7.29"), ("2.0.0", "2.0.7"), ("2.1.0", "2.1.5"), ("2.2.0", "2.2.0")),
        "https://osv.dev/CVE-2024-25621",
    ),
    Fix(
        "CVE-2026-47262",
        "containerd",
        "medium",
        "a crafted image can exhaust containerd's memory and stop it",
        "a crafted image",
        (("1.7.0", "1.7.33"), ("2.0.0", "2.0.10"), ("2.1.0", "2.1.9"), ("2.2.0", "2.2.5"), ("2.3.0", "2.3.2")),
        _CONTAINERD + "GHSA-jpcc-p29g-p8mq",
    ),
    Fix(
        "CVE-2026-92574",
        "cri-o",
        "high",
        "a container restored from a checkpoint keeps the checkpoint's privileges, not the pod's",
        "the right to create a pod, and a crafted checkpoint image",
        (("1.34.0", "1.34.14"), ("1.35.0", "1.35.9"), ("1.36.0", "1.36.6")),
        "https://access.redhat.com/security/cve/CVE-2026-92574",
        # Red Hat names these fixed versions and says they are not released; CRI-O's release page lists later ones and
        # does not mention the CVE. OpenShift is affected from 4.17, which is CRI-O 1.30.
        (("1.30.0", "1.34.0"), ("1.34.14", "1.35.0"), ("1.35.9", "1.36.0"), ("1.36.6", "")),
        note="On the day this was read, Red Hat's page said the fixed versions were not released yet: check CRI-O's "
        "release notes for this CVE.",
    ),
    Fix(
        "CVE-2024-8676",
        "cri-o",
        "high",
        "a restored container can mount paths of the node it was never given",
        "access to the kubelet or to CRI-O's socket",
        (("0", "1.29.11"), ("1.30.0", "1.30.8"), ("1.31.0", "1.31.3")),
        _GITLAB + "CVE-2024-8676/",
    ),
    Fix(
        "CVE-2024-5154",
        "cri-o",
        "high",
        "a crafted image can write a file on the node",
        "a crafted image",
        (("1.28.6", "1.28.7"), ("1.29.4", "1.29.5"), ("1.30.0", "1.30.1")),
        _GITLAB + "CVE-2024-5154/",
    ),
    Fix(
        "CVE-2024-3154",
        "cri-o",
        "high",
        "a pod annotation can set any systemd property, and so run a command on the node",
        "the right to create a pod",
        (("0", "1.27.6"), ("1.28.0", "1.28.6"), ("1.29.0", "1.29.4")),
        _GITLAB + "CVE-2024-3154/",
    ),
    Fix(
        "CVE-2024-10220",
        "kubelet",
        "high",
        "a gitRepo volume can run a command on the node",
        "the right to create a pod",
        (("0", "1.28.12"), ("1.29.0", "1.29.7"), ("1.30.0", "1.30.3")),
        _K8S + "128885",
    ),
    Fix(
        "CVE-2025-0426",
        "kubelet",
        "medium",
        "checkpoint requests can fill the node's disk",
        "the kubelet's read-only port, which is off unless it is turned on, and a runtime that can make checkpoints",
        (("1.30.0", "1.30.10"), ("1.31.0", "1.31.6"), ("1.32.0", "1.32.2")),
        _K8S + "130016",
        (("1.29.0", "1.29.14"),),
    ),
    Fix(
        "CVE-2026-76654",
        "kubelet",
        "medium",
        "a pod can make a Windows node send its account's password hash to an attacker",
        "the right to create a pod on a Windows node",
        (("0", "1.34.12"), ("1.35.0", "1.35.9"), ("1.36.0", "1.36.5"), ("1.37.0", "1.37.1")),
        _OSS + "2026/09/23/36",
        windows_only=True,
    ),
)

SUPPORT_SOURCE = "https://kubernetes.io/releases/"
#: Kubernetes minor -> the last day upstream supports it.
SUPPORTED_UNTIL: dict[int, date] = {
    27: date(2024, 7, 16),
    28: date(2024, 10, 22),
    29: date(2025, 2, 28),
    30: date(2025, 7, 15),
    31: date(2025, 11, 11),
    32: date(2026, 2, 28),
    33: date(2026, 6, 28),
    34: date(2026, 10, 27),
    35: date(2027, 2, 28),
    36: date(2027, 6, 28),
    37: date(2027, 10, 28),
    38: date(2028, 2, 28),
}
