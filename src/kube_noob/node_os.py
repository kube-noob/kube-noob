"""Whether the operating system a Node names still gets security updates (G640).

``status.nodeInfo.osImage`` is the PRETTY_NAME of the node's os-release, so it says which release a node runs and not
which updates are on it. Three things it cannot say are never guessed:

- a system that names no release (Container-Optimized OS) or updates itself as a whole (Flatcar, Bottlerocket);
- OpenShift's own system (RHCOS): it is maintained as long as the OpenShift release it came with, and the kubelet's
  version says which one that is;
- a release the table does not know.

The dates are those of `build.os_support`, which also judges images, and the ones below. All were read on ``CHECKED``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

from kube_noob.build import os_support
from kube_noob.build.os_support import SUPPORT, Support, release

CHECKED = date(2026, 12, 24)

_WINDOWS = "https://endoflife.date/windows-server"
_AZURE = "https://learn.microsoft.com/en-us/azure/azure-linux/support-cycle"
_TALOS = "https://eol.wiki/talos-linux/"
OPENSHIFT_SOURCE = "https://access.redhat.com/support/policy/updates/openshift"
_EUS = "Red Hat's Extended Update Support, which not every subscription has"
#: OpenShift 4.x -> the end of maintenance support, and of the first term of Extended Update Support.
OPENSHIFT: dict[int, Support] = {
    6: Support(date(2022, 10, 27)),
    7: Support(date(2022, 8, 24)),
    8: Support(date(2023, 1, 27), date(2023, 4, 27), _EUS),
    9: Support(date(2023, 4, 18)),
    10: Support(date(2023, 9, 10)),
    11: Support(date(2024, 2, 10)),
    12: Support(date(2024, 7, 17), date(2025, 1, 17), _EUS),
    13: Support(date(2024, 11, 17)),
    14: Support(date(2025, 5, 1), date(2025, 10, 31), _EUS),
    15: Support(date(2025, 8, 27)),
    16: Support(date(2025, 12, 27), date(2026, 6, 27), _EUS),
    17: Support(date(2026, 4, 1)),
    18: Support(date(2026, 8, 25), date(2027, 2, 25), _EUS),
    19: Support(date(2026, 12, 17)),
    20: Support(date(2027, 4, 21), date(2027, 10, 21), _EUS),
    21: Support(date(2027, 8, 3)),
    22: Support(date(2027, 12, 31), date(2028, 6, 30), _EUS),
}
#: OpenShift 4.y runs Kubernetes 1.(y + 13).
_KUBERNETES_AHEAD = 13
#: The kubelet minors those releases bring.
KUBELETS = frozenset(y + _KUBERNETES_AHEAD for y in OPENSHIFT)

#: The build in a Windows node's kernelVersion -> the release, and the last day of security updates.
_WINDOWS_BUILDS: dict[str, tuple[str, date]] = {
    "14393": ("Windows Server 2016", date(2027, 1, 12)),
    "18362": ("Windows Server, version 1903", date(2020, 12, 8)),
    "18363": ("Windows Server, version 1909", date(2021, 5, 11)),
    "19041": ("Windows Server, version 2004", date(2021, 12, 14)),
    "19042": ("Windows Server, version 20H2", date(2022, 8, 9)),
    "20348": ("Windows Server 2022", date(2031, 10, 14)),
    "25398": ("Windows Server, version 23H2", date(2026, 5, 12)),
    "26100": ("Windows Server 2025", date(2034, 11, 14)),
}
#: Two releases carry this build, and only the name tells them apart.
_BUILD_2019, _UNTIL_2019, _UNTIL_1809 = "17763", date(2029, 1, 9), date(2020, 11, 10)
_WINDOWS_KERNEL = re.compile(r"10\.0\.(\d{5})(\.\d{1,6})?\Z", re.ASCII)

#: Talos 1.x -> the day the second minor version after it came out. The community patches the two newest, and the last
#: 1.10 and 1.12 came out within a day of these (siderolabs/talos, CHANGELOG.md of each release branch).
_TALOS_ENDED = {
    7: date(2024, 12, 17),
    8: date(2025, 4, 30),
    9: date(2025, 9, 1),
    10: date(2025, 12, 22),
    11: date(2026, 4, 27),
    12: date(2026, 9, 3),
    13: date(2026, 12, 23),
}

#: osImage -> the family and release of `build.os_support`. Anchored at both ends of what is read: a name that only
#: starts like one of these is another system.
_KNOWN: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (family, re.compile(pattern + r"(?: \([^()]{1,60}\))?\Z", re.ASCII))
    for family, pattern in (
        ("debian", r"Debian GNU/Linux (\d{1,2})"),
        ("ubuntu", r"Ubuntu (\d\d\.\d\d)(?:\.\d{1,2})?(?: LTS)?"),
        ("alpine", r"Alpine Linux v(\d\.\d{1,2})"),
        ("rhel", r"Red Hat Enterprise Linux(?: Server)? (\d{1,2})(?:\.\d{1,2})?"),
        ("amzn", r"Amazon Linux (2|2023)(?:\.\d[\d.]{0,30})?"),
        ("centos", r"CentOS (?:Linux|Stream) (\d{1,2})"),
        ("rocky", r"Rocky Linux (\d{1,2})(?:\.\d{1,2})?"),
        ("almalinux", r"AlmaLinux (\d{1,2})(?:\.\d{1,2})?"),
        ("ol", r"Oracle Linux Server (\d{1,2})(?:\.\d{1,2})?"),
        ("fedora", r"Fedora(?: Linux| CoreOS)? (\d\d)(?:\.\d[\d.]{0,30})?"),
        ("opensuse-leap", r"openSUSE Leap (\d\d\.\d)"),
        ("sl-micro", r"SUSE Linux (?:Enterprise )?Micro (\d\.\d)"),
        ("sles", r"SUSE Linux Enterprise Server (\d\d\.\d)"),
    )
)
_SLES = re.compile(r"SUSE Linux Enterprise Server (\d\d)(?: SP(\d))?\Z", re.ASCII)
_TALOS_NAME = re.compile(r"Talos \(v1\.(\d{1,3})\.\d{1,3}\)\Z", re.ASCII)
_AZURE_NAME = re.compile(r"(?:Microsoft )?Azure Linux 3\.0\Z")
_MARINER = re.compile(r"(?:CBL-Mariner(?:/Linux)?|Common Base Linux Mariner)(?: [12]\.0(?:\.\d{1,12})?)?\Z", re.ASCII)
_AMI = re.compile(r"Amazon Linux AMI(?: \d{4}\.\d\d)?\Z", re.ASCII)
_WHOLE = re.compile(r"Flatcar Container Linux|Bottlerocket OS |Container-Optimized OS|openSUSE Tumbleweed|Arch Linux\Z")
_RHCOS = re.compile(r"Red Hat Enterprise Linux CoreOS( |\Z)")


@dataclass(frozen=True)
class Verdict:
    """What is known of one node's operating system. ``ended`` is the day its updates ended; None when they go on.
    ``unknown`` says why neither can be said."""

    name: str
    key: str = ""
    ended: date | None = None
    longer: str = ""
    source: str = ""
    unknown: str = ""
    #: The exact day is not known, only that it was before ``ended``.
    before: bool = False


def is_openshift(image: str) -> bool:
    return bool(_RHCOS.match(image))


def _from(name: str, key: str, known: Support, source: str, today: date) -> Verdict:
    if today <= known.free:
        return Verdict(name, key, source=source)
    longer = ""
    if known.extended and known.extended != known.free:
        longer = f"{known.extension}, {'goes on until' if today <= known.extended else 'ended on'} {known.extended}."
    return Verdict(name, key, known.free, longer, source)


def openshift(kubelet_minor: int | None, today: date) -> Verdict:
    """RHCOS by the OpenShift release that brings this kubelet: they are one set of updates."""
    y = None if kubelet_minor is None else kubelet_minor - _KUBERNETES_AHEAD
    known = OPENSHIFT.get(y) if y is not None else None
    if y is None or known is None:
        return Verdict(
            "Red Hat Enterprise Linux CoreOS",
            "os=RHCOS" + (f" (kubelet 1.{kubelet_minor})" if kubelet_minor is not None else ""),
            source=OPENSHIFT_SOURCE,
            unknown="it is maintained as long as the OpenShift release it came with, and "
            + (
                "the kubelet does not say which one"
                if y is None
                else f"no dates are listed for kubelet 1.{kubelet_minor}"
            ),
        )
    name = f"OpenShift 4.{y} (kubelet 1.{kubelet_minor}) and its operating system"
    found = _from(name, f"os-ended=OpenShift 4.{y}", known, OPENSHIFT_SOURCE, today)
    if found.ended and known.extended and today > known.extended:
        return Verdict(name, found.key, found.ended, found.longer + " Red Hat sells longer terms.", found.source)
    return found


def _windows(image: str, kernel: str, today: date) -> Verdict:
    m = _WINDOWS_KERNEL.match(kernel)
    build = m[1] if m else ""
    if not image.startswith("Windows Server"):
        return Verdict(image, f"os={image}", source=_WINDOWS, unknown="it is not a Windows Server")
    if build == _BUILD_2019:
        name, until = (
            ("Windows Server 2019", _UNTIL_2019) if "2019" in image else ("Windows Server, version 1809", _UNTIL_1809)
        )
    elif build in _WINDOWS_BUILDS:
        name, until = _WINDOWS_BUILDS[build]
    else:
        return Verdict(image, f"os={image} {kernel}", source=_WINDOWS, unknown="its kernelVersion is not one listed")
    longer = "Microsoft sells Extended Security Updates for it." if name.endswith("2016") else ""
    return Verdict(name, f"os-ended={name}", until if today > until else None, longer, _WINDOWS)


def judge(image: str, kernel: str, windows: bool, kubelet_minor: int | None, today: date) -> Verdict:
    """``image`` and ``kernel`` are the Node's osImage and kernelVersion."""
    if windows:
        return _windows(image, kernel, today)
    if is_openshift(image):
        return openshift(kubelet_minor, today)
    m = _SLES.match(image)
    spelled = f"SUSE Linux Enterprise Server {m[1]}.{m[2] or 0}" if m else image
    for family, pattern in _KNOWN:
        if m := pattern.match(spelled):
            linux8 = family == "centos" and m[1] == "8" and image.startswith("CentOS Linux")
            table = "centos-linux" if linux8 else family
            known = SUPPORT.get((table, release(table, m[1])))
            if known is None:
                break
            return _from(image, f"os-ended={image}", known, os_support.SOURCES[table], today)
    if m := _TALOS_NAME.match(image):
        minor = int(m[1])
        if minor <= max(_TALOS_ENDED):
            ended = _TALOS_ENDED.get(minor)
            by = _TALOS_ENDED[min(_TALOS_ENDED)]
            longer = "Sidero Labs sells support, which this does not know about."
            return Verdict(image, f"os-ended={image}", ended or by, longer, _TALOS, before=ended is None)
        why = "the community supports the newest releases only, and the date the next one comes is not known here"
        return Verdict(image, f"os={image}", source=_TALOS, unknown=why)
    if _AZURE_NAME.match(image):
        why = "Microsoft gives no date: roughly three years after AKS 1.32"
        return Verdict(image, f"os={image}", source=_AZURE, unknown=why)
    if _MARINER.match(image):
        return Verdict(f"{image} (Azure Linux 2.0 or older)", f"os-ended={image}", date(2025, 11, 30), "", _AZURE)
    if _AMI.match(image):
        return Verdict(image, f"os-ended={image}", date(2023, 12, 31), "", "https://endoflife.date/amazon-linux")
    if _WHOLE.match(image):
        why = "it is updated as a whole, so what counts is how old this version is, and that is not listed here"
        return Verdict(image, f"os={image}", unknown=why)
    return Verdict(image, f"os={image}" if image else "", unknown="it is not a release listed here" if image else "")
