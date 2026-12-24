"""Until when the operating systems container images are built on get free security updates (G620).

Read on 2026-12-24 from the page named beside each family. A page that gives a month is stored as that month's last
day. ``extended`` is a longer term that is paid, or run by others than the distribution's security team; its name says
which. An image that states its own ``SUPPORT_END`` in os-release is believed before this table.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date

_LTS = "Debian LTS"


@dataclass(frozen=True)
class Support:
    until: date
    extended: date | None = None
    extension: str = ""

    @property
    def free(self) -> date:
        """The last day of updates nobody pays for."""
        return self.extended if self.extended and self.extension == _LTS else self.until


SOURCES = {
    "debian": "https://www.debian.org/releases/",
    "ubuntu": "https://ubuntu.com/security/esm",
    "alpine": "https://endoflife.date/alpine-linux",
    "rhel": "https://access.redhat.com/support/policy/updates/ubi",
    "amzn": "https://aws.amazon.com/linux/amazon-linux-2023/faqs/",
    "centos": "https://blog.centos.org/2023/04/end-dates-are-coming-for-centos-stream-8-and-centos-linux-7/",
    "centos-linux": "https://centos.org/distro-faq/",
    "rocky": "https://docs.rockylinux.org/10/releases/",
    "almalinux": "https://almalinux.org/",
    "fedora": "https://discussion.fedoraproject.org/t/fedora-linux-43-has-reached-end-of-life/210034",
    "ol": "https://www.oracle.com/a/ocom/docs/lifetime-support-policy-operating-system.pdf",
    "sles": "https://endoflife.date/sles",
    "sl-micro": "https://endoflife.date/suse-linux-micro",
    "opensuse-leap": "https://endoflife.date/opensuse",
}
_ESM, _ELS = "Ubuntu Pro, paid", "Red Hat's extended life cycle, paid"
_LTSS = "SUSE's long-term service pack support, paid"
#: (ID, release) -> its support. The release is VERSION_ID cut to what the family counts in: see `release`.
SUPPORT: dict[tuple[str, str], Support] = {
    ("debian", "8"): Support(date(2018, 6, 17), date(2020, 6, 30), _LTS),
    ("debian", "9"): Support(date(2020, 7, 6), date(2022, 6, 30), _LTS),
    ("debian", "10"): Support(date(2022, 6, 30), date(2024, 6, 30), _LTS),
    ("debian", "11"): Support(date(2024, 8, 14), date(2026, 8, 31), _LTS),
    ("debian", "12"): Support(date(2026, 7, 12), date(2028, 6, 30), _LTS),
    ("debian", "13"): Support(date(2028, 8, 9), date(2030, 6, 30), _LTS),
    ("ubuntu", "14.04"): Support(date(2019, 4, 2), date(2024, 4, 2), _ESM),
    ("ubuntu", "16.04"): Support(date(2021, 4, 2), date(2026, 4, 2), _ESM),
    ("ubuntu", "18.04"): Support(date(2023, 5, 31), date(2028, 5, 31), _ESM),
    ("ubuntu", "20.04"): Support(date(2025, 5, 31), date(2030, 5, 31), _ESM),
    ("ubuntu", "22.04"): Support(date(2027, 5, 31), date(2032, 5, 31), _ESM),
    ("ubuntu", "24.04"): Support(date(2029, 5, 31), date(2034, 5, 31), _ESM),
    ("ubuntu", "26.04"): Support(date(2031, 4, 30), date(2036, 5, 31), _ESM),
    ("ubuntu", "20.10"): Support(date(2021, 7, 22)),
    ("ubuntu", "21.04"): Support(date(2022, 1, 20)),
    ("ubuntu", "21.10"): Support(date(2022, 7, 14)),
    ("ubuntu", "22.10"): Support(date(2023, 7, 20)),
    ("ubuntu", "23.04"): Support(date(2024, 1, 20)),
    ("ubuntu", "23.10"): Support(date(2024, 7, 12)),
    ("ubuntu", "24.10"): Support(date(2025, 7, 10)),
    ("ubuntu", "25.04"): Support(date(2026, 1, 15)),
    ("ubuntu", "25.10"): Support(date(2026, 7, 9)),
    ("ubuntu", "26.10"): Support(date(2027, 7, 31)),
    ("alpine", "3.16"): Support(date(2024, 5, 23)),
    ("alpine", "3.17"): Support(date(2024, 11, 22)),
    ("alpine", "3.18"): Support(date(2025, 5, 9)),
    ("alpine", "3.19"): Support(date(2025, 11, 1)),
    ("alpine", "3.20"): Support(date(2026, 4, 1)),
    ("alpine", "3.21"): Support(date(2026, 11, 1)),
    ("alpine", "3.22"): Support(date(2027, 5, 1)),
    ("alpine", "3.23"): Support(date(2027, 11, 1)),
    ("alpine", "3.24"): Support(date(2028, 6, 1)),
    ("alpine", "3.25"): Support(date(2028, 11, 1)),
    ("rhel", "7"): Support(date(2024, 6, 30), date(2029, 5, 31), _ELS),
    ("rhel", "8"): Support(date(2029, 5, 31), date(2033, 5, 31), _ELS),
    ("rhel", "9"): Support(date(2032, 5, 31), date(2036, 5, 31), _ELS),
    ("rhel", "10"): Support(date(2035, 5, 31), date(2039, 5, 31), _ELS),
    ("amzn", "2"): Support(date(2026, 6, 30)),
    ("amzn", "2023"): Support(date(2029, 6, 30)),
    ("centos", "7"): Support(date(2024, 6, 30)),
    ("centos", "8"): Support(date(2024, 5, 31)),  # Stream 8
    ("centos-linux", "8"): Support(date(2021, 12, 31)),
    ("centos", "9"): Support(date(2027, 5, 31)),
    ("rocky", "8"): Support(date(2029, 5, 31)),
    ("rocky", "9"): Support(date(2032, 5, 31)),
    ("rocky", "10"): Support(date(2035, 5, 31)),
    ("almalinux", "8"): Support(date(2029, 5, 31)),  # the page gives the year, endoflife.date the day
    ("almalinux", "9"): Support(date(2032, 5, 31)),
    ("almalinux", "10"): Support(date(2035, 5, 31)),
    ("fedora", "39"): Support(date(2024, 11, 26)),
    ("fedora", "40"): Support(date(2025, 5, 13)),
    ("fedora", "41"): Support(date(2025, 12, 15)),
    ("fedora", "42"): Support(date(2026, 5, 27)),
    ("fedora", "43"): Support(date(2026, 12, 2)),
    ("fedora", "44"): Support(date(2027, 6, 2)),
    ("ol", "7"): Support(date(2024, 12, 31), date(2029, 7, 31), "Oracle's extended support, paid"),
    ("ol", "8"): Support(date(2029, 7, 31), date(2032, 7, 31), "Oracle's extended support, paid"),
    ("ol", "9"): Support(date(2032, 6, 30), date(2035, 6, 30), "Oracle's extended support, paid"),
    ("sles", "12.5"): Support(date(2024, 10, 31), date(2027, 10, 31), _LTSS),
    ("sles", "15.0"): Support(date(2019, 12, 31), date(2022, 12, 31), _LTSS),
    ("sles", "15.1"): Support(date(2021, 1, 31), date(2024, 1, 31), _LTSS),
    ("sles", "15.2"): Support(date(2021, 12, 31), date(2024, 12, 31), _LTSS),
    ("sles", "15.3"): Support(date(2022, 12, 31), date(2025, 12, 31), _LTSS),
    ("sles", "15.4"): Support(date(2023, 12, 31), date(2026, 12, 31), _LTSS),
    ("sles", "15.5"): Support(date(2024, 12, 31), date(2027, 12, 31), _LTSS),
    ("sles", "15.6"): Support(date(2025, 12, 31), date(2028, 12, 31), _LTSS),
    ("sles", "15.7"): Support(date(2031, 7, 31), date(2034, 7, 31), _LTSS),
    ("sles", "16.0"): Support(date(2027, 11, 30), date(2030, 11, 30), _LTSS),
    ("sles", "16.1"): Support(date(2028, 11, 30), date(2031, 11, 30), _LTSS),
    ("sl-micro", "5.1"): Support(date(2025, 10, 31)),
    ("sl-micro", "5.2"): Support(date(2026, 4, 30)),
    ("sl-micro", "5.3"): Support(date(2026, 10, 30)),
    ("sl-micro", "5.4"): Support(date(2027, 4, 30)),
    ("sl-micro", "5.5"): Support(date(2027, 10, 31)),
    ("sl-micro", "6.0"): Support(date(2028, 6, 30)),
    ("sl-micro", "6.1"): Support(date(2028, 11, 30)),
    ("sl-micro", "6.2"): Support(date(2029, 11, 30)),
    ("opensuse-leap", "15.4"): Support(date(2023, 12, 7)),
    ("opensuse-leap", "15.5"): Support(date(2024, 12, 31)),
    ("opensuse-leap", "15.6"): Support(date(2026, 4, 30)),
    ("opensuse-leap", "16.0"): Support(date(2027, 10, 31)),
    ("opensuse-leap", "16.1"): Support(date(2028, 11, 30)),
}
#: Distributions without releases: they are as current as the image is.
ROLLING = frozenset({"wolfi", "chainguard", "arch"})


def release(family: str, version: str) -> str:
    """VERSION_ID as the table counts it: Ubuntu whole, Alpine and SUSE by two numbers, every other by its first."""
    parts = version.split(".")
    two = family in ("alpine", "sles", "sl-micro", "opensuse-leap")
    return version if family == "ubuntu" else ".".join(parts[:2]) if two else parts[0]
