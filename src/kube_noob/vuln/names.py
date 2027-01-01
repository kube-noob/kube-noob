"""Which package a vendor means by a product's name in the CVE List (G699).

Half of the records name a vendor and a product and no package: "isaacs node-tar" is npm's ``tar``. Which one is meant
is no guess once a CVE of that name has a public advisory that names the package. Those pairs come with kube-noob in
``data/product_names.tsv``, and a ledger keeps the ones that your own scanner's reports show.

It stays a pointer and never makes a package affected. Held to 12,529 CVEs in the order they came out, a name that one
earlier CVE had shown was right for the next in 88 of 100 cases, and one that five had shown in 96: a vendor has several
packages, and the next hole can be in another one.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from functools import cache
from importlib import resources

from kube_noob import sanitize

KINDS = ("cargo", "composer", "gem", "golang", "hex", "maven", "npm", "nuget", "pypi")
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}\Z")


class NamesError(ValueError):
    """A list of names that cannot be used."""


@dataclass(frozen=True)
class Name:
    vendor: str
    product: str
    kind: str
    package: str
    seen: int  # how many CVEs show it
    cve: str  # the newest of them


def read(text: str, where: str) -> Iterator[Name]:
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        part = line.split("\t")
        kind, slash, package = part[2].partition("/") if len(part) == 5 else ("", "", "")
        good = slash and kind in KINDS and package and part[3].isdigit() and _CVE.match(part[4])
        if (
            not good
            or not all(p and not sanitize.has_invisible(p) and p == p.strip() for p in part)
            or int(part[3]) < 1
        ):
            raise NamesError(
                f"{where}, line {n}: a line is vendor, product, kind/package, the number of CVEs that show it and the "
                "newest of them, with tabs between"
            )
        yield Name(part[0].lower(), part[1].lower(), kind, package, int(part[3]), part[4])


@cache
def shipped() -> tuple[Name, ...]:
    file = resources.files("kube_noob").joinpath("data", "product_names.tsv")
    return tuple(read(file.read_text(encoding="utf-8"), "product_names.tsv"))


@dataclass
class Names:
    by: dict[tuple[str, str], list[Name]] = field(default_factory=dict)

    @classmethod
    def of(cls, *lists: Iterable[Name]) -> Names:
        out = cls()
        for one in lists:
            for n in one:
                held = out.by.setdefault((n.vendor, n.product), [])
                same = next((x for x in held if (x.kind, x.package.lower()) == (n.kind, n.package.lower())), None)
                if same is None:
                    held.append(n)
                elif n.seen > same.seen:
                    held[held.index(same)] = n
        return out

    def meant(self, vendor: str, product: str) -> list[Name]:
        return self.by.get((vendor.strip().lower(), product.strip().lower()), [])
