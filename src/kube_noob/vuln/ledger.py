"""The memory of ``kube-noob vuln early``: one file that is kept between two runs (G700).

It answers what one look cannot. What is new since the last time, what is gone and why. How many hours before each
scanner the record was public and this said so. And which package a vendor's product name turned out to be, which goes
into the next look. The file holds names of images and packages and no secret, and stays where you put it.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from kube_noob import sanitize
from kube_noob.vuln.names import KINDS, Name

Obj = dict[str, Any]
FORMAT = 1
MAX_BYTES = 64_000_000
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}\Z")


class LedgerError(ValueError):
    """A ledger that cannot be used."""


def _z(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def moment(text: Any) -> datetime | None:
    try:
        at = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        return None
    return at if at.tzinfo else None


@dataclass
class Ledger:
    cves: dict[str, Obj] = field(default_factory=dict)
    #: vendor, product, kind and package -> the CVEs that showed that the one is the other
    shown: dict[tuple[str, str, str, str], set[str]] = field(default_factory=dict)
    last: str = ""

    @classmethod
    def open(cls, path: Path) -> Ledger:
        """A file that is not there is a first run. One that is there and cannot be read is not: nothing would be told
        of what it held."""
        if not path.exists():
            return cls()
        try:
            if path.stat().st_size > MAX_BYTES:
                raise LedgerError(f"{path.name}: larger than {MAX_BYTES} bytes")
            doc = sanitize.loads_bounded(path.read_text(encoding="utf-8"), sanitize.MAX_JSON_DEPTH_FILE)
            if doc["format"] != FORMAT or not isinstance(doc["cves"], dict):
                raise LedgerError(f"{path.name}: not a ledger of this version of kube-noob")
            cves = {c: e for c, e in doc["cves"].items() if _CVE.match(c) and isinstance(e, dict)}
            if len(cves) != len(doc["cves"]) or not all(_whole(e) for e in cves.values()):
                raise LedgerError(f"{path.name}: an entry in it is not one that kube-noob wrote")
            shown = {(v, p, kind, name): set(why) for v, p, kind, name, why in doc["names"]}
            if not all(k[2] in KINDS and not any(map(sanitize.has_invisible, k)) for k in shown) or not all(
                v and all(_CVE.match(c) for c in v) for v in shown.values()
            ):
                raise LedgerError(f"{path.name}: a name in it is not one that kube-noob wrote")
            return cls(cves, shown, str(doc["last"]))
        except LedgerError:
            raise
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
            raise LedgerError(f"{path.name}: not a ledger that kube-noob wrote") from exc

    def save(self, path: Path) -> None:
        names = [[*k, sorted(v)] for k, v in sorted(self.shown.items())]
        doc = {"format": FORMAT, "last": self.last, "cves": dict(sorted(self.cves.items())), "names": names}
        fresh = path.with_name(f".{path.name}.{os.getpid()}.new")
        fresh.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
        os.replace(fresh, path)

    def learn(self, vendor: str, product: str, kind: str, package: str, cve: str) -> None:
        self.shown.setdefault((vendor.lower(), product.lower(), kind, package), set()).add(cve)

    def names(self) -> list[Name]:
        order = {k: max(v, key=lambda c: tuple(map(int, c.split("-")[1:]))) for k, v in self.shown.items()}
        return [Name(*k, len(v), order[k]) for k, v in sorted(self.shown.items())]


def _whole(e: Obj) -> bool:
    return (
        all(isinstance(e.get(k), str) for k in ("published", "told", "severity", "answer"))
        and isinstance(e.get("where"), list)
        and all(isinstance(w, list) and len(w) == 3 and all(isinstance(x, str) for x in w) for w in e["where"])
        and isinstance(e.get("scanners"), dict)
        and all(isinstance(s, dict) and all(moment(x) for x in s.values()) for s in e["scanners"].values())
        and all(isinstance(e.get(k, ""), str) for k in ("redHatKnew", "withdrawn"))
        and moment(e["told"]) is not None
    )


@dataclass(frozen=True)
class Image:
    """What a run knows of one image."""

    label: str
    tool: str
    made: datetime | None
    cves: frozenset[str]
    packages: frozenset[tuple[str, str]]
    whole: bool  # its list of packages is one


def update(
    ledger: Ledger, now: datetime, images: Iterable[Image], entries: Mapping[str, Obj], withdrawn: Iterable[str]
) -> Obj:
    """Writes this run into the ledger, and says what is different from the last and how far ahead it was.

    ``entries``: CVE -> its data, with ``where`` as rows of image, package and version, whether a scanner has it or not.
    """
    images = list(images)
    by: dict[str, Image] = {}
    for i in images:  # two reports of one image, each of a part of it
        old_ = by.get(i.label)
        packages = i.packages | (old_.packages if old_ else frozenset())
        by[i.label] = Image(i.label, i.tool, i.made, i.cves, packages, i.whole and (old_ is None or old_.whole))
    gone_ = set(withdrawn)
    fresh: set[str] = set()
    since: Obj = {"last": ledger.last or None, "new": [], "rated": [], "gone": [], "listed": [], "withdrawn": []}
    for cve, e in sorted(entries.items()):
        where = sorted([w["image"], w["package"], w["installed"]] for w in e["where"] if w.get("ecosystem") != "image")
        old = ledger.cves.get(cve)
        if old is None:
            old = {"published": e["published"], "redHatKnew": e["reportedToRedHat"] or "", "told": _z(now),
                   "scanners": {}, "severity": e["severity"], "answer": e["answer"], "where": where}  # fmt: skip
            ledger.cves[cve] = old
            fresh.add(cve)
            since["new"].append({"cve": cve, "severity": e["severity"], "answer": e["answer"]})
            continue
        if old["severity"] != e["severity"]:
            since["rated"].append({"cve": cve, "was": old["severity"], "is": e["severity"]})
        if more := [w for w in where if w not in old["where"]]:
            since["new"].append({"cve": cve, "severity": e["severity"], "answer": e["answer"], "in": more[0][0]})
        old |= {"severity": e["severity"], "answer": e["answer"]}
        old["where"] = sorted({*map(tuple, where), *map(tuple, old["where"])})
        old["where"] = [list(w) for w in old["where"]]
    for cve, e in sorted(ledger.cves.items()):
        if cve in gone_ and not e.get("withdrawn"):
            e["withdrawn"] = _z(now)
            since["withdrawn"].append({"cve": cve})
        left = []
        for w in e["where"]:
            image = by.get(w[0])
            if image is None or not image.whole or (w[1], w[2]) in image.packages:
                left.append(w)
                continue
            since["gone"].append({"cve": cve, "image": w[0], "package": w[1], "was": w[2]})
        here = {w[0] for w in e["where"]}
        e["where"] = left
        for image in images:
            if image.label not in here or not image.tool:
                continue
            seen = e["scanners"].setdefault(image.tool, {})
            at = _z(image.made or now)
            if cve in image.cves:
                if not seen.get("with"):
                    if cve not in fresh:
                        since["listed"].append({"cve": cve, "scanner": image.tool})
                    seen["with"] = at
                elif at < seen["with"]:
                    seen["with"] = at
            elif at > max(seen.get("without", ""), e["published"][:19] + "Z") and not seen.get("with"):
                seen["without"] = at
    ledger.last = _z(now)
    return {"since": since, "ahead": ahead(ledger)}


def ahead(ledger: Ledger) -> list[Obj]:
    """How many hours after the record was public each scanner's report had it. A report that has it says that the
    scanner had it by then, and the last one without it that it had not: the truth lies between."""
    out = []
    for cve, e in sorted(ledger.cves.items()):
        public = moment(e["published"])
        told = moment(e["told"])
        if public is None or told is None:
            continue
        rows = []
        for tool, s in sorted(e["scanners"].items()):
            had, had_not = moment(s.get("with")), moment(s.get("without"))
            if had is None and had_not is None:
                continue
            late = [round((x - public).total_seconds() / 3600, 1) if x else None for x in (had_not, had)]
            rows.append({"scanner": tool, "notYetAfterHours": late[0], "hadItAfterHours": late[1]})
        knew = moment(e.get("redHatKnew"))
        out.append(
            {
                "cve": cve,
                "published": e["published"],
                "toldHereAfterHours": round((told - public).total_seconds() / 3600, 1),
                "redHatKnewHoursBefore": round((public - knew).total_seconds() / 3600, 1) if knew else None,
                "scanners": rows,
            }
        )
    return out
