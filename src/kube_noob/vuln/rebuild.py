"""``kube-noob vuln rebuild``: a new base image is out, which builds are to start, and what does each gain (G702).

A base image that is fixed mends nothing by itself: every image that was built on the old one keeps its holes until it
is built again. This takes the reports of your images, of the base they were built on and of the new one, tells by the
layers which images stand on the old base, and says for each what a new build takes away, what stays, and what the new
base brings that the old one did not have.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from kube_noob import sanitize
from kube_noob.vuln import layers
from kube_noob.vuln.reports import SEVERITY_RANK

Obj = dict[str, Any]


def _holes(image: layers.Image, of: str = "") -> dict[tuple[str, str], Obj]:
    held = [*image.layers, image.nowhere]
    return {(h["cve"], h["package"]): h for x in held if not of or x.of == of for h in x.holes.values()}


def _blind(image: layers.Image) -> list[str]:
    """What keeps a report from saying that a hole is gone. A missing look for secrets does not."""
    return [f"{image.name}: {g}" for g in image.gaps if "secrets" not in g and "history" not in g]


def _row(h: Obj) -> Obj:
    return {k: h[k] for k in ("cve", "package", "installed", "severity", "fixedBy", "knownExploited")}


def report(images: Sequence[layers.Image], old: layers.Image, new: layers.Image) -> Obj:
    gaps = _blind(new)
    if not any(x.packages for x in [*new.layers, new.nowhere]):
        gaps.append(f"{new.name}: its report lists no package, so nothing can be said to be gone")
    after = _holes(new)
    has = {p for x in [*new.layers, new.nowhere] for p in x.packages}
    if (a := [x.digests for x in old.layers if x.digests]) and a == [x.digests for x in new.layers if x.digests]:
        gaps.append(f"{new.name} has the layers of {old.name}: it is no new base")
    builds: list[Obj] = []
    others: list[Obj] = []
    for image in images:
        layers._mark(image, old)
        if image.how != "known":
            others.append({"image": image.name, "why": "its first layers are not those of the old base"})
            continue
        gaps += _blind(image)
        before = _holes(image, layers.BASE)
        gone, unsure = [], []
        for k, h in before.items():
            if k in after:
                continue
            kind = "lang-pkgs" if h["path"] else "os-pkgs"
            if (h["package"], h["installed"]) in has:
                unsure.append(
                    {**_row(h), "why": "the new base has the same version of it, and its report does not list it"}
                )
            elif new.classes is not None and kind not in new.classes:
                unsure.append({**_row(h), "why": "the report of the new base has no packages of this kind"})
            else:
                gone.append(_row(h))
        if unsure:
            gaps.append(
                f"{image.name}: {len(unsure)} holes may be gone or not, such as {unsure[0]['cve']}: {unsure[0]['why']}"
            )
        stay = [_row(h) for k, h in before.items() if k in after]
        fresh = [_row(h) for k, h in after.items() if k not in before]
        mine = _holes(image, layers.YOURS)
        for rows in (gone, stay, fresh):
            rows.sort(key=lambda r: (not r["knownExploited"], -SEVERITY_RANK[r["severity"]], r["cve"], r["package"]))
        builds.append(
            {
                "image": image.name,
                "gone": gone,
                "stay": stay,
                "unsure": unsure,
                "new": fresh,
                "yours": len(mine),
                "worth": layers._counts(gone),
            }
        )
    rank = ("critical", "high", "medium", "low")
    builds.sort(
        key=lambda b: (-sum(h["knownExploited"] for h in b["gone"]), *(-b["worth"].get(s, 0) for s in rank), b["image"])
    )
    return {
        "command": "vuln rebuild",
        "old": old.name,
        "new": new.name,
        "start": [b["image"] for b in builds if b["gone"]],
        "builds": builds,
        "notOnIt": others,
        "notDetermined": list(dict.fromkeys(gaps)),
    }


def exit_code(r: Obj) -> int:
    return 5 if r["notDetermined"] or not r["builds"] else 1 if r["start"] else 0


def text(r: Obj, most: int = 5) -> str:
    n = len(r["start"])
    out = [f"{n} of {len(r['builds']) + len(r['notOnIt'])} images gain from a new build on {r['new']}"]
    for b in r["builds"]:
        counts = ", ".join(f"{v} {k}" for k, v in b["worth"].items() if v) or "none"
        out.append(
            f"  {b['image']}: takes away {sanitize.many(len(b['gone']), 'hole')} ({counts}); {len(b['stay'])} stay"
        )
        for h in b["gone"][:most]:
            used = ", used in attacks" if h["knownExploited"] else ""
            out.append(f"    gone: {h['cve']} {h['severity']} {h['package']} {h['installed']}{used}")
        if b["new"]:
            some = ", ".join(f"{h['cve']} {h['package']}" for h in b["new"][:most])
            out.append(f"    the new base brings {len(b['new'])} that were not there: {some}")
        if b["yours"]:
            out.append(f"    {b['yours']} are from your own steps, and a new base does not change them")
    out += [f"  not on this base: {o['image']}: {o['why']}" for o in r["notOnIt"]]
    out += [f"not determined: {g}" for g in r["notDetermined"]]
    return "\n".join(" " * (len(x) - len(x.lstrip(" "))) + sanitize.one_line(x.lstrip(" ")) for x in out)
