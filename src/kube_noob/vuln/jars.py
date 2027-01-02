"""Which library a jar without Maven coordinates is (G737).

Maven writes ``META-INF/maven/<group>/<artifact>/pom.properties`` into what it builds. Gradle does not, and neither
does the build of Tomcat, so Spring's jars and Tomcat's say nothing that an advisory could be asked with. Scanners look
such a jar up by its checksum in an index of every jar there is, which has to be fetched. Here it is known by what it
says of itself, and only where an advisory is about a library that fits:

- the symbolic name of its OSGi bundle is the group and the artifact, as Maven's own plugin would make it; or
- its file or its title is the artifact, and its classes are in the folder of the group, or it names the group.

A jar that two libraries fit stays unknown, and so does one that none fits: no advisory is about a library of that name,
and whether it is one under another name cannot be told.
"""

from __future__ import annotations

import re
from collections.abc import Iterable

from kube_noob.build.lang import Clue


def _same(text: str) -> str:
    return re.sub(r"[-_.]+", ".", text.lower())


class Libraries:
    """The libraries that advisories are about, by what a jar of each would call itself."""

    def __init__(self, names: Iterable[str]) -> None:
        self._bundles: dict[str, set[str]] = {}
        self._artifacts: dict[str, set[str]] = {}
        for name in names:
            group, _, artifact = name.partition(":")
            self._artifacts.setdefault(artifact.lower(), set()).add(name)
            g, a = _same(group), _same(artifact)
            # org.apache.tomcat:tomcat-catalina is the bundle org.apache.tomcat.catalina: nothing is there twice.
            last = g.rpartition(".")[2]
            for bundle in {f"{g}.{a}", f"{g}.{a.removeprefix(f'{last}.')}"}:
                self._bundles.setdefault(bundle, set()).add(name)

    def of(self, clue: Clue) -> str:
        """``group:artifact``, and nothing where that is not plain."""
        if clue.bundle and len(fits := self._bundles.get(_same(clue.bundle), set())) == 1:
            return next(iter(fits))
        fits = {n for called in clue.names for n in self._artifacts.get(called.lower(), ()) if _from(n, clue)}
        return next(iter(fits)) if len(fits) == 1 else ""


def _from(name: str, clue: Clue) -> bool:
    """Whether the jar is from the group: it says so, or its classes are where that group has its own."""
    group = name.partition(":")[0]
    if clue.group == group:
        return True
    parts = group.split(".")
    return len(parts) >= 2 and "/".join(parts[:4]) in clue.folders
