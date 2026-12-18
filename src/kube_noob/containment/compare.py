"""The two pieces of `posture contain --since` (G523) the review itself and its renderers use, apart from the reader.

`kube_noob.containment.since` opens a previous report by its path, which only the command line does; the review
(`assess`, which names the paths `--since` compares) and the page (`html`, which leads with the comparison's
headline) need only how a path is keyed and how the headline reads. They live here so that what the Claude plugin
ships to run `containment_assess` opens no file (G538).
"""

from __future__ import annotations

import re
from typing import Any

_TIME = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?")
_POD = re.compile(r"\bpod (?!at\b)[a-z0-9](?:[-a-z0-9.]*[a-z0-9])?")
_TEMPLATE = re.compile(r"\bspec\.(?:jobTemplate\.spec\.)?template\.spec\.")


def path_key(label: str) -> str:
    """A path as it is compared: objective, from, relation and destination, with the sighting's time and pod name
    and a template's prefix taken out. The path as written is kept beside it, as metadata."""
    out = _TIME.sub("<time>", label).replace("an unknown time", "<time>")
    return _TEMPLATE.sub("spec.", _POD.sub("pod <pod>", out))


def _word(value: Any) -> str:
    """true or false for a JSON boolean, and nothing else: 1 equals True in Python and is not a boolean."""
    if value is True:
        return "true"
    return "false" if value is False else "unreadable"


def headline(summary_: dict[str, Any]) -> str:
    """``regressed`` and ``checked``, together, in the words every renderer leads with (rt29 H3)."""
    regressed, checked = (_word(summary_.get("regressed")), _word(summary_.get("checked")))
    out = f"regressed: {regressed}, checked: {checked}"
    if checked != "true":
        out += " (could not tell in full: not 'no regression')"
    return out
