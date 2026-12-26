"""Which lists Kyverno 1.19 merges by a key and which it replaces (G665).

Kyverno's ``patchStrategicMerge`` is kustomize's (kyaml 0.21), which merges a list by a key only where the schema it
carries says so, and that schema is Kubernetes 1.21's. So ``containers`` are merged by ``name`` in a Pod, and
replaced whole in an object of a kind that schema does not know, and so is ``schedulingGates`` of a Pod, which is
newer than it. This is that schema, read off kyaml by ``scripts/kyverno_merge_keys.py`` and cut down to what a merge
needs, in
``data/kyverno_merge_keys.json``, which is generated.

``ROOTS`` gives the type of an ``apiVersion/Kind``. ``TYPES`` gives, for a type, its fields that matter: the shape
of the field ("" one object, "list", "map"), the type of what it holds or -1, and for a list that is merged its
merge keys (none for a list of plain values). A kind or a field that is not here has no merged list below it.
"""

from __future__ import annotations

from importlib import resources

from kube_noob import sanitize

_TABLE = sanitize.loads_bounded(
    resources.files("kube_noob").joinpath("data", "kyverno_merge_keys.json").read_text(encoding="utf-8")
)

ROOTS: dict[str, int] = _TABLE["roots"]
TYPES: dict[int, dict[str, tuple[str, int, tuple[str, ...] | None]]] = {
    int(name): {f: (v[0], v[1], None if v[2] is None else tuple(v[2])) for f, v in fields.items()}
    for name, fields in _TABLE["types"].items()
}

__all__ = ["ROOTS", "TYPES"]
