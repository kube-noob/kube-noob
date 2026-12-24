"""Objects as `kubectl apply` leaves them: with a note of what was applied, which later applies are compared with."""

from __future__ import annotations

import copy
import json
from typing import Any

from kube_noob import change

Obj = dict[str, Any]


def as_applied(objects: list[Obj]) -> list[Obj]:
    """As if a file that says the same had made each of them, unless one says what was applied last."""
    out = copy.deepcopy(objects)
    for o in out:
        if o["kind"] in {"Namespace", "Pod", "Node"} or not isinstance(o.get("spec"), dict):
            continue
        meta = {k: v for k, v in o["metadata"].items() if k in {"name", "namespace", "labels"}}
        file = {"apiVersion": o.get("apiVersion"), "kind": o["kind"], "metadata": meta, "spec": o["spec"]}
        if not isinstance(o["metadata"].get("annotations") or {}, dict):
            continue
        o["metadata"]["annotations"] = {change.LAST: json.dumps(file), **(o["metadata"].get("annotations") or {})}
    return out
