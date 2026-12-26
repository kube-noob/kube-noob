"""What a Kyverno rule finds under ``images``: every image of a pod or of a controller of pods, taken apart (G659).

``images.containers.web.registry`` is not part of the request. Kyverno makes it of the object that is sent, before any
rule runs (``ExtractImagesFromResource``, ``GetImageInfo``), and keeps it for the second reading of an update. Written
as CEL it is one variable of the policy: a map by the list of containers, then by the container's name.
"""

from __future__ import annotations

from kube_noob import kyverno_compile as kc
from kube_noob.kyverno_jmespath import UNDECIDED

#: The variable of the policy that holds it.
NAME = "images"
#: Kyverno's own default (``defaultRegistry`` in its ConfigMap), which a policy does not say.
REGISTRY = "docker.io"
_TEMPLATES = ("DaemonSet", "Deployment", "ReplicaSet", "ReplicationController", "StatefulSet", "Job")
_LISTS = ("initContainers", "containers", "ephemeralContainers")
_DOMAIN = r"[a-zA-Z0-9]([-a-zA-Z0-9]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([-a-zA-Z0-9]*[a-zA-Z0-9])?)*(:[0-9]+)?"
_PART = r"[a-z0-9]+(([.]|_|__|-+)[a-z0-9]+)*"
#: A reference to an image, its registry in front, as distribution/reference reads it. A digest of another algorithm
#: than sha256 is left out, and with it refused.
REFERENCE = rf"^{_DOMAIN}/{_PART}(/{_PART})*(:[0-9A-Za-z_][0-9A-Za-z_.-]{{0,127}})?(@sha256:[a-f0-9]{{64}})?$"


def _info(image: str, pointer: str) -> str:
    """The parts of one image, as a map. An image Kyverno cannot read is an error of every rule that asks."""
    first = "f[0]"
    plain = f'!{first}.matches("[.:]") && {first} != "localhost" && {first}.lowerAscii() == {first}'
    full = f'(f.size() == 1 || ({plain}) ? "{REGISTRY}/" + i : i)'
    d, path = 'w[0].substring(0, w[0].indexOf("/"))', 'n[0].substring(n[0].indexOf("/") + 1)'
    tag = '(t[0] != "" || w.size() > 1 ? t[0] : "latest")'
    common = (
        '"registry": d, "path": p, "name": p.split("/")[p.split("/").size() - 1], '
        f'"referenceWithTag": d + "/" + p + ":" + g, "jsonPointer": {pointer}'
    )
    tagged = f'{{{common}, "tag": g, "reference": d + "/" + p + ":" + g}}'
    fixed = f'{{{common}, "digest": w[1], "reference": d + "/" + p + "@" + w[1]}}'
    both = f'{{{common}, "tag": g, "digest": w[1], "reference": d + "/" + p + "@" + w[1]}}'
    made = f'(w.size() == 1 ? dyn({tagged}) : (g == "" ? dyn({fixed}) : dyn({both})))'
    # w: the reference and its digest; n: its name and what follows the last colon; t: the tag.
    split = (
        '[w[0].split("/")].map(s, s[s.size() - 1].contains(":") ? '
        '[w[0].substring(0, w[0].lastIndexOf(":")), s[s.size() - 1].split(":")[1]] : [w[0], ""])[0]'
    )
    body = f"[{d}].map(d, [{path}].map(p, [{tag}].map(g, {made})[0])[0])[0]"
    body = f"[{split}].map(n, [[n[1]]].map(t, {body})[0])[0]"
    body = f'[u.split("@")].map(w, {body})[0]'
    return (
        f'[{image}].map(i, [i.split("/")].map(f, [{full}].map(u, u.matches({kc.q(REFERENCE)}) && u.size() <= 255 ? '
        f"{body} : dyn({UNDECIDED}))[0])[0])[0]"
    )


def table(obj: str = "object") -> str:
    """CEL for ``images``: a list of the map, or of nothing where the object has no image Kyverno knows of."""
    kinds = ", ".join(kc.q(k) for k in _TEMPLATES)
    spec = (
        f'(k == "Pod" ? {obj}.?spec : (k in [{kinds}] ? {obj}.?spec.?template.?spec : '
        f'(k == "CronJob" ? {obj}.?spec.?jobTemplate.?spec.?template.?spec : optional.none())))'
    )
    at = '(k == "Pod" ? "/spec" : (k == "CronJob" ? "/spec/jobTemplate/spec/template/spec" : "/spec/template/spec"))'
    pointer = 'a + "/" + l + "/" + string(x) + "/image"'
    there = 'type(c) == map && type(c.?image.orValue(null)) == string && c.image.matches("[^\\\\s]")'
    one = f"b.transformMapEntry(x, c, {there}, {{c.name: {_info('c.image', pointer)}}})"
    lists = ", ".join(kc.q(name) for name in _LISTS)
    parts = (
        f"[{lists}].map(l, [dyn(l), dyn([(type(s) == map && l in s && s[l] != null ? s[l] : [])].map(b, {one})[0])])"
    )
    whole = f"{parts}.filter(y, size(y[1]) > 0).transformMapEntry(z, y, {{string(y[0]): y[1]}})"
    # Kyverno stops at the first container without a name, or at a value of another shape, and then knows no image of
    # the object at all: every question about one is an error there, also under `||`.
    named = "type(e) != list && (type(e) != map || type(e.?name.orValue(null)) == string)"
    sound = (
        f"s == null || (type(s) == map && [{lists}].all(l, !(l in s) || s[l] == null || "
        f"(type(s[l]) == list && s[l].all(e, {named}))))"
    )
    held = f"[{at}].map(a, [{spec}.orValue(null)].map(s, ({sound}) ? dyn({whole}) : dyn({UNDECIDED}))[0])"
    return f"({obj} == null ? [] : [request.kind.kind].map(k, {held}[0]).filter(m, size(m) > 0))"
