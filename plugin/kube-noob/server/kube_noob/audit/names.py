"""What the API server accepts as ``metadata.name``, kind by kind (KN-V009, G448).

There is no one rule. Every create goes through ``ValidateObjectMeta`` with a name function the kind's own
validation passes in, and those differ: most kinds take a DNS-1123 subdomain, a few a DNS label, and several take
anything that can stand as one segment of a URL path. Holding every kind to the subdomain rule reported
``system:metrics-server`` and ``cert-manager-cainjector:leaderelection`` as names the API server rejects, which it
does not (51 findings on three of 25 public charts, 2026-11-28).

Every row of `RULES` was read out of the server's source, not recalled: kubernetes v1.35.0
(``pkg/apis/<group>/validation/validation.go``, ``staging/src/k8s.io/apimachinery/pkg/api/validation``,
``.../apiextensions-apiserver/pkg/apis/apiextensions/validation``, ``.../kube-aggregator/pkg/apis/apiregistration/
validation``) and, for the OpenShift groups an aggregated API server answers, openshift-apiserver and
oauth-apiserver ``pkg/<group>/apis/<group>/validation/validation.go``. A kind that is in neither table is judged
as a DNS-1123 subdomain: that is what the default function is, what OpenShift's CRD-backed kinds use, and what the
API server holds every custom resource to (``apiextensions-apiserver/pkg/registry/customresource/validator.go``).

A kind whose rule is known to differ and was not read (`FLOOR_ONLY`) is held to the part every kind shares and
then DECLINED by name with `NOT_CARRIED`: a name this module did not judge is not a valid one.

The rules are keyed by API group AND kind. ``Role`` in ``rbac.authorization.k8s.io`` is the API server's own;
``Role`` in ``iam.aws.upbound.io`` is somebody's custom resource and a DNS subdomain like every other.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from typing import Any

from kube_noob.yamlio import Document

_LABEL = r"[a-z0-9]([-a-z0-9]*[a-z0-9])?"
_SUBDOMAIN = re.compile(rf"{_LABEL}(\.{_LABEL})*")
_LABEL_1123 = re.compile(_LABEL)
_LABEL_1035 = re.compile(r"[a-z]([-a-z0-9]*[a-z0-9])?")
_CONFIG_KEY = re.compile(r"[-._a-zA-Z0-9]+")
_IMAGE_STREAM = re.compile(r"[a-z0-9]+(?:[._-][a-z0-9]+)*")

#: The reason a `FLOOR_ONLY` kind is declined with. A fixed phrase: it stands in a report beside the object.
NOT_CARRIED = (
    "the API server has a name rule of its own for this kind that kube-noob does not carry; only what every kind "
    "shares was checked (not '.' or '..', no '/' or '%')"
)

#: `fn(name, object) -> why the name is refused, or None`.
NameRule = Callable[[str, dict[str, Any]], "str | None"]


def path_segment(name: str, _o: Any = None) -> str | None:
    """``path.IsValidPathSegmentName``: the floor under every kind, and the whole rule for RBAC."""
    if name in (".", ".."):
        return f"it may not be '{name}'"
    if "/" in name or "%" in name:
        return "it may not contain '/' or '%'"
    return None


def subdomain(name: str, _o: Any = None) -> str | None:
    """``NameIsDNSSubdomain``: at most 253 characters, DNS labels joined by dots."""
    if len(name) > 253:
        return "it is longer than 253 characters"
    if not _SUBDOMAIN.fullmatch(name):
        return (
            "it is not a DNS-1123 subdomain (lowercase alphanumerics, '-' and '.', starting and ending with an "
            "alphanumeric)"
        )
    return None


def label(name: str, _o: Any = None) -> str | None:
    """``NameIsDNSLabel``: Namespace, and StatefulSet since its pods' hostnames are built from it."""
    if len(name) > 63:
        return "it is longer than 63 characters"
    if not _LABEL_1123.fullmatch(name):
        return "it is not a DNS-1123 label (lowercase alphanumerics and '-', starting and ending with an alphanumeric)"
    return None


def _service(name: str, _o: Any) -> str | None:
    # NameIsDNS1035Label; `RelaxedServiceNameValidation` (KEP-5311) is off by default in 1.35.
    if len(name) > 63:
        return "it is longer than 63 characters"
    if not _LABEL_1035.fullmatch(name):
        return (
            "it is not a DNS-1035 label (lowercase alphanumerics and '-', starting with a letter and ending with "
            "an alphanumeric)"
        )
    return None


def _cron_job(name: str, _o: Any) -> str | None:
    # 63 minus the 11 characters the controller appends to name each Job (`validateCronJob`, on create).
    return subdomain(name) or ("it is longer than 52 characters" if len(name) > 52 else None)


def _spec_str(o: dict[str, Any], *path: str, absent: str | None = None) -> str | None:
    """The string at ``path``, ``absent`` when the key is not there, None when anything on the way is not a
    mapping or the value is not a string -- a shape the schema reports, and no ground for a name finding."""
    node: Any = o
    for key in path[:-1]:
        node = node.get(key) if isinstance(node, dict) else None
    if not isinstance(node, dict):
        return None
    value = node.get(path[-1], absent)
    return value if isinstance(value, str) else None


def _api_service(name: str, o: dict[str, Any]) -> str | None:
    if why := path_segment(name):
        return why
    version = _spec_str(o, "spec", "version")
    group = _spec_str(o, "spec", "group", absent="")  # the legacy core group is the empty one: `v1.`
    if version is None or group is None or name == f"{version}.{group}":
        return None
    return "it must be spec.version + '.' + spec.group"


def _crd(name: str, o: dict[str, Any]) -> str | None:
    if why := subdomain(name):
        return why
    plural, group = _spec_str(o, "spec", "names", "plural"), _spec_str(o, "spec", "group")
    if plural is None or group is None or name == f"{plural}.{group}":
        return None
    return "it must be spec.names.plural + '.' + spec.group"


def _project(name: str, _o: Any) -> str | None:
    return "it must be at least 2 characters long" if len(name) < 2 else label(name)


def _image_stream(name: str, _o: Any) -> str | None:
    if why := path_segment(name):
        return why
    return None if _IMAGE_STREAM.fullmatch(name) else "it must match [a-z0-9]+(?:[._-][a-z0-9]+)*"


def _identity(name: str, _o: Any) -> str | None:
    if why := path_segment(name):
        return why
    parts = name.split(":")
    user = 2 if len(parts) == 3 and parts[1] == "b64" else 1
    if (len(parts) != 2 and user == 1) or not parts[0] or not parts[user]:
        return "it must be in the format <providerName>:<providerUserName>, neither of them empty"
    return None


def _token(name: str, _o: Any) -> str | None:
    if why := path_segment(name):
        return why
    if len(name) < 32:
        return "it must be at least 32 characters long"
    return None if name.startswith("sha256~") else "only a token name prefixed with sha256~ is allowed"


def _client_authorization(name: str, o: dict[str, Any]) -> str | None:
    if why := path_segment(name):
        return why
    user, client = _spec_str(o, "userName"), _spec_str(o, "clientName")
    colon = name.find(":")
    if colon <= 0 or colon >= len(name) - 1 or (user is not None and client is not None and name != f"{user}:{client}"):
        return "it must be in the format <userName>:<clientName>"
    return None


def _lease_candidate(name: str, _o: Any) -> str | None:
    # utilvalidation.IsConfigMapKey
    if len(name) > 253:
        return "it is longer than 253 characters"
    if not _CONFIG_KEY.fullmatch(name):
        return "it must consist of alphanumeric characters, '-', '_' or '.'"
    return "it may not be '.' or start with '..'" if name == "." or name.startswith("..") else None


def _ip_address(name: str, _o: Any) -> str | None:
    # utilvalidation.IsValidIP: strict parsing, not IPv4-mapped, and written the way the address prints.
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return "it must be a valid IP address with no leading zeros (10.9.8.7 or 2001:db8::ffff)"
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return "it must not be an IPv4-mapped IPv6 address"
    return None if str(ip) == name else "it must be in canonical form"


def _storage_version(name: str, _o: Any) -> str | None:
    group, dot, resource = name.rpartition(".")
    if not dot or not _SUBDOMAIN.fullmatch(group) or len(group) > 253 or _service(resource, None):
        return "it must be in the form <group>.<resource>"
    return None


def _user(name: str, _o: Any) -> str | None:
    # openshift/apiserver-library-go pkg/apivalidation ValidateUserName
    if why := path_segment(name):
        return why
    if ":" in name and not name.startswith("b64:"):
        return 'a user name that contains ":" must begin with "b64:"'
    return 'it may not be "~"' if name == "~" else None


def _group(name: str, _o: Any) -> str | None:
    # openshift/apiserver-library-go pkg/apivalidation ValidateGroupName
    if why := path_segment(name):
        return why
    if ":" in name:
        return 'it may not contain ":"'
    return 'it may not be "~"' if name == "~" else None


RBAC_KINDS: tuple[str, ...] = ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding")

#: (API group, kind) -> the name rule, for every kind whose rule is not the default DNS-1123 subdomain.
RULES: dict[tuple[str, str], NameRule] = {
    # `ValidateRBACName` = path.IsValidPathSegmentName; `system:` names are the built-in ones. OpenShift's older
    # authorization group passes `path.ValidatePathSegmentName` for the same four kinds.
    **{(g, k): path_segment for g in ("rbac.authorization.k8s.io", "authorization.openshift.io") for k in RBAC_KINDS},
    ("apiregistration.k8s.io", "APIService"): _api_service,
    ("certificates.k8s.io", "CertificateSigningRequest"): path_segment,  # ValidateCertificateRequestName: nil
    ("apiextensions.k8s.io", "CustomResourceDefinition"): _crd,
    ("", "Service"): _service,
    ("", "Namespace"): label,
    ("apps", "StatefulSet"): label,
    ("batch", "CronJob"): _cron_job,
    ("coordination.k8s.io", "LeaseCandidate"): _lease_candidate,
    ("networking.k8s.io", "IPAddress"): _ip_address,
    ("internal.apiserver.k8s.io", "StorageVersion"): _storage_version,
    ("project.openshift.io", "Project"): _project,
    ("image.openshift.io", "Image"): path_segment,
    ("image.openshift.io", "ImageSignature"): path_segment,
    ("image.openshift.io", "ImageStreamTag"): path_segment,
    ("image.openshift.io", "ImageTag"): path_segment,
    ("image.openshift.io", "ImageStream"): _image_stream,
    ("user.openshift.io", "Identity"): _identity,
    ("user.openshift.io", "UserIdentityMapping"): _identity,
    ("user.openshift.io", "User"): _user,
    ("user.openshift.io", "Group"): _group,
    ("oauth.openshift.io", "OAuthAccessToken"): _token,
    ("oauth.openshift.io", "OAuthAuthorizeToken"): _token,
    ("oauth.openshift.io", "OAuthClientAuthorization"): _client_authorization,
}

#: Kinds whose name the API server judges with a function this module does not carry:
#: `ValidateClusterTrustBundleName` (a signer prefix), and a token that only an aggregated server names. Neither
#: is a DNS subdomain, so the default would be a false finding, and silence would be a pass nobody gave.
FLOOR_ONLY: frozenset[tuple[str, str]] = frozenset(
    {
        ("certificates.k8s.io", "ClusterTrustBundle"),
        ("oauth.openshift.io", "UserOAuthAccessToken"),
    }
)


def _rule_for(d: Document) -> NameRule | None:
    """The rule for ``d``'s group and kind; `subdomain` for any other; None for a `FLOOR_ONLY` kind.

    With no ``apiVersion`` -- a list item read from a cluster carries none -- the kind alone decides when every
    group that has a kind of that name agrees on its rule, and it is a subdomain otherwise.
    """
    if d.api_version:
        key = (d.api_version.rpartition("/")[0], d.kind)
        return None if key in FLOOR_ONLY else RULES.get(key, subdomain)
    same_kind = {fn for (_, kind), fn in RULES.items() if kind == d.kind}
    return same_kind.pop() if len(same_kind) == 1 else subdomain


def judge(d: Document) -> tuple[str | None, str | None]:
    """``(why the API server refuses d's name, why this module cannot say)``; at most one of them is set.

    ``(None, None)`` is a name the API server accepts. Call it only for a document that has a name.
    """
    rule = _rule_for(d)
    if rule is None:
        why = path_segment(d.name)
        return (why, None) if why else (None, NOT_CARRIED)
    return rule(d.name, d.data if isinstance(d.data, dict) else {}), None
