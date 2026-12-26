"""Kyverno's ``verifyImages`` rules, decided from files and written as an admission policy of Kubernetes (G663).

A ``verifyImages`` rule has Kyverno's webhook ask a registry for signatures while a pod waits. This module does the
two halves of that at different times, and neither needs anything running in the cluster:

* `report` reads the policies and the manifests, finds the images each rule covers as Kyverno 1.19.2 finds them
  (``pkg/utils/image``, ``pkg/utils/api/image.go``, ``pkg/engine/internal/imageverifier.go``), and verifies each
  from evidence that ``cosign save`` wrote to a directory (`kube_noob.cosign_verify`). Every image is ``verified``,
  ``not verified`` with the reason, or ``not determined``.
* `admission` writes a ValidatingAdmissionPolicy and its binding for each rule: for the images the rule covers, only
  the digests just verified are admitted, and a tag without a digest is refused. The API server decides that itself.

A rule is followed exactly or it is refused with the reason (`kyverno_compile.Refused`): a context lookup, a key in
a Secret or a KMS, Notary signatures, a variable in the rule, preconditions. What the written policy cannot do as
Kyverno does is said in the rule's notes: it cannot ask a registry what a tag points to, so it refuses the tag.
"""

from __future__ import annotations

import copy
import re
import time
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

from kube_noob import cosign_verify as cv
from kube_noob import kyverno_compile as kc
from kube_noob import kyverno_exceptions as kexc
from kube_noob import kyverno_vars as kv
from kube_noob import vap

Obj = dict[str, Any]
VERIFIED, FAILED, UNDETERMINED, SKIPPED = cv.VERIFIED, cv.FAILED, cv.UNDETERMINED, "skipped"
NO_DIGEST = "tag without digest"

# -- an image reference, as Kyverno reads it ---------------------------------------------------------------------------

_ALNUM = "[a-z0-9]+"
_DOMAIN_PART = "(?:[a-zA-Z0-9]|[a-zA-Z0-9][a-zA-Z0-9-]*[a-zA-Z0-9])"
_DOMAIN = f"(?:{_DOMAIN_PART}(?:\\.{_DOMAIN_PART})*|\\[(?:[a-fA-F0-9:]+)\\])(?::[0-9]+)?"
_PATH_PART = f"{_ALNUM}(?:(?:[._]|__|[-]+){_ALNUM})*"
_PATH = f"{_PATH_PART}(?:/{_PATH_PART})*"
_TAG = "[0-9A-Za-z_][0-9A-Za-z_.-]{0,127}"
_DIGEST = "[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*[:][0-9A-Fa-f]{32,}"
#: ``ReferenceRegexp`` of github.com/distribution/reference 0.6.0, and its name alone.
REFERENCE = f"^((?:{_DOMAIN}/)?{_PATH})(?::({_TAG}))?(?:@({_DIGEST}))?$"
_REFERENCE = re.compile(REFERENCE[:-1] + r"\Z")
_NAME = re.compile(f"^(?:({_DOMAIN})/)?({_PATH})\\Z")
#: What go-digest takes for a digest: an algorithm it knows, and lower-case hex of that algorithm's length.
DIGEST = "^(sha256:[a-f0-9]{64}|sha384:[a-f0-9]{96}|sha512:[a-f0-9]{128})$"
_VALID_DIGEST = re.compile(DIGEST[:-1] + r"\Z")
MAX_PATH = 255


class BadImage(ValueError):
    """An image reference Kyverno cannot read (``GetImageInfo`` answers an error)."""


@dataclass(frozen=True)
class Image:
    registry: str
    path: str
    tag: str
    digest: str

    @property
    def repository(self) -> str:
        return f"{self.registry}/{self.path}" if self.registry else self.path

    def __str__(self) -> str:
        """``ImageInfo.String``: with a digest the tag is not shown."""
        return f"{self.repository}@{self.digest}" if self.digest else f"{self.repository}:{self.tag}"


def parse_image(text: str) -> Image:
    """``GetImageInfo`` with Kyverno's default configuration: the registry ``docker.io`` is put in front of a name
    that has none, and a name with neither tag nor digest gets the tag ``latest``."""
    cut = text.find("/")
    first = text[:cut]
    if cut == -1 or (not ("." in first or ":" in first) and first != "localhost" and first.lower() == first):
        text = f"docker.io/{text}"
    found = _REFERENCE.match(text)
    if not found:
        raise BadImage("invalid reference format")
    name = _NAME.match(found.group(1))
    registry, path = (name.group(1) or "", name.group(2)) if name else ("", found.group(1))
    if len(path) > MAX_PATH:
        raise BadImage("repository name must not be more than 255 characters")
    digest = found.group(3) or ""
    if digest and not _VALID_DIGEST.match(digest):
        raise BadImage("invalid or unsupported digest")
    tag = found.group(2) or ""
    first, slash, rest = path.partition("/")
    if slash and not registry and "_" in first:
        # A first part with an underscore is no domain to the grammar, and Kyverno calls it the registry all the same.
        registry, path = first, rest
    return Image(registry, path, tag or ("" if digest else "latest"), digest)


# -- the images of a resource ------------------------------------------------------------------------------------------

_POD_SPEC = {"Pod": ("spec",), "CronJob": ("spec", "jobTemplate", "spec", "template", "spec")}
_POD_SPEC.update(dict.fromkeys(("DaemonSet", "Deployment", "ReplicaSet", "ReplicationController", "StatefulSet", "Job"),
                               ("spec", "template", "spec")))  # fmt: skip
_GROUPS = ("initContainers", "containers", "ephemeralContainers")


class ExtractError(ValueError):
    """Kyverno ends the rule in an error here: an image it cannot read, or a field of the wrong shape."""


@dataclass(frozen=True)
class Found:
    pointer: str
    written: str
    image: Image


def _walk(obj: Any, path: list[str], fields: list[str], key: str, value: str, out: dict[str, Found]) -> None:
    """``extract`` of pkg/utils/api/image.go, without a JMESPath or a filter."""
    if obj is None:
        return
    if fields and fields[0] == "*":
        if isinstance(obj, list):
            for i, item in enumerate(obj):
                if isinstance(item, dict):
                    _walk(item, [*path, str(i)], fields[1:], key, value, out)
                elif isinstance(item, list):
                    _walk(item, [*path, str(i)], fields[1:] if fields[1:2] == ["*"] else fields, key, value, out)
            return
        if isinstance(obj, dict):
            for name, item in obj.items():
                if isinstance(item, (dict, list)):
                    _walk(item, [*path, str(name)], fields[1:], key, value, out)
            return
    if not isinstance(obj, dict):
        raise ExtractError("invalid image config")
    if not fields:
        pointer = "/" + "/".join(path) + "/" + value
        name = pointer
        if key:
            if not isinstance(obj.get(key), str):
                raise ExtractError("invalid key")
            name = obj[key]
        written = obj.get(value)
        if not isinstance(written, str) or not written.strip():
            return
        try:
            out[name] = Found(pointer, written, parse_image(written))
        except BadImage as exc:
            raise ExtractError(f"invalid image {written[:200]!r} ({exc})") from exc
        return
    _walk(obj.get(fields[0]), [*path, fields[0]], fields[1:], key, value, out)


def _extractors(kind: str, configs: Any) -> list[tuple[str, list[str], str, str]] | None:
    """``lookupImageExtractor``: a name, the fields to walk, the key and the value of each extractor of a kind."""
    if isinstance(configs, dict) and kind in configs:
        out = []
        for c in configs[kind] or []:
            if not isinstance(c, dict):
                raise kc.Refused("an image extractor that is not a map")
            if c.get("jmesPath") or c.get("filter"):
                raise kc.Refused("an image extractor with a JMESPath or a filter")
            fields = [f.strip(" ") for f in str(c.get("path", "")).split("/") if f.strip(" ")]
            value = str(c.get("value") or "")
            if not value:
                if not fields:
                    raise ExtractError("an image extractor without a path")
                value = fields.pop()
            out.append((str(c.get("name") or "custom"), fields, str(c.get("key") or ""), value))
        return out
    base = _POD_SPEC.get(kind)
    return None if base is None else [(g, [*base, g, "*"], "name", "image") for g in _GROUPS]


def images_of(resource: Obj, configs: Any = None, every: bool = False) -> list[Found]:
    """``ExtractImagesFromResource``: every image of a resource, by the extractors of its kind. Two containers of
    one name in one list are one image to Kyverno, the later one; with ``every`` both are listed."""
    extractors = _extractors(str(resource.get("kind")), configs)
    if extractors is None:
        return []
    if not extractors:
        raise ExtractError(f"no extractors found for {resource.get('kind')}")
    out: list[Found] = []
    for _, fields, key, value in extractors:
        found: dict[str, Found] = {}
        _walk(resource, [], fields, "" if every else key, value, found)
        out += found.values()
    return out


# -- a rule, read ------------------------------------------------------------------------------------------------------


@dataclass
class Attestor:
    """One entry of an attestor set: what its verifier is asked, or a nested set."""

    path: str
    options: cv.Options | None = None
    nested: AttestorSet | None = None


@dataclass
class AttestorSet:
    count: int
    entries: list[Attestor]


@dataclass
class Attestation:
    kind: str
    sets: list[AttestorSet]
    conditions: list[Obj]  #: blocks of ``any`` and ``all``, each of which has to hold
    #: What Kyverno's context holds beside the predicate, by the reason why it is not followed.
    beside: dict[str, str] = field(default_factory=dict)


@dataclass
class Entry:
    """One element of ``verifyImages``, after ``Convert`` and with the defaults the API server fills in."""

    index: int
    references: list[str]
    skip: list[str]
    attestors: list[AttestorSet]
    attestations: list[Attestation]
    mutate_digest: bool
    verify_digest: bool
    required: bool
    repository: str
    bundle: bool

    @property
    def verifies(self) -> bool:
        return bool(self.attestors or self.attestations)


_ENTRY_KEYS = {"type", "image", "imageReferences", "skipImageReferences", "key", "roots", "subject", "issuer",
               "additionalExtensions", "attestors", "attestations", "annotations", "repository", "cosignOCI11",
               "mutateDigest", "verifyDigest", "validate", "required", "imageRegistryCredentials", "useCache",
               "failureAction"}  # fmt: skip


def _flag(d: Mapping[str, Any], name: str, default: bool = True) -> bool:
    said = d.get(name, default)
    if not isinstance(said, bool):
        raise kc.Refused(f"{name} that is not true or false")
    return said


def _text(d: Mapping[str, Any], name: str) -> str:
    said = d.get(name)
    if said is None:
        return ""
    if not isinstance(said, str):
        raise kc.Refused(f"{name} that is not a text")
    return said


def _texts(d: Mapping[str, Any], name: str) -> list[str]:
    """A list of texts. One text in its place is not one: read letter by letter it would match anything."""
    said = d.get(name)
    if said is None:
        return []
    if not isinstance(said, list) or not all(isinstance(t, str) for t in said):
        raise kc.Refused(f"{name} that is not a list of texts, which Kyverno does not load")
    return list(said)


def _listed(d: Mapping[str, Any], name: str) -> list[Any]:
    said = d.get(name)
    if said is None:
        return []
    if not isinstance(said, list):
        raise kc.Refused(f"{name} that is not a list, which Kyverno does not load")
    return said


def _text_map(d: Mapping[str, Any], name: str) -> dict[str, str]:
    said = d.get(name)
    if said is None:
        return {}
    if not isinstance(said, dict) or not all(isinstance(t, str) for pair in said.items() for t in pair):
        raise kc.Refused(f"{name} that is not a map of texts, which Kyverno does not load")
    return dict(said)


def _fields(d: Any, known: str, what: str) -> Obj:
    """A map with no field but the ones Kyverno 1.19 has there. An API server drops any other, or refuses it, so a
    misspelt condition would be one the author believes in and nobody asks for."""
    if not isinstance(d, dict):
        raise kc.Refused(f"{what} that is not a map")
    odd = sorted(str(k) for k in d if k not in known.split())
    if odd:
        raise kc.Refused(f"a field of {what} that is not Kyverno 1.19's: {odd[0]}")
    return d


def _logs(part: Obj, into: cv.Options) -> None:
    """The ``rekor`` and ``ctlog`` of an attestor, as ``buildCosignVerifier`` reads them."""
    if part.get("rekor") is not None:
        rekor = _fields(part["rekor"], "url pubkey ignoreTlog", "rekor")
        into.ignore_tlog, into.rekor_pubkey = _flag(rekor, "ignoreTlog", False), _text(rekor, "pubkey")
        _text(rekor, "url")
    if part.get("ctlog") is not None:
        ctlog = _fields(part["ctlog"], "ignoreSCT pubkey tsaCertChain", "ctlog")
        if ctlog.get("tsaCertChain"):
            raise kc.Refused("a timestamp authority (ctlog.tsaCertChain): RFC 3161 timestamps are not followed")
        into.ignore_sct, into.ctlog_pubkey = _flag(ctlog, "ignoreSCT", False), _text(ctlog, "pubkey")
    else:
        into.ignore_sct = False


def _attestor(a: Any, entry: Mapping[str, Any], path: str, attestation: bool, base: cv.Options) -> Attestor:
    a = _fields(a, "keys certificates keyless attestor annotations repository signatureAlgorithm", "an attestor")
    given = [k for k in ("keys", "certificates", "keyless", "attestor") if a.get(k) is not None]
    if len(given) > 1:
        raise kc.Refused(f"an attestor with both {given[0]} and {given[1]}, which Kyverno does not take")
    if a.get("attestor") is not None:
        if attestation:
            raise kc.Refused("a nested attestor under an attestation, which Kyverno reads as no attestor at all")
        return Attestor(path, nested=_attestor_set(a["attestor"], entry, path + ".attestor", False, base))
    o = copy.copy(base)
    o.annotations = _text_map(entry, "annotations")
    o.algorithm = _text(a, "signatureAlgorithm")
    o.ignore_sct = attestation  # ``opts.IgnoreSCT = true`` for an attestation, until a kind of attestor says otherwise
    if a.get("keys") is not None:
        keys = _fields(a["keys"], "publicKeys signatureAlgorithm kms secret rekor ctlog", "keys")
        if keys.get("secret") or keys.get("kms"):
            raise kc.Refused("a key in a Secret or a KMS, which only a cluster can read")
        o.key = _text(keys, "publicKeys")
        if not o.key:
            raise kc.Refused("keys without a public key, which Kyverno does not take")
        if not o.key.strip().startswith("-----BEGIN PUBLIC KEY-----"):
            raise kc.Refused("a public key that is a reference (k8s://, a KMS, a file) and not the key itself")
        _logs(keys, o)
        o.algorithm = _text(keys, "signatureAlgorithm")
        path += ".keys"
    elif a.get("certificates") is not None:
        certs = _fields(a["certificates"], "cert certChain rekor ctlog", "certificates")
        o.cert, o.cert_chain = _text(certs, "cert"), _text(certs, "certChain")
        if not o.cert and not o.cert_chain:
            raise kc.Refused("certificates without cert or certChain, which Kyverno does not take")
        _logs(certs, o)
        path += ".certificates"
    elif a.get("keyless") is not None:
        keyless = _fields(a["keyless"], "rekor ctlog issuer issuerRegExp subject subjectRegExp roots "
                                        "additionalExtensions", "keyless")  # fmt: skip
        _logs(keyless, o)
        o.roots = _text(keyless, "roots")
        o.issuer, o.issuer_regexp = _text(keyless, "issuer"), _text(keyless, "issuerRegExp")
        o.subject, o.subject_regexp = _text(keyless, "subject"), _text(keyless, "subjectRegExp")
        o.extensions = _text_map(keyless, "additionalExtensions")
        path += ".keyless"
    else:
        raise kc.Refused("an attestor with no key, certificate or identity, which Kyverno takes from anyone Fulcio "
                         "knows")  # fmt: skip
    if a.get("repository"):
        raise kc.Refused("an attestor with a repository of its own")
    if a.get("annotations") is not None:
        o.annotations = _text_map(a, "annotations")
    return Attestor(path, o)


def _attestor_set(s: Any, entry: Mapping[str, Any], path: str, attestation: bool, base: cv.Options) -> AttestorSet:
    entries = _listed(_fields(s, "count entries", "an attestor set"), "entries")
    if not entries:
        raise kc.Refused("an attestor set without entries, which Kyverno does not take")
    if not attestation:
        # ``ExpandStaticKeys``: several keys in one text are several attestors.
        spread: list[Any] = []
        for e in entries:
            keys = e.get("keys") if isinstance(e, dict) else None
            texts = isinstance(keys, dict) and isinstance(keys.get("publicKeys"), str) and keys["publicKeys"]
            parts = re.findall(r".*?-----END PUBLIC KEY-----", texts, re.S) if texts else []
            if len(parts) > 1 and isinstance(e, dict):
                spread += [{**e, "keys": {**e["keys"], "publicKeys": p}} for p in parts]
            else:
                spread.append(e)
        entries = spread
    count = s.get("count")
    if count is not None and (type(count) is not int or count < 1):
        raise kc.Refused("a count that is not a whole number above 0, which Kyverno does not take")
    if count is not None and count > len(s["entries"]):
        # Kyverno's check of a policy counts the entries as written, before it takes several keys in one text apart.
        raise kc.Refused("a count above the number of attestors, which Kyverno does not take")
    made = [_attestor(e, entry, f"{path}.entries[{i}]", attestation, base) for i, e in enumerate(entries)]
    return AttestorSet(count or len(made), made)


#: What Kyverno's context holds beside the predicate (pkg/engine/context), and the names only a foreach has.
_BESIDE = ("request", "images", "image", "serviceAccountName", "serviceAccountNamespace", "element", "elementIndex",
           "target")  # fmt: skip


#: ``ConditionOperator``: what the schema of a policy takes, to the letter.
_OPERATORS = {"Equals", "NotEquals", "In", "AnyIn", "AllIn", "NotIn", "AnyNotIn", "AllNotIn", "GreaterThanOrEquals",
              "GreaterThan", "LessThanOrEquals", "LessThan", "DurationGreaterThanOrEquals", "DurationGreaterThan",
              "DurationLessThanOrEquals", "DurationLessThan"}  # fmt: skip


def _condition_blocks(a: Mapping[str, Any]) -> list[Obj]:
    """The conditions of an attestation as Kyverno holds them after it has written them to JSON and read them again
    (``SubstituteAllInConditions``): an ``any`` or an ``all`` with nothing in it is not there."""
    blocks: list[Obj] = []
    for raw in _listed(a, "conditions"):
        block = _fields(raw, "any all", "a block of conditions")
        made: Obj = {}
        for name in ("any", "all"):
            listed = [_fields(c, "key operator value message", "a condition") for c in _listed(block, name)]
            for c in listed:
                if _text(c, "operator") not in _OPERATORS:
                    raise kc.Refused(f"a condition whose operator is not one of Kyverno's: "
                                     f"{_text(c, 'operator')[:40]!r}")  # fmt: skip
                _text(c, "message")
            if listed:
                made[name] = [{k: v for k, v in c.items() if v is not None} for c in listed]
        blocks.append(made)
    return blocks


def _entry(raw: Any, index: int, audit: bool) -> Entry:
    if not isinstance(raw, dict):
        raise kc.Refused("a verifyImages entry that is not a map")
    unknown = sorted(str(k) for k in set(raw) - _ENTRY_KEYS)
    if unknown:
        raise kc.Refused(f"a field of verifyImages that is not Kyverno 1.19's: {unknown[0]}")
    kind = _text(raw, "type") or "Cosign"
    if kind not in {"Cosign", "SigstoreBundle"}:
        raise kc.Refused(f"signatures of the type {kind}: cosign's and sigstore bundles are followed")
    if raw.get("cosignOCI11"):
        raise kc.Refused("cosignOCI11, cosign's experimental lookup of signatures as referrers")
    if raw.get("validate") is not None:
        raise kc.Refused("a validate block inside verifyImages")
    attestations = [
        _fields(a, "name predicateType type attestors conditions", "an attestation")
        for a in _listed(raw, "attestations")
    ]
    without = {k: v for k, v in raw.items() if k != "attestations"}
    stripped = [{k: v for k, v in a.items() if k != "conditions"} for a in attestations]
    if kc._has_variables(without) or kc._has_variables(stripped):
        raise kc.Refused("a variable {{ }} in verifyImages, which Kyverno fills in from the request or a lookup")
    _text_map(raw, "additionalExtensions")  # a field Kyverno reads and makes no use of
    _flag(raw, "useCache")
    if raw.get("imageRegistryCredentials") is not None:
        held = _fields(raw["imageRegistryCredentials"], "allowInsecureRegistry providers secrets", "credentials")
        _texts(held, "providers")
        _texts(held, "secrets")
    # ``Convert``: the fields of older policies.
    attestors = list(_listed(raw, "attestors"))
    image, key, issuer = _text(raw, "image"), _text(raw, "key"), _text(raw, "issuer")
    references = _texts(raw, "imageReferences") + ([image] if image else [])
    sets_of = [list(_listed(a, "attestors")) for a in attestations]
    if key or issuer or (_text_map(raw, "annotations") and image):
        old: Obj = {}
        if key:
            old["keys"] = {"publicKeys": key}
        elif issuer:
            old["keyless"] = {"issuer": issuer, "subject": _text(raw, "subject"), "roots": _text(raw, "roots")}
        if raw.get("annotations"):
            old["annotations"] = raw["annotations"]
        for sets in sets_of if attestations else [attestors]:
            sets.append({"entries": [copy.deepcopy(old)]})
    if not references:
        raise kc.Refused("no image reference, which Kyverno does not take")
    mutate = _flag(raw, "mutateDigest")
    if mutate and audit:
        raise kc.Refused(
            "mutateDigest (true unless the rule says false) with the action Audit, which Kyverno does not take: "
            "write mutateDigest: false, or enforce the rule"
        )
    base = cv.Options(bundle=kind == "SigstoreBundle")
    read = [_attestor_set(s, raw, f".attestors[{i}]", False, base) for i, s in enumerate(attestors)]
    made = []
    for i, a in enumerate(attestations):
        wanted = _text(a, "type") or _text(a, "predicateType")
        if not wanted:
            raise kc.Refused("an attestation without a type, which no image can meet")
        if not sets_of[i]:
            # Kyverno puts in an attestor that names nobody: any certificate Fulcio issued, with the log checked.
            raise kc.Refused("an attestation without attestors, which Kyverno takes from anyone Fulcio knows")
        sets = [_attestor_set(s, raw, f".attestations[{i}].attestors[{j}]", True, base)
                for j, s in enumerate(sets_of[i])]  # fmt: skip
        made.append(Attestation(wanted, sets, _condition_blocks(a)))
    return Entry(index, references, _texts(raw, "skipImageReferences"), read, made, mutate,
                 _flag(raw, "verifyDigest"), _flag(raw, "required"), _text(raw, "repository"),
                 kind == "SigstoreBundle")  # fmt: skip


@dataclass
class Rule:
    """One rule with ``verifyImages``, as written or as Kyverno writes it again for the controllers of pods."""

    policy: Obj
    rule: Obj
    name: str
    source: str
    entries: list[Entry] = field(default_factory=list)
    refused: str = ""
    #: One action for the whole rule, as Kyverno has it, and what the written policy is bound with (--action).
    action: str = "Audit"
    bound: str = "Audit"
    expression: str = ""  #: the match and exclude, in the words `kyverno_compile` writes for the API server
    requests: list[Obj] = field(default_factory=list)  #: the resource rules that go with it, for CREATE and UPDATE
    notes: list[str] = field(default_factory=list)
    #: The PolicyExceptions that name the rule: ``expression`` leaves out what they apply to.
    exceptions: list[str] = field(default_factory=list)
    #: By entry, the ``repository@digest`` of each image that was verified for this rule, with the repository as
    #: cosign names it. The rule as written and the ones Kyverno writes from it for the controllers have one set
    #: between them; no other rule has any part of it, whatever its name.
    verified: dict[int, set[str]] = field(default_factory=dict)

    @property
    def policy_name(self) -> str:
        return str(policy_meta(self.policy).get("name") or "")

    @property
    def shown(self) -> str:
        """The policy as the report names it: two namespaces may each have a Policy of one name."""
        space = policy_meta(self.policy).get("namespace") if self.policy.get("kind") == "Policy" else ""
        return f"{space}/{self.policy_name}" if space else self.policy_name

    @property
    def pins(self) -> bool:
        """Whether Kyverno writes the digest into the images of this rule: every image an entry covers, where one
        of the entries says mutateDigest (``mutateImageHandler`` asks each entry about each of them)."""
        return any(e.mutate_digest for e in self.entries)


def policy_meta(policy: Obj) -> Obj:
    found = policy.get("metadata")
    return found if isinstance(found, dict) else {}


_SPEC = ("rules applyRules failurePolicy validationFailureAction validationFailureActionOverrides emitWarning "
         "admission background schemaValidation webhookTimeoutSeconds mutateExistingOnPolicyUpdate "
         "generateExistingOnPolicyUpdate generateExisting useServerSideApply webhookConfiguration")  # fmt: skip
_RULE = ("name context reportProperties match exclude imageExtractors preconditions celPreconditions mutate validate "
         "generate verifyImages skipBackgroundRequests")  # fmt: skip
_FLAGS = ("emitWarning", "admission", "background", "schemaValidation", "mutateExistingOnPolicyUpdate",
          "generateExistingOnPolicyUpdate", "generateExisting", "useServerSideApply")  # fmt: skip


def _loadable(policy: Obj) -> None:
    """Raise `kyverno_compile.Refused` for a policy whose parts are not the ones Kyverno has or not of their types,
    which no API server stores as it is written and Kyverno's command line does not load."""
    meta, spec = policy.get("metadata"), _fields(policy.get("spec"), _SPEC, "a policy's spec")
    if not isinstance(meta, dict):
        raise kc.Refused("a policy without metadata")
    if not _text(meta, "name"):
        raise kc.Refused("a policy without a name")
    _text(meta, "namespace")
    _text_map(meta, "annotations")
    for name, words in (
        ("validationFailureAction", {"", "Audit", "Enforce", "audit", "enforce"}),
        ("failurePolicy", {"", "Fail", "Ignore"}),
        ("applyRules", {"", "All", "One"}),
    ):
        if _text(spec, name) not in words:
            raise kc.Refused(f"a {name} that is not one of Kyverno's")
    for name in _FLAGS:
        _flag({k: v for k, v in spec.items() if v is not None}, name)
    if type(spec.get("webhookTimeoutSeconds", 0)) is not int:
        raise kc.Refused("webhookTimeoutSeconds that is not a whole number")
    if not isinstance(spec.get("webhookConfiguration"), dict | None):
        raise kc.Refused("webhookConfiguration that is not a map")
    for rule in _listed(spec, "rules"):
        if not _text(_fields(rule, _RULE, "a rule"), "name"):
            raise kc.Refused("a rule without a name")
        for part in ("match", "exclude"):
            block = rule.get(part)
            if block is None:
                continue
            whole = _fields(block, "any all resources subjects roles clusterRoles", part)
            for b in [whole, *_listed(whole, "any"), *_listed(whole, "all")]:
                if b is not whole:
                    _fields(b, "resources subjects roles clusterRoles", f"a block of {part}")
                for name in ("roles", "clusterRoles"):
                    _texts(b, name)
                if not all(isinstance(x, dict) for x in _listed(b, "subjects")):
                    raise kc.Refused("a subject that is not a map")
                if b.get("resources") is None:
                    continue
                known = "kinds name names namespaces annotations selector namespaceSelector operations"
                d = _fields(b["resources"], known, f"the resources of {part}")
                _text(d, "name")
                for name in ("kinds", "names", "namespaces", "operations"):
                    _texts(d, name)
                _text_map(d, "annotations")
                for name in ("selector", "namespaceSelector"):
                    if not isinstance(d.get(name), dict | None):
                        raise kc.Refused(f"{name} that is not a map")


def _autogen(policy: Obj) -> list[tuple[Obj, int]]:
    """``computeRules`` for rules with verifyImages: the rule as written, then the same rule for the controllers
    and for CronJobs, each with the place of the rule it is written from. The images are found by kind, so nothing
    in it is written anew but the kinds; its image extractors are left out (``createRule`` does not copy them)."""
    rules: list[Obj] = policy["spec"].get("rules") or []
    out = [(r, i) for i, r in enumerate(rules)]
    controllers = kc.autogen_controllers(policy)
    made: list[tuple[Obj, int]] = []
    for i, rule in enumerate(rules) if controllers else ():
        name = str(rule.get("name"))
        if name.startswith("autogen-") or not rule.get("verifyImages"):
            continue
        kinds = [kc._kind_only(str(k)) for d in kc._descriptions(rule.get("match")) for k in d.get("kinds") or []]
        left = [kc._kind_only(str(k)) for d in kc._descriptions(rule.get("exclude")) for k in d.get("kinds") or []]
        if "Pod" not in kinds or (left and "Pod" not in left):
            continue
        others = sorted(c for c in controllers if c != "CronJob")
        written = copy.deepcopy(rule)
        written.pop("imageExtractors", None)
        written["name"] = f"autogen-{name}"[:63]
        kc._for_kinds(written, others or ["CronJob"], every_block=False)
        if others:
            made.append((written, i))
        if "CronJob" in controllers:
            cron = copy.deepcopy(written)
            cron["name"] = f"autogen-cronjob-{name}"[:63]
            kc._for_kinds(cron, ["CronJob"], every_block=True)
            made.append((cron, i))
    if not made:
        return out
    return [(r, i) for r, i in out if not str(r.get("name")).startswith("autogen-")] + made


def _actions(policy: Obj, entries: list[Any]) -> tuple[str, list[bool]]:
    """``ruleAction`` of pkg/engine/api/engineresponse.go: one action for a rule, where one entry that enforces is
    enough, else the first an entry names, else the policy's. And for each entry, whether Kyverno's own check of the
    policy takes it for one that audits (there an entry that says nothing is as the one before it)."""

    def enforce(said: Any) -> bool:
        if said not in {"Enforce", "enforce", "Audit", "audit"}:
            raise kc.Refused("an action that is neither Enforce nor Audit")
        return str(said).lower() == "enforce"

    whole = enforce(policy["spec"].get("validationFailureAction") or "Audit")
    said = [e.get("failureAction") if isinstance(e, dict) else None for e in entries]
    audits, audit = [], not whole
    for one in said:
        audit = audit if one is None else not enforce(one)
        audits.append(audit)
    named = [enforce(one) for one in said if one is not None]
    return "Enforce" if any(named) or (whole and not named) else "Audit", audits


def _read_rule(r: Rule, said: str | None, exceptions: Iterable[Obj] = ()) -> None:
    """Fill in a rule, or raise `kyverno_compile.Refused` with what is not followed in it."""
    policy, rule = kc.placed(r.policy), r.rule
    spec = policy["spec"]
    if spec.get("admission") is False:
        raise kc.Refused("admission: false, under which Kyverno's webhooks ask this policy about nothing")
    if spec.get("validationFailureActionOverrides"):
        raise kc.Refused("an action that changes by namespace (validationFailureActionOverrides)")
    if spec.get("applyRules") == "One" and len(spec.get("rules") or []) > 1:
        raise kc.Refused("applyRules: One, where a rule depends on the rules before it")
    if (spec.get("webhookConfiguration") or {}).get("matchConditions"):
        raise kc.Refused("match conditions on Kyverno's webhook")
    if rule.get("context"):
        raise kc.Refused("a context: a lookup of a ConfigMap, of the API server or of a registry while the rule runs")
    if rule.get("preconditions") is not None:
        raise kc.Refused("preconditions on a verifyImages rule, which are not compiled")
    if rule.get("celPreconditions"):
        raise kc.Refused("celPreconditions on a verifyImages rule, which are not compiled")
    for word in ("validate", "mutate", "generate"):
        if rule.get(word):
            raise kc.Refused(f"verifyImages and {word} in one rule")
    listed = _listed(rule, "verifyImages")
    kc._kyverno_takes(policy, rule)
    if any("*" in (d.get("kinds") or []) for part in ("match", "exclude") for d in kc._descriptions(rule.get(part))):
        raise kc.Refused("the kind * in a rule with verifyImages, which Kyverno does not take")
    r.action, audits = _actions(policy, listed)
    r.bound = said or r.action
    # Told to enforce, the rule is read as the policy would be once it says Enforce. Told to audit, only the written
    # policy is bound that way: a rule that enforces and pins digests is still the rule that is verified.
    r.entries = [_entry(raw, i, audits[i] and said != "Enforce") for i, raw in enumerate(listed)]
    names = {_text(a, "name") for raw in listed for a in raw.get("attestations") or []}
    beside = {n: f"{n!r}, which Kyverno's context holds beside the predicate" for n in (*_BESIDE, *names)}
    for e in r.entries:
        for a in e.attestations:
            a.beside = beside
    if rule.get("imageExtractors") is not None:
        extractors = rule["imageExtractors"]
        if not isinstance(extractors, dict):
            raise kc.Refused("imageExtractors that is not a map")
        for kind in extractors:
            _extractors(str(kind), extractors)
    space = str(policy_meta(policy).get("namespace") or "") if policy.get("kind") == "Policy" else ""
    r.expression = kc.match_expression(rule, kc._Where(), space)
    r.requests, _ = kc.resource_rules(rule, ["CREATE", "UPDATE"], {})
    mine = kexc.for_rule(exceptions, policy, r.name)
    excepted = kexc.written(mine, rule, {}, root="object", deletes=False, namespace=space) if mine else "false"
    if excepted != "false":
        if "variables." in excepted:
            raise kc.Refused(f"the exception {kexc.called(mine[0])}, whose conditions read the images")
        # An object an exception takes out of the rule is one the rule does not look at, in either webhook.
        r.exceptions = [kexc.called(e) for e in mine]
        r.expression = f"!({excepted})" if r.expression == "true" else f"({r.expression}) && !({excepted})"


def rules_of(policy: Obj, action: str | None = None, exceptions: Iterable[Obj] = ()) -> list[Rule]:
    """Every rule of a policy that has ``verifyImages``, read or refused with the reason. A policy that is not of
    the shape Kyverno loads is one refused rule. ``action`` is what the written policies are bound with, whatever
    the policy says, and ``exceptions`` are the PolicyExceptions that hold."""
    exceptions = list(exceptions)
    said = {"enforce": "Enforce", "audit": "Audit"}.get(action or "")
    out: list[Rule] = []
    odd = (AttributeError, KeyError, IndexError, TypeError, ValueError, RecursionError)
    try:
        _loadable(policy)
        written = _autogen(policy)
    except (kc.Refused, *odd) as exc:
        if "verifyImages" not in str(policy.get("spec")):
            return []
        why = str(exc) if isinstance(exc, kc.Refused) else f"a part of the wrong shape ({type(exc).__name__})"
        return [Rule(policy, {}, "?", "?", refused=f"the policy is not one Kyverno loads: {why}")]
    shared: dict[int, dict[int, set[str]]] = {}
    for rule, place in written:
        if not rule.get("verifyImages"):
            continue
        r = Rule(policy, rule, str(rule.get("name")), str(policy["spec"]["rules"][place].get("name")))
        r.verified = shared.setdefault(place, {})
        out.append(r)
        try:
            _read_rule(r, said, exceptions)
        except (kc.Refused, ExtractError) as exc:
            r.refused, r.entries = str(exc), []
        except odd as exc:
            r.refused, r.entries = f"a part of the wrong shape, which Kyverno does not load ({type(exc).__name__})", []
    return out


# -- step one: each image, verified from the evidence ------------------------------------------------------------------


@dataclass
class Context:
    """What the verification is held to beside the policy: the evidence, the roots, the time, and what each tag
    was resolved to when the evidence was saved."""

    evidence: cv.Evidence | None
    trust: cv.Trust | None = None
    now: int = 0
    digests: dict[str, str] = field(default_factory=dict)  #: Kyverno's name of an image with a tag -> its digest


def _run(options: cv.Options, ctx: Context) -> cv.Options:
    made = copy.copy(options)
    made.trust, made.now = ctx.trust, ctx.now
    return made


def _set_outcome(s: AttestorSet, check: Any) -> cv.Outcome:
    """``verifyAttestorSet``: as many entries as the count asks for hold. Where too few hold and one could not be
    decided, the set is not decided."""
    held = 0
    outcomes: list[cv.Outcome] = []
    for a in s.entries:
        got = _set_outcome(a.nested, check) if a.nested is not None else check(a)
        outcomes.append(got)
        held += got.verified
        if held >= s.count:
            return cv.Outcome(VERIFIED, statements=got.statements)
    unknown = [o for o in outcomes if o.status == UNDETERMINED]
    if held + len(unknown) >= s.count:
        return cv.Outcome(UNDETERMINED, unknown[0].reason, unknown[0].detail)
    failed = [o for o in outcomes if o.status == FAILED]
    if len(s.entries) == 1:
        return failed[0]
    reasons = "; ".join(dict.fromkeys(f"{o.reason}: {o.detail}" for o in failed))
    return cv.Outcome(FAILED, cv.TOO_FEW, f"{held} of {len(s.entries)} attestors verified and {s.count} are asked "
                                          f"for ({reasons})")  # fmt: skip


def _meets(blocks: list[Obj], context: Any, now: str) -> bool:
    """``EvaluateConditions`` of pkg/engine/internal/utils.go. Every variable of every block is worked out first, in
    keys, values and messages alike, and one that does not resolve is an error whether or not its condition would
    have been asked. What came out is written to JSON, read again as conditions, and evaluated, which works out the
    variables of each key and value once more: a predicate can bring a {{ }} of its own."""
    made = kv.substitute(kv.read(blocks), context, now=now)
    for block in made:
        for c in [*block.get("any", []), *block.get("all", [])]:
            if not isinstance(c.get("message"), str | None):
                raise kv.KyvernoError("the message of a condition is no text once its variables are worked out")
    again = kv.read(kv.plain(made))
    return all(kv.holds(block, context, now=now) for block in again)


def _conditions(a: Attestation, statements: list[dict[str, Any]], ctx: Context) -> cv.Outcome:
    """``verifyAttestation``: there is a statement of the type, and every statement of the type meets the
    conditions, with the predicate at the top of the context."""
    if not any(isinstance(s.get("predicate"), dict) for s in statements):
        return cv.Outcome(FAILED, cv.NO_ATTESTATION, "predicate not found in any statement")  # ``getRawResp``
    mine = [s for s in statements if s["type"] == a.kind]
    if not mine:
        return cv.Outcome(FAILED, cv.NO_ATTESTATION, f"attestions not found for predicate type {a.kind}")
    if not a.conditions:
        return cv.Outcome(VERIFIED)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ctx.now))
    for s in mine:
        predicate = s.get("predicate")
        if not isinstance(predicate, dict):
            return cv.Outcome(FAILED, cv.CONDITION_FALSE, "failed to extract predicate from statement")
        try:
            # Kyverno merges the predicate into a context that holds more: what the request is about, the image.
            known = {k: v for k, v in kv.read(predicate).items() if k not in a.beside}
            if not _meets(a.conditions, kv.Partial(known, a.beside, "the context of the rule"), now):
                return cv.Outcome(FAILED, cv.CONDITION_FALSE, f"attestation checks failed for predicate {a.kind}: a "
                                                              "condition of the rule does not hold")  # fmt: skip
        except kv.NotFollowed as exc:
            return cv.Outcome(UNDETERMINED, cv.CONDITION_OPEN, str(exc))
        except kv.KyvernoError as exc:
            return cv.Outcome(FAILED, cv.CONDITION_FALSE, f"failed to check attestations: {exc}")
    return cv.Outcome(VERIFIED)


def verify_entry(e: Entry, image: Image, digest: str, ctx: Context) -> cv.Outcome:
    """``verifyImage`` for one entry and one image whose digest is known: every attestor set, then every
    attestation with its attestors and its conditions."""
    if ctx.evidence is None:
        return cv.Outcome(UNDETERMINED, cv.EVIDENCE, "no evidence directory was given (--evidence)")
    if not digest.startswith("sha256:"):
        return cv.Outcome(UNDETERMINED, cv.EVIDENCE, "a digest that is not sha256, which is not followed")
    repository = e.repository or image.repository
    try:
        found = ctx.evidence.get(repository, digest)
    except ValueError:
        return cv.Outcome(FAILED, "image reference", f"failed to parse image {image}: cosign cannot read the name")
    if found is None:
        return cv.Outcome(UNDETERMINED, cv.EVIDENCE, ctx.evidence.missing(repository, digest))

    for s in e.attestors:
        got = _set_outcome(s, lambda a: cv.verify_signatures(found, digest, _run(a.options, ctx)))
        if not got.verified:
            return got
    for a in e.attestations:
        for s in a.sets:

            def check(entry: Attestor, a: Attestation = a) -> cv.Outcome:
                got = cv.verify_attestations(found, digest, _run(entry.options, ctx), a.kind)  # type: ignore[arg-type]
                return _conditions(a, got.statements, ctx) if got.verified else got

            got = _set_outcome(s, check)
            if not got.verified:
                return got
    return cv.Outcome(VERIFIED)


def _matches(rule: Rule, resource: Obj, namespaces: Mapping[str, Obj]) -> tuple[bool | None, str]:
    """Whether a rule looks at a resource as a request to create it: its match and exclude, by the same words
    `kyverno_compile` writes for the API server."""
    if rule.expression == "false":
        return False, ""
    kind = str(resource.get("kind"))
    named = [kc.parse_kind(k) for k in kc._kinds(rule.rule)]
    if not any(cv.wildcard(k, kind) and cv.wildcard(part, "") for _, _, k, part in named):
        return False, ""
    spec: Obj = {"failurePolicy": "Fail", "validations": [{"expression": "false"}],
                 "matchConstraints": {"resourceRules": rule.requests}}  # fmt: skip
    if rule.expression != "true":
        spec["matchConditions"] = [{"name": kc.MATCH, "expression": rule.expression}]
    policy = {"apiVersion": kc.ADMISSION, "kind": "ValidatingAdmissionPolicy", "metadata": {"name": "m"}, "spec": spec}
    binding = {"apiVersion": kc.ADMISSION, "kind": "ValidatingAdmissionPolicyBinding", "metadata": {"name": "m"},
               "spec": {"policyName": "m", "validationActions": ["Deny"]}}  # fmt: skip
    space = str(policy_meta(resource).get("namespace") or "")
    d = vap.decide(policy, [binding], vap.Request(resource, namespace=namespaces.get(space) if space else None))
    if d.outcome == "undetermined":
        return None, "; ".join(d.unknown)
    return d.outcome == "denied", ""


def _may_match(pattern: str, text: str, unknown: str) -> bool:
    """Whether the pattern matches the text for some choice of its ``unknown`` characters, each a hex digit."""
    at = {0}
    for c in [*text, ""]:
        for i in range(len(pattern)):
            if i in at and pattern[i] == "*":
                at.add(i + 1)
        if c == "":
            break
        held = {i for i in at if i < len(pattern)}
        at = {i for i in held if pattern[i] == "*"} | {
            i + 1 for i in held if pattern[i] in {"?", c} or (c == unknown and pattern[i] in "0123456789abcdef")
        }
    return len(pattern) in at


def _among(patterns: list[str], repository: str, digest: str) -> bool | None:
    """``matchReferences`` for an image named by its digest. Where the digest is not known: whether one of the
    patterns matches whatever it is, or none does, or None."""
    if digest:
        return any(cv.wildcard(p, f"{repository}@{digest}") for p in patterns)
    name = f"{repository}@sha256:" + "\0" * 64
    if any(cv.wildcard(p, name) for p in patterns):
        return True
    return None if any(_may_match(p, name, "\0") for p in patterns) else False


_RANK = (FAILED, UNDETERMINED, VERIFIED, SKIPPED)


def _judge(e: Entry, found: Found, pinned: bool, ctx: Context) -> cv.Outcome | None:
    """What one entry makes of one image over Kyverno's two webhooks, or None where it covers it in neither.

    The first (``imageVerifier.Verify``) asks about the image as it is written, and where a rule says mutateDigest
    it writes the digest in, also into an image that an entry skips. The second (``validateImageHandler``) asks
    again about the image as it then is: ``repository@digest``, which another pattern can cover and no pattern for a
    tag still skips. The worse of the two answers is the answer."""
    name = str(found.image)
    digest = found.image.digest or ctx.digests.get(name, "")
    changed = pinned and not found.image.digest  # the second webhook sees another name than the first
    first = any(cv.wildcard(p, name) for p in e.references)
    second = _among(e.references, found.image.repository, digest) if changed else first
    if not first and second is False:
        return None
    held: list[cv.Outcome] = []

    def verify(again: bool) -> cv.Outcome:
        if not digest:
            return cv.Outcome(UNDETERMINED, NO_DIGEST, "the image is named by a tag, and which digest the tag points "
                              "to is known only to the registry: write the digest, or give it with "
                              "--digests")  # fmt: skip
        if not held:
            held.append(verify_entry(e, found.image, digest, ctx))
        got = held[0]
        if got.verified or not again:
            return got
        return cv.Outcome(got.status, got.reason, "asked again by its digest, which Kyverno writes into the image: "
                                                  + got.detail)  # fmt: skip

    skipped = cv.Outcome(SKIPPED, "skipImageReferences", "the rule leaves this image out")
    out: list[cv.Outcome] = []
    if first and e.verifies:
        out.append(skipped if any(cv.wildcard(p, name) for p in e.skip) else verify(False))
    if second is None:
        out.append(cv.Outcome(UNDETERMINED, NO_DIGEST, "Kyverno writes the tag's digest into the image and asks again, "
                              "and whether the entry covers it then depends on the digest (--digests)"))  # fmt: skip
    elif second:
        if e.verify_digest and not found.image.digest and not changed:
            out.append(cv.Outcome(FAILED, NO_DIGEST, f"missing digest for {name}: the rule asks for a digest and does "
                                                     "not have Kyverno write one in"))  # fmt: skip
        elif e.required and not e.verifies:
            out.append(cv.Outcome(FAILED, cv.POLICY, "rule requires image verification but configures no attestors or "
                                                     "attestations"))  # fmt: skip
        elif e.required:
            left = _among(e.skip, found.image.repository, digest) if changed else any(
                cv.wildcard(p, name) for p in e.skip)  # fmt: skip
            if left is None:
                out.append(cv.Outcome(UNDETERMINED, NO_DIGEST, "Kyverno writes the tag's digest into the image and "
                                      "asks again, and whether the entry skips it then depends on the digest "
                                      "(--digests)"))  # fmt: skip
            else:
                out.append(skipped if left else verify(changed))
    if changed and not digest and not e.verifies:
        out.append(cv.Outcome(UNDETERMINED, NO_DIGEST, "the rule has Kyverno write the tag's digest into the image, "
                              "and only the registry knows it (--digests)"))  # fmt: skip
    if not out:
        return cv.Outcome(SKIPPED, "no attestor", "the entry names no attestor and no attestation, so no signature "
                                                  "is asked for")  # fmt: skip
    return min(out, key=lambda o: _RANK.index(o.status))


def _row(resource: Obj, found: Found | None, rule: Rule, index: int) -> Obj:
    meta = policy_meta(resource)
    return {"kind": str(resource.get("kind")), "namespace": str(meta.get("namespace") or ""),
            "name": str(meta.get("name") or meta.get("generateName") or ""), "at": found.pointer if found else "",
            "image": found.written if found else "", "reads": str(found.image) if found else "",
            "policy": rule.shown, "rule": rule.name, "entry": index}  # fmt: skip


def pinned_by(rule: Rule, resource: Obj, namespaces: Mapping[str, Obj]) -> set[str]:
    """Where in a resource Kyverno writes a digest in because of this rule."""
    if rule.refused or not rule.pins or _matches(rule, resource, namespaces)[0] is False:
        return set()
    try:
        images = images_of(resource, rule.rule.get("imageExtractors"))
    except ExtractError:
        return set()
    return {f.pointer for f in images if any(cv.wildcard(p, str(f.image)) for e in rule.entries for p in e.references)}


def check_resource(
    rule: Rule, resource: Obj, ctx: Context, namespaces: Mapping[str, Obj], pinned: set[str] | None = None
) -> list[Obj]:
    """What one rule makes of each image of one resource: a row per image and entry that covers it. ``pinned`` is
    where any rule of any policy has Kyverno write the digest in (`pinned_by`); by default, where this one does."""
    looks, why = _matches(rule, resource, namespaces)
    if looks is False:
        return []
    try:
        images = images_of(resource, rule.rule.get("imageExtractors"))
    except ExtractError as exc:
        return [{**_row(resource, None, rule, 0), "status": FAILED, "reason": "image reference",
                 "detail": f"Kyverno ends the rule in an error on this resource: {exc}"}]  # fmt: skip
    if pinned is None:
        pinned = pinned_by(rule, resource, namespaces)
    rows: list[Obj] = []
    for e in rule.entries:
        for found in images:
            got = _judge(e, found, found.pointer in pinned, ctx)
            if got is None:
                continue
            row = _row(resource, found, rule, e.index)
            rows.append(row)
            if looks is None:
                row.update(status=UNDETERMINED, reason="match", detail=f"whether the rule looks at this resource is "
                                                                       f"not known from the files: {why}")  # fmt: skip
                continue
            digest = found.image.digest or ctx.digests.get(str(found.image), "")
            row["status"] = got.status
            if got.verified:
                row["digest"] = digest
                if not found.image.digest:
                    row["resolved"] = "the tag was resolved from the file given with --digests; a tag can move"
            else:
                row.update(reason=got.reason, detail=got.detail)
            if digest and not found.image.digest and found.pointer in pinned:
                row["pin"] = f"{found.image.repository}@{digest}"
    return rows


# -- step two: the admission policy ------------------------------------------------------------------------------------

#: Past this many characters the list of digests goes into a ConfigMap: one expression may have 100,000.
MAX_INLINE = 60_000
MAX_CONFIGMAP = 900_000  #: a ConfigMap holds 1 MiB


def _spec_path(kind: str) -> str:
    return "object" + "".join(f".?{k}" for k in _POD_SPEC[kind])


def _images_expression(kinds: Iterable[str]) -> str:
    """Every image of the object, as written: of the init containers, the containers and the ephemeral ones. Each
    list is turned into texts before the lists are joined, since their elements are of three types."""
    parts = []
    for path in dict.fromkeys(_spec_path(k) for k in kinds):
        parts += [f"{path}.?{g}.orValue([]).filter(c, has(c.image)).map(c, string(c.image))" for g in _GROUPS]
    return f'({" + ".join(parts)}).filter(i, i.trim() != "")'


def _reference_expression() -> str:
    """For each image as written: how Kyverno reads it (``name``), its digest, the repository as cosign names
    it with the digest (``key``), and whether it is a reference at all."""
    n = 'i.contains("@") ? i.substring(0, i.indexOf("@")) : i'
    d = 'i.contains("@") ? i.substring(i.indexOf("@") + 1) : ""'
    f = 'i.contains("/") ? i.substring(0, i.indexOf("/")) : ""'
    p = ('(!i.contains("/") || (!f.contains(".") && !f.contains(":") && f != "localhost" && f == f.lowerAscii())) '
         '? "docker.io/" : ""')  # fmt: skip
    r = 'n.lastIndexOf(":") > n.lastIndexOf("/") ? n.substring(0, n.lastIndexOf(":")) : n'
    rest = ('(p + r).startsWith("docker.io/") ? (p + r).substring(10) : '
            '((p + r).startsWith("index.docker.io/") ? (p + r).substring(16) : "")')  # fmt: skip
    canon = ('(p + r).startsWith("docker.io/") || (p + r).startsWith("index.docker.io/") ? '
             '"index.docker.io/" + (h.contains("/") ? h : "library/" + h) : p + r')  # fmt: skip
    # A map of one type of value, which is what the API server's check of an expression asks of a map: ``dyn``.
    made = ('{"image": dyn(i), "name": dyn(p + (d != "" ? r + "@" + d : (r == n ? n + ":latest" : n))), '
            f'"digest": dyn(d), "key": dyn(({canon}) + "@" + d), "valid": dyn((p + i).matches({kc.q(REFERENCE)}) && '
            f'size(p + r) <= {MAX_PATH} && (d == "" || d.matches({kc.q(DIGEST)})))}}')  # fmt: skip
    body = made
    for name, value in (("h", rest), ("r", r), ("p", p), ("f", f), ("d", d), ("n", n)):
        body = kc.let(name, value, body)
    return f"variables.images.map(i, {body})"


def _covers(e: Entry, name: str) -> tuple[str, str]:
    def among(patterns: list[str]) -> str:
        terms = [kc.wildcard(p, name) for p in patterns]
        if "true" in terms:
            return "true"
        return " || ".join(f"({t})" for t in terms) or "false"

    return among(e.references), among(e.skip) if e.verifies else "false"


def admission(
    rule: Rule, verified: Mapping[int, set[str]], stamp: str, configmap: str = "auto", namespace: str = "kube-noob",
    plurals: Mapping[str, str] | None = None, pinned: Iterable[str] = (),
) -> tuple[list[Obj], list[str]]:  # fmt: skip
    """The ValidatingAdmissionPolicies and bindings of one rule, an entry each, and what they do not do as Kyverno
    does. ``verified`` holds, by entry, the ``repository@digest`` of each image that was verified, with the
    repository as cosign names it. ``pinned`` are the image references of the other rules that have Kyverno write a
    digest in: this rule then sees no tag of theirs."""
    notes: list[str] = []
    if rule.rule.get("imageExtractors") is not None:
        raise kc.Refused("image extractors: the images of a kind that is not a pod or a pod controller are not "
                         "written into an admission policy")  # fmt: skip
    kinds = [kc._kind_only(k) for k in kc._kinds(rule.rule)]
    if any("*" in k or "?" in k for k in kinds):
        raise kc.Refused("a kind with a wildcard: which fields hold its images is not known")
    held = [k for k in kinds if k in _POD_SPEC]
    if not held:
        raise kc.Refused("no kind among the matched ones holds images Kyverno finds by itself")
    matched = rule.expression
    if matched == "false":
        raise kc.Refused("a match that no request can meet")
    rules, more = kc.resource_rules(rule.rule, ["CREATE", "UPDATE"], plurals or {})
    notes += more
    objects: list[Obj] = []
    for e in rule.entries:
        covered, skipped = _covers(e, "r.name")
        listed = sorted(verified.get(e.index, set()))
        inline = "[" + ", ".join(kc.q(k) for k in listed) + "]"
        by_digest: dict[str, list[str]] = {}
        for item in listed:
            repository, _, digest = item.rpartition("@")
            by_digest.setdefault(digest.partition(":")[2], []).append(repository)
        in_map = configmap == "always" or (configmap == "auto" and len(inline) > MAX_INLINE)
        if not in_map and len(inline) > kc.MAX_EXPRESSION - 5_000:
            raise kc.Refused(f"{len(listed)} verified digests do not fit one expression; write them to a ConfigMap")
        if in_map:
            allowed = ('r.digest.substring(7) in params.data && params.data[r.digest.substring(7)].split("\\n")'
                       '.exists(x, x + "@" + r.digest == r.key)')  # fmt: skip
        else:
            allowed = f"r.key in {inline}"
        c = kc.Compiled(rule.policy_name, rule.name, rule.source, "verifyImages", rule.bound)
        # A tag can point to anything tomorrow, so it is refused wherever Kyverno would not leave it in the object:
        # where the entry asks for a digest, and where any entry of the rule has Kyverno write one in.
        # The same holds for an image another rule has Kyverno write the digest into: this one is asked by digest.
        named = 'r.digest != ""' if e.verify_digest or rule.pins else "true"
        others = [t for p in dict.fromkeys(pinned) if (t := kc.wildcard(p, "r.name")) != "false"]
        if named == "true" and others:
            named = f'(r.digest != "" || !({" || ".join(f"({t})" for t in others)}))'
        if e.verifies:
            ok = f'r.valid && r.digest.startsWith("sha256:") && ({allowed})'
            if skipped != "false":
                ok = f"({ok}) || (r.valid && {named} && ({skipped}))"
        else:
            ok = "false" if e.required else f"r.valid && {named}"
        failing = f"variables.refs.filter(r, ({covered}) && !({ok}))"
        why = (f"is not among the images verified for rule {rule.name} of policy {rule.policy_name} on {stamp}: "
               "an image the rule covers is admitted by digest, and only a digest whose signature kube-noob "
               "verified")  # fmt: skip
        spec: Obj = {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": rules},
            "matchConditions": [{"name": kc.MATCH, "expression": matched}],
            "variables": [
                {"name": "images", "expression": _images_expression(held)},
                {"name": "refs", "expression": _reference_expression()},
                {"name": "failing", "expression": failing},
            ],
            "validations": [
                {"expression": "variables.refs.all(r, r.valid)",
                 "message": "an image of this object is not an image reference Kyverno can read"},
                {"expression": "size(variables.failing) == 0",
                 "messageExpression": f'"image " + variables.failing[0].image + {kc.q(" " + why)}'},
            ],
        }  # fmt: skip
        if matched == "true":
            del spec["matchConditions"]
        param: Obj | None = None
        if in_map:
            spec["paramKind"] = {"apiVersion": "v1", "kind": "ConfigMap"}
        made = kc._objects(c, rule.policy, rule.rule, spec, ["Deny"] if rule.bound == "Enforce" else ["Audit"],
                           suffix=f"images-{e.index}")  # fmt: skip
        if in_map:
            name = str(made[0]["metadata"]["name"])
            data = {digest: "\n".join(sorted(repos)) for digest, repos in sorted(by_digest.items())}
            if sum(len(k) + len(v) for k, v in data.items()) > MAX_CONFIGMAP:
                raise kc.Refused(f"{len(listed)} verified digests do not fit one ConfigMap")
            param = {"apiVersion": "v1", "kind": "ConfigMap",
                     "metadata": {"name": name[:253], "namespace": namespace,
                                  "labels": {"app.kubernetes.io/managed-by": "kube-noob"},
                                  "annotations": {"kube-noob.com/verified-at": stamp}},
                     "data": data}  # fmt: skip
            made[1]["spec"]["paramRef"] = {"name": name[:253], "namespace": namespace,
                                           "parameterNotFoundAction": "Deny"}  # fmt: skip
        for o in made:
            o["metadata"]["annotations"]["kube-noob.com/verified-at"] = stamp
            o["metadata"]["annotations"]["kube-noob.com/verified-digests"] = str(len(listed))
        c.objects = made
        kc._readable(c)
        objects += made + ([param] if param else [])
        if in_map:
            notes.append(f"entry {e.index}: the {len(listed)} digests are in the ConfigMap {namespace}/"
                         f"{made[0]['metadata']['name']}; whoever may change it decides which images are admitted, "
                         "and without it every object the rule looks at is refused, whatever its images")  # fmt: skip
        if e.verifies and not e.verify_digest and not rule.pins:
            notes.append(f"entry {e.index}: the rule says verifyDigest: false, so Kyverno admits a tag after asking "
                         "the registry what it points to. An API server cannot ask, so the written policy refuses "
                         "an image the rule covers that has no digest")  # fmt: skip
        elif rule.pins:
            notes.append(f"entry {e.index}: Kyverno writes the digest into an image named by a tag (mutateDigest). "
                         "The written policy changes nothing, so such an image is refused until it is named by "
                         "its digest, also one the rule skips; the report lists the digest for each")  # fmt: skip
        if e.verifies and any(a.conditions for a in e.attestations):
            notes.append(f"entry {e.index}: the conditions on its attestations were held on {stamp}; one that "
                         "reads the clock may hold no longer")  # fmt: skip
    notes.append(f"the list is what was verified on {stamp}: an image signed since is refused until the policy is "
                 "written again, and a signature that would no longer verify (an expired certificate, a key taken "
                 "out of the policy) stays admitted until then")  # fmt: skip
    if str((rule.policy.get("spec") or {}).get("failurePolicy") or "Fail") == "Ignore":
        notes.append("the policy says failurePolicy: Ignore, under which Kyverno admits what it could not check; "
                     "the written policy refuses it")  # fmt: skip
    return objects, notes


# -- the whole report --------------------------------------------------------------------------------------------------


def _left_out(policies: list[Any]) -> list[Obj]:
    """The objects among the policy files that hold no rule this reads, so that none of them passes for checked."""
    out = []
    for p in policies:
        if kc.is_legacy(p) and rules_of(p):
            continue
        if not isinstance(p, dict):
            out.append({"kind": "", "name": "", "why": "not an object of Kubernetes"})
            continue
        why = ("it has no verifyImages rule" if kc.is_legacy(p) else
               "only verifyImages rules of a kyverno.io ClusterPolicy or Policy are read")  # fmt: skip
        out.append({"kind": str(p.get("kind") or ""), "name": str(policy_meta(p).get("name") or ""), "why": why})
    return out


def _uncovered(resource: Obj, covered: set[tuple[int, str]], place: int) -> tuple[list[Obj], list[Obj]]:
    """The images of a resource no rule looked at, and why one could not be looked at: an image Kyverno cannot
    read, and a container whose name another one has after it, which Kyverno passes over."""
    meta = policy_meta(resource)
    about = {"kind": str(resource.get("kind")), "namespace": str(meta.get("namespace") or ""),
             "name": str(meta.get("name") or meta.get("generateName") or "")}  # fmt: skip
    try:
        seen = {f.pointer for f in images_of(resource)}
        every = images_of(resource, every=True)
    except ExtractError as exc:
        return [], [{**about, "why": str(exc)}]
    left = [{**about, "at": f.pointer, "image": f.written} for f in every if f.pointer in seen
            and (place, f.pointer) not in covered]  # fmt: skip
    doubled = [{**about, "why": f"{f.written} at {f.pointer} was not looked at: a container after it has the same "
                "name, and Kyverno looks at the last one alone (an API server refuses the object)"}
               for f in every if f.pointer not in seen]  # fmt: skip
    return left, doubled


def report(
    policies: Iterable[Any], manifests: Iterable[Any], ctx: Context, action: str | None = None, write: bool = False,
    configmap: str = "auto", namespace: str = "kube-noob", plurals: Mapping[str, str] | None = None,
    stamp: str = "", exceptions: Iterable[Obj] = (),
) -> dict[str, Any]:  # fmt: skip
    """Every ``verifyImages`` rule among the policies held to every image among the manifests, and with ``write``
    the admission policies that admit what was verified."""
    policies = list(policies)
    legacy = [p for p in policies if kc.is_legacy(p)]
    exceptions = list(exceptions)
    rules = [r for p in legacy for r in rules_of(p, action, exceptions)]
    resources: list[Obj] = []
    unread: list[Obj] = []
    for m in manifests:
        if isinstance(m, dict) and m.get("kind") and isinstance(m.get("metadata"), dict | None):
            resources.append(m)
        else:
            unread.append({"kind": str(m.get("kind") or "") if isinstance(m, dict) else "", "namespace": "",
                           "name": "", "why": "a document that is not an object of Kubernetes: it has no kind, or "
                                              "its metadata is not a map"})  # fmt: skip
    namespaces = {str(policy_meta(m).get("name")): m for m in resources if m.get("kind") == "Namespace"}
    rows: list[Obj] = []
    covered: set[tuple[int, str]] = set()
    uncovered: list[Obj] = []
    followed = [r for r in rules if not r.refused]
    for place, resource in enumerate(resources):
        # One webhook writes the digests of every policy in, and the other then asks every policy again.
        pinned = {at for rule in followed for at in pinned_by(rule, resource, namespaces)}
        for rule in followed:
            made_rows = check_resource(rule, resource, ctx, namespaces, pinned)
            rows += made_rows
            covered |= {(place, r["at"]) for r in made_rows}
            for r in made_rows:
                if r["status"] == VERIFIED:
                    repository = cv.canonical_repository(parse_image(r["image"]).repository)
                    rule.verified.setdefault(r["entry"], set()).add(f"{repository}@{r['digest']}")
        left, doubled = _uncovered(resource, covered, place)
        uncovered += left
        unread += doubled
    rule_rows: list[Obj] = []
    objects: list[Obj] = []
    names = _written_twice(legacy)
    made_by: list[tuple[Obj, list[Obj]]] = []
    for rule in rules:
        row: Obj = {"policy": rule.shown, "rule": rule.name}
        if rule.source != rule.name:
            row["for"] = rule.source
        if rule.refused:
            row["notCompiled"] = rule.refused
        else:
            row["entries"] = len(rule.entries)
            row["action"] = rule.action
            if rule.exceptions:
                row["exceptions"] = rule.exceptions
        if write and not rule.refused:
            try:
                if (rule.policy.get("kind"), rule.shown) in names:
                    raise kc.Refused("two policies of one kind and name are given, and a cluster has one of them")
                pins = [p for r in followed if r is not rule and r.pins for e in r.entries for p in e.references]
                made, row["notes"] = admission(rule, rule.verified, stamp, configmap, namespace, plurals, pins)
                made_by.append((row, made))
            except kc.Refused as exc:
                row["notWritten"] = str(exc)
        rule_rows.append(row)
    count = Counter((str(o["kind"]), str(o["metadata"]["name"])) for _, made in made_by for o in made)
    for row, made in made_by:
        twice = [k for o in made if count[k := (str(o["kind"]), str(o["metadata"]["name"]))] > 1]
        if twice:
            # Neither is written: one of them would take the place of the other, with the digests of another rule.
            row["notWritten"] = f"another rule writes a {twice[0][0]} of the same name, {twice[0][1]}"
            row.pop("notes")
            continue
        objects += made
        row["written"] = [str(o["metadata"]["name"]) for o in made if o["kind"].endswith("Policy")]
    counts = {k: sum(r["status"] == k for r in rows) for k in (VERIFIED, FAILED, UNDETERMINED, SKIPPED)}
    problems = list(ctx.evidence.problems) if ctx.evidence is not None else []
    summary = {
        "rules": len(rule_rows), "notCompiled": sum("notCompiled" in r for r in rule_rows),
        "notWritten": sum("notWritten" in r for r in rule_rows),
        "images": len(rows), "verified": counts[VERIFIED], "notVerified": counts[FAILED],
        "notDetermined": counts[UNDETERMINED], "skipped": counts[SKIPPED], "notCovered": len(uncovered),
        "unreadEvidence": len(problems), "objects": len(objects),
    }  # fmt: skip
    digests = sorted({(r["reads"], r["pin"]) for r in rows if r.get("pin") and r["status"] == VERIFIED})
    return {"summary": summary, "rules": rule_rows, "images": rows, "notCovered": uncovered, "unread": unread,
            "policiesNotRead": _left_out(policies), "evidenceProblems": problems,
            "digests": [{"image": a, "pinned": b} for a, b in digests], "objects": objects}  # fmt: skip


def _written_twice(policies: list[Obj]) -> set[tuple[Any, str]]:
    held = Counter((p.get("kind"), Rule(p, {}, "", "").shown) for p in policies)
    return {k for k, n in held.items() if n > 1}


def exit_code(rep: Mapping[str, Any]) -> int:
    """0 every covered image is verified; 1 one is not, or a rule is not compiled or not written; 5 none of that
    and something is not determined, or no image was verified at all."""
    s = rep["summary"]
    if s["notVerified"] or s["notCompiled"] or s["notWritten"]:
        return 1
    if s["notDetermined"] or s["unreadEvidence"] or rep["unread"] or not s["verified"]:
        return 5
    return 0


__all__ = ["BadImage", "Context", "Image", "admission", "check_resource", "exit_code", "images_of", "parse_image",
           "pinned_by", "report", "rules_of", "verify_entry"]  # fmt: skip
