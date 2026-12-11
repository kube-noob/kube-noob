"""A cloud's own record of a pod's account exchanging its token for a cloud role, as evidence against a verdict (G496).

RC-8 asks whether a workload holds a cloud role. The manifests answer it from what they show: an IRSA or Workload
Identity annotation on the ServiceAccount, an EKS PodIdentityAssociation exported beside them, a credential in an
environment variable. What they cannot show is a Pod Identity association nobody exported, or a role whose trust
policy accepts an account that carries no annotation at all. AWS writes every such exchange to CloudTrail, so an
operator can hand the trail to `posture contain --cloud-events FILE` and the exchange lands on the verdict.

Read (CloudTrail's own files, `{"Records": [...]}`; a JSON array of records; one record per line; or EventBridge's
`AWS API Call via CloudTrail` envelope, whose `detail` is the record):

- **IRSA, and ROSA with STS**: `sts.amazonaws.com` `AssumeRoleWithWebIdentity` by a `WebIdentityUser` whose
  `userName` is `system:serviceaccount:<namespace>:<name>`. The cluster is the `identityProvider` (the OIDC issuer).
- **EKS Pod Identity**: `sts.amazonaws.com` `AssumeRole` invoked by `pods.eks.amazonaws.com`, whose session tags
  `kubernetes-namespace` and `kubernetes-service-account` name the account and `eks-cluster-name` (or
  `eks-cluster-arn`) the cluster.

What holds the module up:

- An exchange can only take a verdict away. A trail with none improves nothing: a role an account never used is
  still a role it holds, and the manifests' own RC-8 reading stands.
- Each exchange is attributed to a cluster only by a name, ARN, issuer or issuer id (the issuer's last path
  segment, at least 16 characters) the caller gave (`--cloud-cluster`). A trail is
  per account, not per cluster, and two clusters may each have a `default/default`: without the cluster named, no
  exchange is attributed, and the report says it could not read them rather than reading them as somebody else's.
- An exchange for this cluster that names no account (Pod Identity with its session tags disabled), and a line that
  is not a record, leave the report undetermined and say why.
- Every wrapper is unwrapped wherever it sits: a trail file, `lookup-events` (each record a JSON string), EventBridge,
  CloudWatch Logs, and arrays of any of them; gzip'd files are read. Inside one, a value that is not a record is
  counted unread, as is a record that gives a key twice. An empty file is not a trail with nothing in it.
- A refused exchange (`errorCode`) held nothing and is counted. An exchange from before the review counts: an
  association removed since was still the account's when it was used.
- An exchange shows that the account held the role, not what the role may do, so the edge it adds is undetermined:
  what it reaches is in the cloud's IAM, as for an annotation (identity.py).
"""

from __future__ import annotations

import hashlib
import io
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from kube_noob import limits
from kube_noob.sanitize import loads_bounded, unique_keys

BASIS = "cloud audit records of a token exchanged for a cloud role (CloudTrail), as read by kube_noob.containment.cloud"
NOTE = "a trail with no exchange is not evidence that an account holds no cloud role"
MAX_LISTED = 50

STS = "sts.amazonaws.com"
POD_IDENTITY = "pods.eks.amazonaws.com"
#: A namespace (DNS-1123 label) and a ServiceAccount name (DNS-1123 subdomain), as the API server writes them.
_NS = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?\Z")
_SA = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?\Z")
_SUBJECT = re.compile(r"^system:serviceaccount:([^:]+):([^:]+)\Z")
_ISSUER_ARN = re.compile(r"^arn:[a-z-]+:iam::\d{12}:oidc-provider/(.+)\Z")


_SCHEME = re.compile(r"^https?://", re.IGNORECASE)
_CLUSTER_ARN = re.compile(r"^arn:[a-z-]+:eks:[^:]*:\d{12}:cluster/([^/]+)\Z")
#: The shortest value taken as an issuer's id rather than a cluster's name (EKS and ROSA ids are 32 characters), so
#: that `--cloud-cluster prod` never matches an issuer that merely ends in `/prod` (rt10 F6).
MIN_ID = 16


def cluster_keys(value: str, *, named: bool = False) -> frozenset[str]:
    """Every key one spelling of a cluster's name, ARN or OIDC issuer matches by: `c:` an exact key, `i:` an issuer's
    id (its last path segment). An issuer loses its scheme, provider-ARN prefix, default port and trailing slash and
    is lower-cased (a host is case-insensitive, and EKS writes its id in capitals in one place and not another); a
    cluster ARN also gives its name. A value the caller ``named`` that is a bare id-length word matches an id."""
    text = value.strip()
    m = _ISSUER_ARN.match(text)
    if m:
        text = m.group(1)
    if not text:
        return frozenset()
    m = _CLUSTER_ARN.match(text)
    if m:
        return frozenset({f"c:{text}", f"c:{m.group(1)}"})
    if "/" in text or "." in text:  # an issuer: EKS names never hold a dot or a slash
        issuer = _SCHEME.sub("", text).rstrip("/").lower()
        host, _, path = issuer.partition("/")
        issuer = host.removesuffix(":443") + (f"/{path}" if path else "")
        keys = {f"c:{issuer}"}
        if path:
            keys.add(f"i:{path.rsplit('/', 1)[-1]}")
        return frozenset(keys)
    keys = {f"c:{text}"}
    if named and len(text) >= MIN_ID:
        keys.add(f"i:{text.lower()}")
    return frozenset(keys)


def _loads(text: str) -> Any:
    return loads_bounded(text, object_pairs_hook=unique_keys)


@dataclass(frozen=True)
class Exchange:
    """One token exchanged for a cloud role, as the cloud recorded it."""

    how: str  # "IRSA" or "EKS Pod Identity"
    clusters: frozenset[str]  # every key the record names its cluster by (cluster_keys), empty when it names none
    ns: str
    sa: str
    role: str
    at: str
    source: str
    error: str


@dataclass
class CloudLog:
    exchanges: list[Exchange] = field(default_factory=list)
    other: int = 0
    unread: int = 0
    records: int = 0
    digest: str = ""
    empty: bool = False


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _account(ns: str, sa: str) -> tuple[str, str]:
    """The account, or ("", "") when either half is not a name the API server would write."""
    return (ns, sa) if _NS.match(ns) and _SA.match(sa) else ("", "")


def _tags(params: dict[str, Any]) -> dict[str, str]:
    """Session tags, in either spelling CloudTrail writes them (`key`/`value`, `Key`/`Value`). A key given twice is
    kept as unreadable, never as the first or the last."""
    out: dict[str, str] = {}
    twice: set[str] = set()
    raw = params.get("tags")
    for t in raw if isinstance(raw, list) else []:
        if not isinstance(t, dict):
            continue
        key = _text(t.get("key", t.get("Key")))
        value = _text(t.get("value", t.get("Value")))
        if key in out:
            twice.add(key)
        out[key] = value
    for key in twice:
        out[key] = ""
    return out


_STS = re.compile(r"^sts\.amazonaws\.com(\.cn)?\Z", re.IGNORECASE)
#: The end of a web identity's principalId: `<provider>:<audience>:system:serviceaccount:<ns>:<name>`.
_PRINCIPAL = re.compile(r":(system:serviceaccount:[^:]+:[^:]+)\Z")


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


def _exchange(rec: dict[str, Any]) -> Exchange | None:
    """The exchange a record shows, or None for any other record (most of a trail). STS's event names and source are
    compared without case, and a web identity's account is read from `userName`, else from the end of its
    `principalId`: a record of an exchange that cannot be read whole is an exchange that names no account, never a
    quiet record (rt10 F3)."""
    if not _STS.match(_text(rec.get("eventSource"))):
        return None
    who = rec.get("userIdentity")
    who = who if isinstance(who, dict) else {}
    params = rec.get("requestParameters")
    params = params if isinstance(params, dict) else {}
    name = _text(rec.get("eventName")).lower()
    at, source = _text(rec.get("eventTime")), _text(rec.get("sourceIPAddress"))
    error = _text(rec.get("errorCode")) or ("refused" if rec.get("errorMessage") else "")
    role = _text(params.get("roleArn"))
    if name == "assumerolewithwebidentity":
        subject = _text(who.get("userName"))
        if not subject:
            m = _PRINCIPAL.search(_text(who.get("principalId")))
            subject = m.group(1) if m else ""
        found = _SUBJECT.match(subject)
        if subject and found is None:
            return None  # a GitHub Actions or other OIDC subject: not a pod's account
        ns, sa = _account(found.group(1), found.group(2)) if found else ("", "")
        keys = cluster_keys(_text(who.get("identityProvider")))
        return Exchange("IRSA", keys, ns, sa, role, at, source, error)
    if name == "assumerole" and any(POD_IDENTITY in v for v in _strings(who)):
        tags = _tags(params)
        ns, sa = _account(tags.get("kubernetes-namespace", ""), tags.get("kubernetes-service-account", ""))
        keys = frozenset().union(*(cluster_keys(tags.get(k, "")) for k in ("eks-cluster-name", "eks-cluster-arn")))
        return Exchange("EKS Pod Identity", keys, ns, sa, role, at, source, error)
    return None


#: Keys under which a wrapper holds records: a trail file, `lookup-events`, CloudWatch Logs' `filter-log-events`.
_LISTS = ("Records", "Events", "events")
#: Keys under which a wrapper holds one record as a JSON string: `lookup-events`, a CloudWatch Logs event.
_STRINGS = ("CloudTrailEvent", "message")
MAX_WRAPPING = 4


def _is_record(body: Any) -> bool:
    return (
        isinstance(body, dict) and isinstance(body.get("eventSource"), str) and isinstance(body.get("eventName"), str)
    )


def _records(body: Any, depth: int = 0) -> list[Any] | None:
    """The records one parsed JSON value holds, every wrapper unwrapped the same way at any level of a list -- an
    array of envelopes, of `lookup-events` entries or of trail files (rt10 F1). None when the value is no CloudTrail
    shape at all; within one, anything that is not a record is kept, so it is counted unread rather than skipped."""
    if depth > MAX_WRAPPING:
        return None
    if _is_record(body):
        return [body]
    items: list[Any] | None = None
    if isinstance(body, list):
        items = body
    elif isinstance(body, dict):
        for key in _LISTS:
            if isinstance(body.get(key), list):
                items = body[key]
                break
        else:
            for key in _STRINGS:
                if isinstance(body.get(key), str):
                    try:
                        items = [_loads(body[key])]
                    except (ValueError, RecursionError):
                        items = [None]
                    break
            else:
                if isinstance(body.get("detail"), dict):
                    items = [body["detail"]]
    if items is None:
        return None
    out: list[Any] = []
    for item in items:
        inner = _records(item, depth + 1)
        out.extend(inner if inner is not None else [None])
    return out


def read(text: str) -> CloudLog:
    """CloudTrail records from one file's text: the whole text as one JSON value first, else one value per line."""
    log = CloudLog()
    text = text.removeprefix("\ufeff")
    log.digest = hashlib.sha256(text.strip().encode("utf-8", "replace")).hexdigest()
    values: list[Any] = []
    if not text.strip():
        log.empty = True
        return log
    try:
        whole = _loads(text)
    except (ValueError, RecursionError):
        whole = None
    if whole is not None and _records(whole) is not None:
        values = [whole]
    else:
        for n, raw in enumerate(text.split("\n"), start=1):
            if not n % 4096:
                limits.check_time("reading the CloudTrail records", evidence=True)
            line = raw.strip()
            if not line:
                continue
            try:
                values.append(_loads(line))
            except (ValueError, RecursionError):
                log.unread += 1
    looked = 0
    for value in values:
        recs = _records(value)
        if recs is None:
            log.unread += 1
            continue
        for rec in recs:
            looked += 1
            if not looked % 4096:
                # Under a run's budget the evidence counts against its time too (G524, rt30 M3); nothing without one.
                limits.check_time("reading the CloudTrail records", evidence=True)
            if not _is_record(rec):
                log.unread += 1
                continue
            log.records += 1
            found = _exchange(rec)
            if found is None:
                log.other += 1
            else:
                log.exchanges.append(found)
    return log


#: The most a gzip'd trail file may expand to; past it the file is refused, never read in part.
MAX_EXPANDED = 512 * 1024 * 1024


def gunzip(stream: BinaryIO, limit: int = MAX_EXPANDED) -> BinaryIO:
    """A readable stream of what gzip'd ``stream`` expands to: EVERY member, in order, as `gzip -d` writes them (a
    rotated log is often members appended to one file; reading the first alone dropped the rest without a word, rt17
    H1). A stream that is cut short, carries bytes that are not gzip after a member, or expands past ``limit`` raises
    ValueError when the read reaches it, never answers in part."""
    return io.BufferedReader(_Gunzip(stream, limit))


class _Gunzip(io.RawIOBase):
    def __init__(self, stream: BinaryIO, limit: int) -> None:
        import gzip

        self._inner = gzip.GzipFile(fileobj=stream, mode="rb")
        self._limit, self._total = limit, 0

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        import zlib

        try:
            n = self._inner.readinto(buffer)
        except EOFError as exc:
            raise ValueError("the gzip stream is cut short") from exc
        except (OSError, zlib.error) as exc:
            raise ValueError(f"not a whole gzip stream: {exc}") from exc
        self._total += n
        if self._total > self._limit:
            raise ValueError(f"expands past {self._limit // (1024 * 1024)} MiB")
        return n


def inflate(data: bytes) -> bytes:
    """``data`` itself, or every member it expands to when it is gzip'd; refused past MAX_EXPANDED, cut short, or with
    bytes after a member that are not gzip, never read in part. Shared with `--evidence` (G506)."""
    if data[:2] != b"\x1f\x8b":
        return data
    out = gunzip(io.BytesIO(data)).read(MAX_EXPANDED + 1)
    if len(out) > MAX_EXPANDED:
        raise ValueError(f"expands past {MAX_EXPANDED // (1024 * 1024)} MiB")
    return out


def read_bytes(data: bytes) -> CloudLog:
    """A file as CloudTrail delivers it: gzip'd (`.json.gz`) or plain, UTF-8 (rt10 F7)."""
    return read(inflate(data).decode("utf-8-sig", errors="replace"))


def merge(logs: list[CloudLog]) -> CloudLog:
    """Several files as one log; its digest covers each file's digest, in order."""
    out = CloudLog()
    digest = hashlib.sha256()
    for one in logs:
        out.exchanges += one.exchanges
        out.other += one.other
        out.unread += one.unread
        out.records += one.records
        out.empty = out.empty or one.empty
        digest.update(one.digest.encode() + b"\n")
    out.digest = digest.hexdigest() if len(logs) != 1 else logs[0].digest
    return out


def entry(x: Exchange) -> dict[str, str]:
    return {
        "how": x.how,
        "account": f"{x.ns}/{x.sa}" if x.ns else "",
        "role": x.role,
        "at": x.at,
        "from": x.source,
        "refused": x.error,
    }


def names(clusters: Iterable[str]) -> list[str]:
    """The clusters a caller named, a comma-separated value read as several (rt10 F2)."""
    return [part.strip() for c in clusters for part in c.split(",") if part.strip()]


def split(log: CloudLog, clusters: Iterable[str]) -> tuple[list[Exchange], list[Exchange], list[Exchange], int]:
    """(this cluster's held exchanges, this cluster's exchanges that name no account, ones nobody can attribute,
    the count for other clusters). Refused exchanges are in none of the first three lists."""
    named = frozenset().union(*(cluster_keys(c, named=True) for c in names(clusters)))
    # A record names its cluster one way (IRSA by its issuer, Pod Identity by name or ARN). A cluster named only the
    # other way cannot rule it out: it may be this cluster's, so it is unattributed, never another cluster's (G502).
    by_issuer = any(_issuer_key(k) for k in named)
    by_name = any(not _issuer_key(k) for k in named)
    ours: list[Exchange] = []
    nameless: list[Exchange] = []
    unknown: list[Exchange] = []
    others = 0
    for x in log.exchanges:
        if x.error:
            continue
        comparable = by_issuer if any(_issuer_key(k) for k in x.clusters) else by_name
        if not named or not x.clusters:
            unknown.append(x)
        elif x.clusters & named:
            (ours if x.ns else nameless).append(x)
        elif not comparable:
            unknown.append(x)
        else:
            others += 1
    return ours, nameless, unknown, others


def _issuer_key(key: str) -> bool:
    """A key that names an OIDC issuer (or its id), as an IRSA record does, rather than a cluster's name or ARN."""
    return key.startswith("i:") or (key.startswith("c:") and ("/" in key or "." in key) and ":cluster/" not in key)


def section(
    log: CloudLog,
    clusters: list[str],
    *,
    used: list[Exchange],
    landed: list[str],
    nameless: list[Exchange],
    unknown: list[Exchange],
    others: int,
    unmatched: list[str],
    out_of_scope: int,
) -> dict[str, Any]:
    reasons: list[str] = []
    clusters = names(clusters)
    if log.empty:
        reasons.append("a cloud file is empty: an empty download is not a trail with no exchange in it (rt10 F8)")
    if log.unread:
        reasons.append(f"{log.unread} line(s) or value(s) of the cloud file could not be read as CloudTrail records")
    if unknown and not clusters:
        reasons.append(
            f"{len(unknown)} token exchange(s) for Kubernetes accounts, and no cluster was named (--cloud-cluster): "
            "a trail covers every cluster in the AWS account, so kube-noob cannot tell which were this cluster's"
        )
    elif unknown:
        reasons.append(
            f"{len(unknown)} token exchange(s) name no cluster, or name it only one way (an IRSA record by its OIDC "
            "issuer, a Pod Identity record by its name) while --cloud-cluster named it the other, so kube-noob cannot "
            "tell whether they were this one's: name the cluster both ways"
        )
    if nameless:
        reasons.append(
            f"{len(nameless)} exchange(s) for this cluster name no account kube-noob can read (EKS Pod Identity with "
            "its session tags disabled, or a name Kubernetes would not write), so it cannot tell which workload holds "
            "the role"
        )
    seen = sorted(
        {k[2:] for x in log.exchanges if not x.error for k in x.clusters if k.startswith("c:")}
        - {k[2:] for c in clusters for k in cluster_keys(c, named=True)}
    )
    # A cluster named in the wrong case reads every exchange as another cluster's. Only a near miss is a reason: a
    # trail of other clusters' exchanges is what a cluster with no cloud roles sees in a shared account (rt10 F2).
    wanted = {k.lower() for c in clusters for k in cluster_keys(c, named=True)}
    near = sorted({k[2:] for x in log.exchanges if not x.error for k in x.clusters if k.lower() in wanted} & set(seen))
    if near:
        reasons.append(
            f"the trail names {', '.join(near[:5])}, which differs only in case from the cluster named "
            f"({', '.join(clusters)}): its exchanges were read as another cluster's, which may be wrong"
        )
    refused = sum(1 for x in log.exchanges if x.error)
    return {
        "records": log.records,
        "clusters": sorted(set(clusters)),
        "empty": log.empty,
        "exchanges": [{**entry(x), "lands": where} for x, where in zip(used[:MAX_LISTED], landed, strict=False)],
        "exchangesWithheld": max(0, len(used) - MAX_LISTED),
        "refused": refused,
        "otherClusters": others,
        "otherClusterNames": seen[:MAX_LISTED],
        "unmatched": sorted(set(unmatched))[:MAX_LISTED],
        "outOfScope": out_of_scope,
        "other": log.other,
        "unread": log.unread,
        "digest": log.digest,
        "reasons": reasons,
        "note": NOTE,
    }
