"""Secret shapes for Containerfiles and image layers: what a credential looks like, never what it is.

Findings carry the kind, where it is and a masked preview (the first four characters); the value itself never leaves
this module. Patterns are bounded so a hostile file cannot make matching slow.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

ON_A_LINE = "password on a command line"
# Content: (kind, pattern). Each names one credential format.
CONTENT: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,64}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,255}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Vault token", re.compile(r"\bhv[sbr]\.[A-Za-z0-9_-]{20,255}\b")),
    ("JSON web token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,2000}\.eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{8,2000}")),
    ("npm token", re.compile(r":_authToken=(?!\$\{)[^\s]{8,255}|\bnpm_[A-Za-z0-9]{36}\b")),
    ("registry auth", re.compile(r'"auth"\s{0,5}:\s{0,5}"[A-Za-z0-9+/=]{12,2000}"')),
    ("URL with a password", re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{0,100}:[^\s@/$]{3,200}@[\w.-]{1,253}")),
    (
        "Kubernetes credential",
        re.compile(r"^\s{0,40}(?:token|client-key-data|client-certificate-data):\s{0,5}[A-Za-z0-9+/=._-]{20,}", re.M),
    ),
    (
        ON_A_LINE,  # mysql, mysqldump, mariadb-dump: the password is glued to -p
        re.compile(r"\b(?:mysql|mariadb)[\w-]{0,20}\b[^|;&\n]{0,300}?\s-p(?![\s$'\"]|\$)[^\s'\"|;&]{4,100}"),
    ),
    (
        "password assignment",
        re.compile(
            r"(?i)(?:\b[\w.-]{0,40}(?:password|passwd|secret|api[_-]?key|access[_-]?key|account[_-]?key|token)[\w.-]{0,20}"
            r"|(?<![A-Za-z0-9])(?:[\w.-]{0,40}[_.-])?(?:pass|pwd))[\"']?\s{0,5}[:=]\s{0,5}"
            r"[\"']?(?!\$|\{|<|ENC\[|changeme\b|example\b|xxx|\*{3})[^\s\"'#]{8,200}"
        ),
    ),
)
# File names that hold credentials whatever their contents (compared on the last path segments).
NAMES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private key file",  # .pem is left to the content check: in images most are certificates (CA, product)
        re.compile(r"(?:^|/)(?:id_(?:rsa|dsa|ecdsa|ed25519)|[\w.-]{1,100}\.(?:key|p12|pfx|jks|keystore))$"),
    ),
    ("environment file", re.compile(r"(?:^|/)\.env(?:\.[\w-]{1,30})?$")),
    ("package registry credentials", re.compile(r"(?:^|/)\.(?:npmrc|pypirc|netrc|git-credentials)$")),
    (
        "cloud credentials",
        re.compile(
            r"(?:^|/)\.aws/credentials$|(?:^|/)credentials\.json$|"
            r"(?:^|/)service[-_]account[\w-]{0,40}\.json$|(?:^|/)\.config/gcloud/"
        ),
    ),
    ("registry credentials", re.compile(r"(?:^|/)\.docker/config\.json$|(?:^|/)auth\.json$|(?:^|/)\.dockercfg$")),
    ("kubeconfig", re.compile(r"(?:^|/)\.kube/config$|(?:^|/)kubeconfig(?:\.ya?ml)?$")),
)
# Public certificates and examples that look like key files but are not secrets.
_NOT_SECRET = re.compile(
    r"(?:^|/)(?:etc/ssl/certs|etc/pki/(?:ca-trust|tls/certs)|usr/share/(?:ca-certificates|doc|man)|"
    r"usr/lib/python3[\w.]*/site-packages/[\w.-]+/tests?|node_modules/[\w@.-]+/(?:test|fixtures?|example)s?)/|"
    r"(?:^|/)[\w.-]*(?:example|sample|template|test|dummy|fake)[\w.-]*$|\.(?:crt|cert)$|\.env\.(?:example|sample|"
    r"template|dist)$|/cacert\.pem$|/ca-bundle[\w.-]*\.pem$|/certifi/cacert\.pem$"
)
_PUBLIC_PEM = re.compile(r"-----BEGIN (?:CERTIFICATE|PUBLIC KEY|X509 CRL)-----")


@dataclass(frozen=True)
class Hit:
    kind: str
    where: str  # a path, an instruction, a layer and path
    line: int | None
    preview: str  # four characters and a mask, never the value
    #: The same for the same value within this run, by a key that is made for it. Not in `as_dict`, and never shown.
    same: str = field(default="", compare=False, repr=False)

    def as_dict(self) -> dict[str, object]:
        out: dict[str, object] = {"kind": self.kind, "where": self.where, "preview": self.preview}
        if self.line is not None:
            out["line"] = self.line
        return out


# Formats whose first characters are a fixed prefix (ghp_, AKIA, xoxb, AIza, hvs., glpat, npm_, eyJ): showing them
# says which kind of token it is and nothing of the secret part. Everything else is masked whole.
_PREFIXED = frozenset(
    {
        "AWS access key id",
        "GitHub token",
        "GitLab token",
        "Slack token",
        "Google API key",
        "Vault token",
        "npm token",
        "JSON web token",
    }
)


_KEY = os.urandom(32)
_VALUE = re.compile(r"^[\w.-]{1,80}?[\"']?\s{0,5}[:=]\s{0,5}")


def _same(value: str, kind: str) -> str:
    """Of the credential alone: the name in front of it is another one in every place."""
    if kind in ("private key", "Kubernetes credential", "registry auth"):
        return ""  # what matched is the beginning, or the same words for every one
    v = value.strip()
    if kind == "password assignment":
        v = _VALUE.sub("", v, count=1)
    elif kind == "URL with a password":
        v = v.partition("://")[2].rpartition("@")[0].partition(":")[2]
    elif kind == ON_A_LINE:
        v = v.rpartition(" -p")[2]
    elif kind == "npm token":
        v = v.rpartition("=")[2]
    return _digest(v)


def _digest(value: str) -> str:
    """Python's own hash, with a key of this run. It only has to tell two values apart while the program runs."""
    alone = value.strip("\"',;")
    return f"{hash((_KEY, alone)) & 0xFFFF_FFFF_FFFF_FFFF:016x}"


def mask(value: str, kind: str = "") -> str:
    v = value.strip().strip("\"'")
    return (v[:4] + "****") if kind in _PREFIXED and len(v) > 8 else "****"


def _relative(path: str) -> str:
    """``./a/b``, ``/a/b`` and ``a/b`` are the same path (prefixes removed, never the dots of a dotfile)."""
    while path.startswith(("./", "/")):
        path = path[2:] if path.startswith("./") else path[1:]
    return path


def name_kind(path: str) -> str | None:
    """The kind of credential file a path names, or None (certificates, examples and test data are not secrets)."""
    p = str(PurePosixPath("/" + _relative(path)))
    if _NOT_SECRET.search(p):
        return None
    for kind, rx in NAMES:
        if rx.search(p):
            return kind
    return None


_REF_KEY = re.compile(r"(?i)_(?:FILE|PATH|DIR|URL|URI|HOST|USER|USERNAME|NAME|REF|ENV|ID)\s{0,5}[:=]")
_REF_VALUE = re.compile(r"[:=]\s{0,5}[\"']?(?:/|\$|https?://|file:|vault:|secret(?:s)?/|arn:)")


#: `token = request.headers(...)` and `password: input.password` are programs
_CODE = re.compile(r"[^:=]*[:=]\s{0,5}(?:[A-Za-z_][\w.]{0,100}[(\[]|[a-z_]+(?:\.[A-Za-z_]+)+[,;)]?$)")


def _reference(assignment: str) -> bool:
    """A setting that points at a credential (a file, a variable, a vault path) rather than holding one."""
    return bool(_REF_KEY.search(assignment) or _REF_VALUE.search(assignment) or _CODE.match(assignment))


#: The name of a setting in words: `dbPassword`, `DB_PASSWORD` and `db.password` are the same ones
_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_ENDS = ("password", "passwd", "passphrase", "secret", "token", "apikey", "accesskey", "secretkey")
_KEYS = {"api", "access", "secret", "private", "encryption", "signing", "auth", "master", "account", "shared"}
#: A name that ends so is about a credential and is none: where it is, whose, how long, of which kind
_ABOUT = {
    "name",
    "ref",
    "file",
    "path",
    "dir",
    "url",
    "uri",
    "host",
    "user",
    "username",
    "env",
    "id",
    "algorithm",
    "type",
    "length",
    "size",
    "ttl",
    "expiry",
    "expiration",
    "expires",
    "policy",
    "enabled",
    "max",
    "min",
    "count",
    "limit",
    "issuer",
    "audience",
    "endpoint",
    "key",
    "keys",
    "mount",
    "class",
    "namespace",
    "provider",
    "version",
    "format",
    "header",
    "field",
    "prefix",
    "suffix",
    "timeout",
    "seconds",
    "minutes",
    "days",
    "interval",
    "required",
}
_PLACEHOLDER = re.compile(
    r"(?i)^(?:\$|\{\{|<|%|ENC\[|changeme\b|change-me\b|example\b|xxx|\*{3}|(?:true|false|yes|no|none|null|nil|string|str|"
    r"int|integer|boolean|object|required|optional)$|[~^<>=v]{0,2}[0-9]+(?:\.[0-9x*]+)+$)"
)
_POINTS = re.compile(r"(?i)^(?:/|\$|\{\{|https?://|file:|vault:|secrets?/|arn:|ref\+|op://|projects/[^/]+/secrets/)")
#: What Kubernetes takes as the name of an object: `secret: db-credentials` names one
_OBJECT = re.compile(r"^[a-z]+(?:[-.][a-z0-9]+)*\Z")
_KEY_OF = re.compile(r"^[a-z][a-z0-9-]*/[a-z][a-z0-9._-]*\Z")  # `orders-db/password`: a Secret and its key


def holds_credential(name: str) -> bool:
    """Whether a setting of this name has a credential as its value, by its words. `max_tokens`, `tokenizer`,
    `secretName` and `password_hash_algorithm` have none."""
    words = [w.lower() for w in _WORDS.findall(name[-200:])]
    while words and (words[-1].isdigit() or words[-1] in ("value", "string", "text")):
        words.pop()
    if not words:
        return False
    if len(words) > 1 and words[-1] == "key" and words[-2] in _KEYS:
        return True
    if words[-1] in _ABOUT:
        return False
    if words[-1] in ("pass", "pwd"):
        return True
    return any(w.endswith(_ENDS) or (w == "key" and words[n - 1] in _KEYS and n > 0) for n, w in enumerate(words))


def _is_one(name: str, value: str) -> bool:
    """Whether the value of a setting of this name is a credential, and not where one is or what it is called."""
    v = value.strip()
    if "\n" in v or len(v) < 4 or not holds_credential(name) or _PLACEHOLDER.search(v) or _POINTS.search(v):
        return False
    if _KEY_OF.match(v) or (v.isdigit() and not re.search(r"(?i)pass|pwd", name)):
        return False
    if re.search(r"(?i)key$", name) and re.fullmatch(r"[A-Za-z_.-]+", v) and holds_credential(v):
        return False  # `secretKey: DB_PASSWORD` is the name of a key
    return not (_OBJECT.match(v) and not re.search(r"(?i)pass|pwd|token|api", name))


def scan_pair(name: str, value: str, where: str, *, limit: int = 20) -> list[Hit]:
    """A setting whose name and value are known apart, as in a manifest. Its name may say what no shape does."""
    hits = scan_text(value, where, assignments="\n" in value or "=" in value or ":" in value, limit=limit)
    if hits or not _is_one(name, value):
        return hits
    return [Hit("password assignment", where, 1, "****", _digest(value.strip()))]


#: A line that is one setting and nothing else, where a short password is one too. In a program it stands in quotes
_ALONE = re.compile(
    r"\s{0,80}(?:-\s{1,5})?(?:export\s{1,5})?[\"']?([A-Za-z][\w.-]{0,80})[\"']?\s{0,5}[:=]\s{0,5}(.{4,300}?),?\s{0,20}"
)
_QUOTED = re.compile(r"\s{0,80}(?:(?:const|var|let|final|static|private|public|String|string)\s{1,5}){0,5}"
                     r"([A-Za-z_]\w{0,80})\s{0,5}:?=\s{0,5}([\"'])([^\"'\\]{4,300})\2[;,]?\s{0,20}")  # fmt: skip


def _setting(line: str, program: bool) -> str | None:
    """The credential in a line that is one setting, or nothing."""
    if len(line) > 600:
        return None
    if program:
        m = _QUOTED.fullmatch(line)
        return m[3] if m and _is_one(m[1], m[3]) else None
    m = _ALONE.fullmatch(line)
    if m is None:
        return None
    value = m[2].strip()
    value = (
        value[1:-1]
        if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'"
        else value.partition(" #")[0].strip()
    )
    plain = " " not in value and not _reference(f"{m[1]}={value}")
    return value if plain and _is_one(m[1], value) else None


_CERTIFICATE = re.compile(
    r"-----BEGIN (CERTIFICATE|TRUSTED CERTIFICATE|PUBLIC KEY|X509 CRL)-----[^-]{0,200000}-----END \1-----"
)
_LINE, _STEP = 8_000, 6_000  # a longer line is read in pieces that overlap
MOST_LINES = 200_000


def scan_text(text: str, where: str, *, assignments: bool = True, limit: int = 20) -> list[Hit]:
    """Credential shapes in text. ``assignments`` adds ``password=...``-style lines (off for files that merely
    mention the words, such as source code)."""
    return scan_whole(text, where, assignments=assignments, limit=limit)[0]


def scan_whole(text: str, where: str, *, assignments: bool = True, limit: int = 20) -> tuple[list[Hit], bool]:
    """The same, and whether all of the text was looked at: not when the limit was reached."""
    hits: list[Hit] = []
    if _PUBLIC_PEM.search(text):  # public by design, and what stands beside it is not
        text = _CERTIFICATE.sub(lambda m: "\n" * m[0].count("\n"), text)
    lines = text.splitlines()
    for n, full in enumerate(lines[:MOST_LINES], 1):
        taken: list[tuple[int, int]] = []
        for start in range(0, max(len(full) - (_LINE - _STEP), 1), _STEP):
            line = full[start : start + _LINE]
            for kind, rx in CONTENT:
                if kind == "password assignment" and not assignments:
                    continue
                for m in rx.finditer(line):
                    a, b = start + m.start(), start + m.end()
                    # The shape of a token says more than the name of the setting that has it, and comes first.
                    if any(a < y and x < b for x, y in taken):
                        continue
                    if kind == "password assignment" and not _assigned(m.group(0)):
                        continue
                    if len(hits) >= limit:
                        return hits, False
                    taken.append((a, b))
                    hits.append(Hit(kind, where, n, mask(m.group(0), kind), _same(m.group(0), kind)))
        if not taken and (value := _setting(full, not assignments)):
            if len(hits) >= limit:
                return hits, False
            hits.append(Hit("password assignment", where, n, "****", _digest(value)))
    return hits, len(lines) <= MOST_LINES


def _assigned(text: str) -> bool:
    return holds_credential(re.split(r"[\"']?\s{0,5}[:=]", text, maxsplit=1)[0]) and not _reference(text)
