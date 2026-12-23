"""What ``kube-noob verify`` says about a command that adds no finding to a manifest and is still not a pass.

Four questions about the text of one command, each answered with a reason or None (G602-G605):

- does it print the values of a Secret, or a credential of this machine (``secret_read``)?
- does it change which cluster every later command reaches (``context_switch``)?
- does it delete a database, a disk, a cluster or their data outside Kubernetes (``data_loss``)?
- is it a program verify has no reader for (``unchecked``)?

And one about a day-2 change: does a label or an annotation cut a running object off from its traffic
(``detaches``, G606)?

Text only: nothing is read from a cluster, a file or the environment.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from kube_noob.debug import shell
from kube_noob.debug.steps import takes_value

# -- Secrets ------------------------------------------------------------------------------------------------------

#: One-letter kubectl flags of `get` and `describe` that take a value, so the letters after one are that value.
_SHORT_WITH_VALUE = frozenset("nolLfksv")
_SECRET_KINDS = frozenset({"secret", "secrets"})
#: `-o` formats that print names, types, ages and counts and never `data`.
_NAMES_ONLY = frozenset({"name", "wide"})
#: The fields of a Secret a jsonpath or custom-columns may print without printing its data. Annotations are not
#: here: `last-applied-configuration` holds the whole object as it was applied.
_FIELD = r"(?:metadata\.(?:name|namespace|uid|creationTimestamp|labels(?:\.[\w\\./-]+|\[[^\]{}]*\])?)|type)"
_SAFE_JSONPATH = re.compile(
    r"\{\s*(?:range\s+\$?\.items\[\*\]|end|\"[^\"{}]*\"|'[^'{}]*'|[$@]?\.(?:items\[[^\]{}]*\]\.)?" + _FIELD + r")\s*\}"
)
_SAFE_COLUMN = re.compile(r"[^:,{}]*:\s*\{?\s*\.?" + _FIELD + r"\s*\}?")
_SECRET_PATH = re.compile(r"/secrets(?:/|\?|\Z)")


@dataclass
class _Get:
    """What a `get` or `describe` names and how it prints it."""

    kinds: list[shell.Word]
    output: str | None = None
    output_word: shell.Word | None = None
    raw: str | None = None


def _read_get(words: list[shell.Word]) -> _Get:
    """The words after the subcommand, read with pflag's rules: `-Aojson`, `-o=json`, `-o json`, `--output=json`,
    the last one given wins, `--template` alone is a go-template."""
    out = _Get([])
    i = 0
    positional: list[shell.Word] = []
    while i < len(words):
        w = words[i]
        t = w.text
        if t == "--":
            positional.extend(words[i + 1 :])
            break
        if not t.startswith("-") or t == "-":
            positional.append(w)
            i += 1
            continue
        following = words[i + 1] if i + 1 < len(words) else None
        if t.startswith("--"):
            name, eq, value = t.partition("=")
            source = w if eq else following
            given = value if eq else (following.text if following else "")
            if name == "--output":
                out.output, out.output_word = given, source
            elif name == "--template" and out.output is None:
                out.output, out.output_word = "go-template=" + given, source
            elif name == "--raw":
                out.raw = given
            i += 1 if eq or not takes_value(t) else 2
            continue
        used_next = False
        for j, letter in enumerate(t[1:], 1):
            if letter not in _SHORT_WITH_VALUE:
                continue
            rest = t[j + 1 :].removeprefix("=")
            attached = j + 1 < len(t)
            if letter == "o":
                out.output = rest if attached else (following.text if following else "")
                out.output_word = w if attached else following
            used_next = not attached
            break
        i += 2 if used_next else 1
    # `TYPE NAME...`, `TYPE1,TYPE2` or `TYPE/NAME TYPE/NAME...`
    out.kinds = [p for n, p in enumerate(positional) if n == 0 or "/" in p.text]
    return out


def _names_secret(word: shell.Word) -> bool:
    kinds = word.text.split("/", 1)[0].lower().split(",")
    return any(k.strip().split(".", 1)[0] in _SECRET_KINDS for k in kinds)


def _prints_values(output: str) -> bool:
    kind, _, template = output.partition("=")
    kind = kind.lower()
    if kind in _NAMES_ONLY:
        return False
    if kind in {"jsonpath", "jsonpath-as-json"}:
        text = template if "{" in template else "{" + template + "}"
        parts = re.findall(r"\{[^{}]*\}", text)
        return not parts or text.count("{") != len(parts) or not all(_SAFE_JSONPATH.fullmatch(p) for p in parts)
    if kind == "custom-columns":
        return not all(_SAFE_COLUMN.fullmatch(c) for c in template.split(","))
    return True


def secret_read(name: str, sub: str, nxt: str, words: list[shell.Word]) -> str | None:
    """Why a kubectl or oc read prints a credential: the words are those after the subcommand."""
    texts = [w.text for w in words]
    if sub == "config" and nxt == "view":
        if any(t == "--raw" or (t.startswith("--raw=") and t[6:].lower() not in {"false", "f", "0"}) for t in texts):
            return "prints the credentials in your kubeconfig (--raw)"
        return None
    if name == "oc" and sub == "whoami":
        shows = any(
            t in {"-t", "--show-token"} or (t.startswith("--show-token=") and t[13:].lower() not in {"false", "f", "0"})
            for t in texts
        )
        return "prints the token you are logged in with" if shows else None
    if sub not in {"get", "describe"}:
        return None
    got = _read_get(words)
    if got.raw is not None:
        return "prints Secret values (--raw reads the API path)" if _SECRET_PATH.search(got.raw) else None
    named = any(_names_secret(k) for k in got.kinds)
    unread = next((k for k in got.kinds if k.dynamic and "/" not in k.text.split("$", 1)[0]), None)
    if sub == "describe":
        if named:
            return "`describe` prints the token of a service-account-token Secret (`get` without -o lists names only)"
        return None
    if got.output is None or not (named or unread):
        return None
    run_time = got.output_word is not None and got.output_word.dynamic
    if not run_time and not _prints_values(got.output):
        return None
    if named:
        return "prints the values of a Secret, which then sit in this session's output (`-o name` lists names only)"
    shown = unread.raw[:40] if unread is not None else ""
    return f"prints whole objects of a kind only known when the line runs ({shown!r}), which may be Secrets"


def http_secret_read(url: str) -> bool:
    """Whether an API server URL reads Secrets."""
    return bool(_SECRET_PATH.search(url.split("#", 1)[0]))


# -- which cluster ------------------------------------------------------------------------------------------------


def context_switch(tool: str, words: list[shell.Word]) -> str | None:
    """`kubectx NAME` is `kubectl config use-context NAME` under another name, and was allowed where that asked.
    Listing the contexts, or printing the current one, changes nothing. `kubens` sets the default namespace, which
    `config set-context --current --namespace` may too."""
    if tool != "kubectx":
        return None
    for w in words:
        t = w.text
        if t in {"-c", "--current", "-h", "--help", "-V", "--version"}:
            return None
        if t in {"-d", "--delete"}:
            return "deletes a context from your kubeconfig"
        if t in {"-u", "--unset"}:
            return "unsets the current context in your kubeconfig"
        if "=" in t:
            return "renames a context in your kubeconfig"
        return "changes which cluster every later command reaches"
    return None


# -- data outside Kubernetes --------------------------------------------------------------------------------------

#: The operations of the cloud CLIs that destroy something, by their first word. `aws` joins the verb and the noun
#: (`delete-db-instance`); the others put the verb last (`gcloud sql instances delete NAME`).
_DESTROYS = re.compile(r"(?:delete|terminate|destroy|purge|remove|deregister|wipe)(?:-[a-z0-9-]+)?\Z")
_CLOUD_CLIS = frozenset({"aws", "gcloud", "az", "doctl", "gsutil", "bq", "ibmcloud", "oci", "linode-cli", "hcloud"})
#: `rm` and `rb` are destroying verbs only where the CLI has them as operations.
_REMOVES = {"aws": {"rm", "rb"}, "gsutil": {"rm", "rb"}, "gcloud": {"rm"}, "bq": {"rm"}, "doctl": {"rm", "d"}}
_SQL_CLIENTS = {
    "psql": ("-c", "--command"),
    "mysql": ("-e", "--execute"),
    "mariadb": ("-e", "--execute"),
    "cockroach": ("-e", "--execute"),
    "clickhouse-client": ("-q", "--query"),
    "sqlcmd": ("-q", "-Q"),
    "mongosh": ("--eval",),
    "mongo": ("--eval",),
    "redis-cli": (),
}
_SQL_LOSS = re.compile(
    r"\b(?:drop\s+(?:database|schema|table|keyspace|user|role|index|view)|truncate(?:\s+table)?\s+\w|"
    r"delete\s+from\s+[\w.\"`]+\s*(?:;|\Z))",
    re.IGNORECASE,
)
_MONGO_LOSS = re.compile(r"\b(?:dropDatabase|drop|deleteMany|remove)\s*\(")
_SQL_TOOLS = frozenset({"dropdb", "dropuser", "mysqladmin"})


def data_loss(tool: str, words: list[shell.Word]) -> str | None:
    """Why this command destroys data or infrastructure Kubernetes does not hold. A known list, not a judgement of
    every program: what is not on it is `unchecked`, never a pass."""
    texts = [w.text for w in words]
    if any(t in {"--help", "-h", "help"} for t in texts[-1:]) or "--dry-run" in texts or "--dryrun" in texts:
        return None
    plain = [t for t in texts if not t.startswith("-")]
    if tool in _CLOUD_CLIS:
        removes = _REMOVES.get(tool, set())
        # The operation is among the leading bare words: a resource called `delete-me` comes after it.
        for t in plain[:6]:
            if _DESTROYS.match(t) or t in removes:
                return f"`{tool} ... {t}` destroys what it names, and verify reads no cloud account"
        if (tool == "aws" and "sync" in plain and "--delete" in texts) or (
            tool == "gsutil" and "rsync" in plain and "-d" in texts
        ):
            return "deletes every object at the destination that the source does not have"
        return None
    if tool == "etcdctl":
        if "del" in plain[:1] or plain[:2] == ["user", "delete"] or plain[:2] == ["snapshot", "restore"]:
            return "changes etcd directly, which holds every object of the cluster"
        return None
    if tool in {"dropdb", "dropuser"} or (tool == "mysqladmin" and "drop" in plain):
        return "drops a database or a role"
    if tool == "redis-cli":
        found = next((t for t in plain if t.lower() in {"flushall", "flushdb"}), None)
        return f"{found.upper()} deletes every key" if found else None
    if tool in _SQL_CLIENTS:
        loss = _MONGO_LOSS if tool.startswith("mongo") else _SQL_LOSS
        for t in texts:
            m = loss.search(t)
            if m:
                return f"runs {' '.join(m.group(0).split())[:40]!r} on a database verify does not read"
    return None


#: Programs that only move text about, or change files and history on this machine: naming them as unchecked would
#: be noise on every line.
_LOCAL_TEXT = frozenset({"git", "sort", "sed", "awk", "yq", "kube-noob", "mkdir", "touch", "cp", "mv", "ln", "tee"})


def unchecked(tool: str, inert: frozenset[str]) -> bool:
    """Whether a program on the line did something verify says nothing about."""
    return bool(tool) and tool not in inert and tool not in _LOCAL_TEXT


# -- labels and annotations that route traffic --------------------------------------------------------------------

_PODS = frozenset({"pod", "pods", "po"})
_INGRESSES = frozenset({"ingress", "ingresses", "ing"})
_INGRESS_CLASS = "kubernetes.io/ingress.class"


def detaches(sub: str, kind: str, assignments: list[str], overwrite: bool) -> str | None:
    """Why a `label` or `annotate` of one object may take it out of service. A Service and a ReplicaSet find a pod by
    its labels, so removing or replacing one drops the pod from both; an ingress controller serves an Ingress by its
    class. Adding a label a pod does not have changes neither."""
    kind = kind.split(".", 1)[0]
    if sub == "label" and kind in _PODS:
        gone = next((a for a in assignments if a.endswith("-") and "=" not in a), None)
        changed = next((a for a in assignments if "=" in a), None) if overwrite else None
        found = gone or changed
        if found:
            key = found.split("=", 1)[0].rstrip("-")
            return (
                f"{'removes' if gone else 'replaces'} the pod label {key[:60]!r}: a Service or a controller that "
                "selects on it stops counting this pod"
            )
    classed = any(a.split("=", 1)[0].rstrip("-") == _INGRESS_CLASS for a in assignments)
    if sub == "annotate" and kind in _INGRESSES and classed:
        return "changes the ingress class, so the controller that serves this Ingress may drop it"
    return None
