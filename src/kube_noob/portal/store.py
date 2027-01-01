"""What the portal keeps, in one SQLite file (G721).

Passwords are kept as PBKDF2 (SHA-256) with a salt, sessions and tokens as SHA-256 only, so the file lets nobody in.
Uploaded files are not kept. An answer belongs to who asked: every read takes the owner, and a stranger's is not there.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kube_noob import sanitize
from kube_noob.errors import KubeNoobError

SCHEMA = 1
ROLES = ("run", "admin")
SCOPES = ("read", "run")
TOKEN_PREFIX = "kn_"  # noqa: S105 - so that a scanner finds a leaked one
IDLE = 30 * 60
LONGEST = 12 * 3600
MAX_TOKEN_DAYS = 365
KEEP_ANSWERS = 30 * 86400
CACHE_AGE = 3600
MAX_USERS, MAX_TOKENS, MAX_CLUSTERS = 500, 50, 50
MIN_PASSWORD, MAX_PASSWORD = 12, 200
ROUNDS = 600_000

_TABLES = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, role TEXT NOT NULL,
  salt BLOB NOT NULL, password BLOB NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, user TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  form TEXT NOT NULL, started REAL NOT NULL, seen REAL NOT NULL);
CREATE TABLE IF NOT EXISTS tokens (id TEXT PRIMARY KEY, hash TEXT UNIQUE NOT NULL,
  user TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL, scope TEXT NOT NULL,
  created REAL NOT NULL, expires REAL NOT NULL, used REAL);
CREATE TABLE IF NOT EXISTS answers (id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  asked REAL NOT NULL, question TEXT NOT NULL, verdict TEXT NOT NULL, answer TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS answers_owner ON answers (owner, asked);
CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, made REAL NOT NULL, answer TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS clusters (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, taken REAL NOT NULL,
  owner TEXT NOT NULL, by TEXT NOT NULL, whole INTEGER NOT NULL, objects INTEGER NOT NULL, body BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS log (at REAL NOT NULL, who TEXT NOT NULL, what TEXT NOT NULL);
"""


class StoreError(KubeNoobError):
    """Something that was asked of the store and is refused. The message is for the person who asked."""


class NotYours(StoreError):
    """Somebody else's."""


@dataclass(frozen=True)
class User:
    id: str
    name: str
    role: str


@dataclass(frozen=True)
class Session:
    user: User
    form: str  # the value every form of this session carries


def _sha(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8", "surrogatepass")).hexdigest()


def _slow(password: str, salt: bytes) -> bytes:
    """PBKDF2 with SHA-256, which is there on a machine in FIPS mode as well; the rounds are OWASP's (2023)."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8", "surrogatepass"), salt, ROUNDS, dklen=32)


def _held(text: str) -> dict[str, Any]:
    out: dict[str, Any] = sanitize.loads_bounded(text, sanitize.MAX_JSON_DEPTH_FILE)
    return out


class Store:
    def __init__(self, folder: Path, clock: Any = time.time) -> None:
        self.clock = clock
        self.folder = folder
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = folder / "portal.db"
        new = not self.path.exists()
        if new:
            os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        for pragma in ("foreign_keys=ON", "journal_mode=WAL", "secure_delete=ON", "busy_timeout=5000"):
            self._db.execute(f"PRAGMA {pragma}")
        with self._lock:
            self._db.executescript(_TABLES)
            held = self._db.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
            if held is None:
                self._db.execute("INSERT INTO meta VALUES ('schema', ?)", (str(SCHEMA),))
            elif int(held["value"]) > SCHEMA:
                raise StoreError(f"{self.path} was written by a newer kube-noob: use that one, or another folder")
        self._decoy = (secrets.token_bytes(16), secrets.token_bytes(32))

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
            self._db.execute("COMMIT")

    def _rows(self, sql: str, *args: Any) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    def note(self, who: str, what: str) -> None:
        """One line of what was done and by whom. Never what a file held."""
        with self._write() as db:
            db.execute("INSERT INTO log VALUES (?, ?, ?)", (self.clock(), who[:80], what[:200]))
            db.execute("DELETE FROM log WHERE rowid <= (SELECT max(rowid) FROM log) - 10000")

    def log(self, most: int = 100) -> list[dict[str, Any]]:
        return [dict(r) for r in self._rows("SELECT at, who, what FROM log ORDER BY rowid DESC LIMIT ?", most)]

    # -- users ------------------------------------------------------------------------------------------------------

    def empty(self) -> bool:
        return not self._rows("SELECT 1 FROM users LIMIT 1")

    @staticmethod
    def _password(password: str) -> None:
        if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            raise StoreError(f"a password has {MIN_PASSWORD} to {MAX_PASSWORD} characters")

    def add_user(self, name: str, password: str, role: str = "run", first: bool = False) -> User:
        name = name.strip()
        if not 1 <= len(name) <= 64 or sanitize.has_invisible(name):
            raise StoreError("a name has 1 to 64 characters that can be seen")
        if role not in ROLES:
            raise StoreError(f"a role is one of {', '.join(ROLES)}")
        self._password(password)
        salt = secrets.token_bytes(16)
        made = User(secrets.token_hex(16), name, role)
        hashed = _slow(password, salt)
        with self._write() as db:
            held = db.execute("SELECT count(*) AS n FROM users").fetchone()["n"]
            if first and held:
                raise StoreError("the portal is set up already")
            if held >= MAX_USERS:
                raise StoreError(f"there are {MAX_USERS} users already")
            if db.execute("SELECT 1 FROM users WHERE name = ? COLLATE NOCASE", (name,)).fetchone():
                raise StoreError("there is a user of that name")
            db.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?, ?)", (made.id, name, role, salt, hashed, self.clock()))
        return made

    def users(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._rows("SELECT id, name, role, created FROM users ORDER BY name")]

    def user(self, name: str) -> User | None:
        r = self._rows("SELECT id, name, role FROM users WHERE name = ? COLLATE NOCASE", name.strip())
        return User(**dict(r[0])) if r else None

    def _last_admin(self, db: sqlite3.Connection, user: str) -> bool:
        left = db.execute("SELECT count(*) AS n FROM users WHERE role='admin' AND id != ?", (user,)).fetchone()
        return not left["n"]

    def remove_user(self, user: str) -> None:
        with self._write() as db:
            if self._last_admin(db, user):
                raise StoreError("the last admin stays")
            if not db.execute("DELETE FROM users WHERE id = ?", (user,)).rowcount:
                raise StoreError("there is no such user")

    def set_password(self, user: str, password: str) -> None:
        """A new password ends every session and every token of that user."""
        self._password(password)
        salt = secrets.token_bytes(16)
        hashed = _slow(password, salt)
        with self._write() as db:
            if not db.execute("UPDATE users SET salt=?, password=? WHERE id=?", (salt, hashed, user)).rowcount:
                raise StoreError("there is no such user")
            db.execute("DELETE FROM sessions WHERE user = ?", (user,))
            db.execute("DELETE FROM tokens WHERE user = ?", (user,))

    def check_password(self, name: str, password: str) -> User | None:
        """The user, or None. A name that is not there costs the same work as a wrong password."""
        r = self._rows("SELECT * FROM users WHERE name = ? COLLATE NOCASE", name.strip()[:64])
        salt, want = (r[0]["salt"], r[0]["password"]) if r else self._decoy
        right = hmac.compare_digest(_slow(password[: MAX_PASSWORD + 1], salt), want)
        return User(r[0]["id"], r[0]["name"], r[0]["role"]) if r and right else None

    # -- sessions ---------------------------------------------------------------------------------------------------

    def start(self, user: User) -> str:
        secret, now = secrets.token_hex(32), self.clock()
        with self._write() as db:
            db.execute("DELETE FROM sessions WHERE seen < ? OR started < ?", (now - IDLE, now - LONGEST))
            db.execute(
                "INSERT INTO sessions VALUES (?, ?, ?, ?, ?)",
                (_sha(secret), user.id, secrets.token_hex(24), now, now),
            )
        return secret

    def session(self, secret: str) -> Session | None:
        now = self.clock()
        r = self._rows(
            "SELECT s.form, u.id, u.name, u.role FROM sessions s JOIN users u ON u.id = s.user "
            "WHERE s.hash = ? AND s.seen >= ? AND s.started >= ?",
            _sha(secret),
            now - IDLE,
            now - LONGEST,
        )
        if not r:
            return None
        with self._write() as db:
            db.execute("UPDATE sessions SET seen = ? WHERE hash = ?", (now, _sha(secret)))
        return Session(User(r[0]["id"], r[0]["name"], r[0]["role"]), r[0]["form"])

    def end(self, secret: str) -> None:
        with self._write() as db:
            db.execute("DELETE FROM sessions WHERE hash = ?", (_sha(secret),))

    # -- tokens -----------------------------------------------------------------------------------------------------

    def add_token(self, user: str, name: str, scope: str, days: int) -> str:
        """The token, which is shown once: only its hash is kept."""
        name = name.strip()
        if not 1 <= len(name) <= 64 or sanitize.has_invisible(name):
            raise StoreError("give the token a name of 1 to 64 characters, such as what uses it")
        if scope not in SCOPES:
            raise StoreError(f"a token can {' or '.join(SCOPES)}")
        if not 1 <= days <= MAX_TOKEN_DAYS:
            raise StoreError(f"a token ends after 1 to {MAX_TOKEN_DAYS} days")
        secret, now = TOKEN_PREFIX + secrets.token_hex(32), self.clock()
        with self._write() as db:
            if db.execute("SELECT count(*) AS n FROM tokens WHERE user = ?", (user,)).fetchone()["n"] >= MAX_TOKENS:
                raise StoreError(f"you have {MAX_TOKENS} tokens: revoke one first")
            db.execute(
                "INSERT INTO tokens VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                (secrets.token_hex(8), _sha(secret), user, name, scope, now, now + days * 86400),
            )
        return secret

    def tokens(self, user: str) -> list[dict[str, Any]]:
        sql = "SELECT id, name, scope, created, expires, used FROM tokens WHERE user = ? ORDER BY created DESC, id"
        return [dict(r) for r in self._rows(sql, user)]

    def revoke(self, user: str, token: str) -> bool:
        with self._write() as db:
            return bool(db.execute("DELETE FROM tokens WHERE id = ? AND user = ?", (token, user)).rowcount)

    def bearer(self, secret: str) -> tuple[User, str] | None:
        """Whose token it is and what it may do, or None when it is unknown, revoked or ended."""
        now = self.clock()
        r = self._rows(
            "SELECT t.id AS token, t.scope, u.id, u.name, u.role FROM tokens t JOIN users u ON u.id = t.user "
            "WHERE t.hash = ? AND t.expires > ?",
            _sha(secret),
            now,
        )
        if not r:
            return None
        with self._write() as db:
            db.execute("UPDATE tokens SET used = ? WHERE id = ?", (now, r[0]["token"]))
        return User(r[0]["id"], r[0]["name"], r[0]["role"]), r[0]["scope"]

    # -- answers ----------------------------------------------------------------------------------------------------

    def keep(self, owner: str, question: str, answer: dict[str, Any]) -> str:
        name, now = secrets.token_hex(16), self.clock()
        with self._write() as db:
            db.execute("DELETE FROM answers WHERE asked < ?", (now - KEEP_ANSWERS,))
            db.execute(
                "INSERT INTO answers VALUES (?, ?, ?, ?, ?, ?)",
                (name, owner, now, question, answer["verdict"], json.dumps(answer)),
            )
        return name

    def answer(self, owner: str, name: str) -> dict[str, Any] | None:
        r = self._rows("SELECT id, asked, answer FROM answers WHERE id = ? AND owner = ?", name, owner)
        return {"id": r[0]["id"], "asked": r[0]["asked"], **_held(r[0]["answer"])} if r else None

    def answers(self, owner: str, most: int = 50) -> list[dict[str, Any]]:
        sql = "SELECT id, asked, answer FROM answers WHERE owner = ? ORDER BY asked DESC, rowid DESC LIMIT ?"
        return [{"id": r["id"], "asked": r["asked"], **_held(r["answer"])} for r in self._rows(sql, owner, most)]

    def forget(self, owner: str, name: str) -> bool:
        with self._write() as db:
            return bool(db.execute("DELETE FROM answers WHERE id = ? AND owner = ?", (name, owner)).rowcount)

    # -- kept answers to the same question --------------------------------------------------------------------------

    def cached(self, key: str) -> tuple[dict[str, Any], float] | None:
        r = self._rows("SELECT made, answer FROM cache WHERE key = ? AND made > ?", key, self.clock() - CACHE_AGE)
        return (_held(r[0]["answer"]), r[0]["made"]) if r else None

    def cache(self, key: str, answer: dict[str, Any]) -> None:
        now = self.clock()
        with self._write() as db:
            db.execute("DELETE FROM cache WHERE made <= ?", (now - CACHE_AGE,))
            db.execute("INSERT OR REPLACE INTO cache VALUES (?, ?, ?)", (key, now, json.dumps(answer)))

    # -- saved clusters ---------------------------------------------------------------------------------------------

    def save_cluster(self, name: str, by: User, body: bytes, objects: int, whole: bool) -> str:
        """Everybody's answers rest on it, so only who saved it, or an admin, puts another one in its place."""
        name = name.strip()
        if not 1 <= len(name) <= 64 or sanitize.has_invisible(name):
            raise StoreError("give the cluster a name of 1 to 64 characters")
        with self._write() as db:
            held = db.execute("SELECT owner, by FROM clusters WHERE name = ? COLLATE NOCASE", (name,)).fetchone()
            if held and held["owner"] != by.id and by.role != "admin":
                raise NotYours(f"{held['by']} saved a cluster of that name: take another name, or ask them or an admin")
            db.execute("DELETE FROM clusters WHERE name = ? COLLATE NOCASE", (name,))  # the newer one takes its place
            if db.execute("SELECT count(*) AS n FROM clusters").fetchone()["n"] >= MAX_CLUSTERS:
                raise StoreError(f"{MAX_CLUSTERS} clusters are saved: remove one first")
            made = secrets.token_hex(8)
            db.execute(
                "INSERT INTO clusters VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (made, name, self.clock(), by.id, by.name, int(whole), objects, body),
            )
        return made

    def clusters(self) -> list[dict[str, Any]]:
        return [
            dict(r) for r in self._rows("SELECT id, name, taken, owner, by, whole, objects FROM clusters ORDER BY name")
        ]

    def cluster(self, name: str) -> dict[str, Any] | None:
        r = self._rows("SELECT * FROM clusters WHERE id = ?", name)
        return dict(r[0]) if r else None

    def remove_cluster(self, name: str, by: User) -> bool:
        with self._write() as db:
            held = db.execute("SELECT owner, by FROM clusters WHERE id = ?", (name,)).fetchone()
            if held and held["owner"] != by.id and by.role != "admin":
                raise NotYours(f"{held['by']} saved it: only they and an admin remove it")
            return bool(db.execute("DELETE FROM clusters WHERE id = ?", (name,)).rowcount)
