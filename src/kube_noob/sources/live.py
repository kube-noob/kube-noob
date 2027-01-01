"""The two public lists that are newest, fetched when somebody asks for it, and kept for an hour (G720).

``kube-noob vuln early --live`` needs what the CVE Program changed today and yesterday, and which holes CISA says are
used in attacks. Both are files on GitHub, need no account and are free to use:

- the CVE List's archive of what changed since midnight (UTC), which comes out every hour;
- CISA's own copy of its Known Exploited Vulnerabilities catalogue.

Nothing about the user's cluster or images leaves the machine: the same four files are asked for whatever the question
is. A file is kept with its address, its time and its SHA-256, and is asked for again after ``MAX_AGE``. ``fresh`` skips
what is kept. When a fetch fails and something is kept, that is used and its age is said: an old list may miss the
newest holes, so the caller must not read silence in it as an all-clear.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx

from kube_noob import sanitize
from kube_noob.errors import KubeNoobError

#: Where the files are, and where GitHub sends the reader of a release on to. No other host is asked.
HOSTS = frozenset(
    {"github.com", "raw.githubusercontent.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
)
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
CVE_URL = (
    "https://github.com/CVEProject/cvelistV5/releases/download/cve_{day}_{hour}00Z/{day}_delta_CVEs_at_{hour}00Z.zip"
)
DAY_URL = "https://github.com/CVEProject/cvelistV5/releases/download/cve_{day}_at_end_of_day/{day}_delta_CVEs_at_end_of_day.zip"
MAX_AGE = dt.timedelta(hours=1)
MAX_BYTES = 200 * 1024 * 1024
#: How many hours back from now today's archive is looked for. It comes out some minutes after the hour.
LOOK_BACK = 4


class LiveError(KubeNoobError):
    """A list could not be fetched and none is kept."""


@dataclass(frozen=True)
class Feed:
    """One file that was fetched or was kept."""

    name: str
    path: Path
    url: str
    fetched_at: dt.datetime
    from_cache: bool
    problem: str = ""  # why it was not fetched anew although it is older than MAX_AGE

    def told(self, now: dt.datetime) -> dict[str, Any]:
        age = max(0, int((now - self.fetched_at).total_seconds() // 60))
        out: dict[str, Any] = {
            "name": self.name,
            "url": self.url,
            "fromCache": self.from_cache,
            "ageMinutes": age,
            "fetchedAt": self.fetched_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        if self.problem:
            out["problem"] = self.problem
        return out


def cache_dir() -> Path:
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "kube-noob" / "live"


def client(settings: Any) -> httpx.Client:
    """GET only, HTTPS only and to the hosts above only, a redirect included."""
    from kube_noob.errors import DomainNotAllowedError
    from kube_noob.net import Purpose, http_client

    http = http_client(settings, Purpose.SOURCES, allow_sources=True, timeout=60)

    def guard(request: httpx.Request) -> None:
        if request.url.scheme != "https" or request.url.host not in HOSTS or request.method != "GET":
            raise DomainNotAllowedError(
                f"{request.method} {request.url.host} is not one of the hosts of the live lists"
            )

    hooks = http.event_hooks
    http.event_hooks = {"request": [*hooks.get("request", []), guard], "response": hooks.get("response", [])}
    return http


class Live:
    def __init__(self, http: httpx.Client, root: Path | None = None, now: dt.datetime | None = None) -> None:
        self.http = http
        self.root = root or cache_dir()
        self.now = now or dt.datetime.now(dt.UTC)

    # -- what is kept -----------------------------------------------------------------------------------------------

    def _kept(self, name: str) -> tuple[Path, dict[str, Any], dt.datetime] | None:
        """A kept file with its record, or None when there is none or it is not what was fetched."""
        note = self.root / f"{name}.json.meta"
        try:
            meta = sanitize.loads_bounded(note.read_text(encoding="utf-8"))
            path = self.root / str(meta["file"])
            at = dt.datetime.fromisoformat(str(meta["fetchedAt"]))
            if path.parent != self.root or at.tzinfo is None or at > self.now + dt.timedelta(minutes=5):
                return None
            if hashlib.sha256(path.read_bytes()).hexdigest() != meta["sha256"]:
                return None
        except (OSError, ValueError, KeyError, TypeError):
            return None
        return path, meta, at

    def _keep(self, name: str, suffix: str, url: str, body: bytes) -> Path:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = self.root / f"{name}{suffix}"
        meta = {
            "file": path.name,
            "url": url,
            "fetchedAt": self.now.isoformat(),
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        for target, data in ((path, body), (self.root / f"{name}.json.meta", json.dumps(meta).encode())):
            fd, tmp = tempfile.mkstemp(dir=self.root)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            Path(tmp).replace(target)
        return path

    def _get(self, url: str) -> bytes | None:
        """The body, or None when there is no such file."""
        with self.http.stream("GET", url, follow_redirects=True) as r:
            if r.status_code == 404:
                return None
            if r.status_code != 200:
                raise LiveError(f"{url}: HTTP {r.status_code}")
            body = bytearray()
            for chunk in r.iter_bytes():
                body += chunk
                if len(body) > MAX_BYTES:
                    raise LiveError(f"{url}: larger than {MAX_BYTES} bytes")
            return bytes(body)

    def _feed(self, name: str, suffix: str, urls: list[str], check: Any, fresh: bool, lasting: bool = False) -> Feed:
        """The first of ``urls`` that is there. ``lasting``: the file never changes again once it is out."""
        kept = self._kept(name)
        if kept and lasting and kept[1].get("url") not in urls:
            kept = None  # another day's
        if kept and not fresh and (lasting or self.now - kept[2] < MAX_AGE):
            return Feed(name, kept[0], str(kept[1]["url"]), kept[2], True)
        problem = "it is not there yet"
        for url in urls:
            try:
                body = self._get(url)
                if body is None:
                    continue
                check(body)
                return Feed(name, self._keep(name, suffix, url, body), url, self.now, False)
            except (httpx.HTTPError, LiveError, ValueError, zipfile.BadZipFile) as exc:
                problem = " ".join(str(exc).split())[:200] or type(exc).__name__
                break
        if kept:
            return Feed(name, kept[0], str(kept[1]["url"]), kept[2], True, problem)
        raise LiveError(f"{name} could not be fetched ({problem}), and none is kept")

    # -- the lists --------------------------------------------------------------------------------------------------

    def exploited(self, fresh: bool = False) -> Feed:
        def check(body: bytes) -> None:
            from kube_noob.vuln.kev import parse

            if not parse(body).entries:
                raise ValueError("CISA's catalogue is empty")

        return self._feed("exploited", ".json", [KEV_URL], check, fresh)

    def changed(self, fresh: bool = False) -> list[Feed]:
        """What the CVE List changed yesterday and today. Just after midnight today's archive is not out: that is the
        one case in which only yesterday's is given."""

        def check(body: bytes) -> None:
            with zipfile.ZipFile(io.BytesIO(body)) as z:
                if not z.namelist():
                    raise ValueError("the archive is empty")

        yesterday = (self.now - dt.timedelta(days=1)).strftime("%Y-%m-%d")
        today = self.now.strftime("%Y-%m-%d")
        # The whole day comes out after midnight. The archive of 23:00 lacks that day's last hour.
        whole = DAY_URL.format(day=yesterday)
        out = [self._feed("cve-yesterday", ".zip", [whole], check, fresh, lasting=True)]
        hours = [h for h in range(self.now.hour, self.now.hour - LOOK_BACK, -1) if h >= 0]
        urls = [CVE_URL.format(day=today, hour=f"{h:02d}") for h in hours]
        try:
            feed = self._feed("cve-today", ".zip", urls, check, fresh)
        except LiveError:
            if self.now.hour >= 2:
                raise
            return out
        if f"/{today}_" in feed.url or feed.problem:
            out.append(feed)
        return out
