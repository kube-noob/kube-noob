"""The lists that `vuln early --live` fetches (G720): what is kept, for how long, and that an old one is told."""

from __future__ import annotations

import datetime as dt
import io
import json
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest

from kube_noob.config import Settings
from kube_noob.errors import DomainNotAllowedError
from kube_noob.sources import live
from kube_noob.vuln import early
from kube_noob.vuln.kev import parse

NOON = dt.datetime(2027, 1, 1, 12, 20, tzinfo=dt.UTC)
KEV = json.dumps(
    {
        "catalogVersion": "1",
        "count": 1,
        "vulnerabilities": [{"cveID": "CVE-2026-0001", "dateAdded": "2026-12-31", "dueDate": "2027-01-21"}],
    }
)


def archive(name: str = "CVE-2026-0001.json") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(name, "{}")
    return out.getvalue()


class Web:
    """GitHub, as far as this asks it."""

    def __init__(self, **files: bytes) -> None:
        self.asked: list[str] = []
        self.down = False
        self.files = files

    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        self.asked.append(url)
        if self.down:
            raise httpx.ConnectError("no route", request=request)
        for part, body in self.files.items():
            if part in url:
                return httpx.Response(200, content=body)
        return httpx.Response(404)


def lists(web: Web, root: Path, now: dt.datetime = NOON) -> live.Live:
    return live.Live(httpx.Client(transport=httpx.MockTransport(web)), root, now)


def github() -> Web:
    return Web(
        **{"known_exploited": KEV.encode(), "end_of_day.zip": archive(), "2027-01-01_delta_CVEs_at_1100Z": archive()}
    )


def test_it_takes_the_newest_archive_that_is_out_and_all_of_yesterday(tmp_path: Path) -> None:
    web = github()
    got = lists(web, tmp_path).changed()
    assert [f.name for f in got] == ["cve-yesterday", "cve-today"]
    assert "2026-12-31_delta_CVEs_at_end_of_day" in got[0].url and "at_1100Z" in got[1].url
    assert any("at_1200Z" in u for u in web.asked), "the one of this hour was not out yet"


def test_a_list_is_kept_for_an_hour_and_fresh_skips_it(tmp_path: Path) -> None:
    web = github()
    assert not lists(web, tmp_path).exploited().from_cache
    assert lists(web, tmp_path, NOON + dt.timedelta(minutes=59)).exploited().from_cache and len(web.asked) == 1
    assert not lists(web, tmp_path, NOON + dt.timedelta(minutes=59)).exploited(fresh=True).from_cache
    assert not lists(web, tmp_path, NOON + dt.timedelta(hours=3)).exploited().from_cache


def test_when_it_cannot_be_fetched_the_old_one_is_used_and_told(tmp_path: Path) -> None:
    web = github()
    lists(web, tmp_path).exploited()
    web.down = True
    now = NOON + dt.timedelta(hours=5)
    got = lists(web, tmp_path, now).exploited()
    assert got.from_cache and "no route" in got.problem and got.told(now)["ageMinutes"] == 300
    with pytest.raises(live.LiveError, match="none is kept"):
        lists(web, tmp_path / "other", now).exploited()


def test_a_kept_file_that_was_changed_is_not_used(tmp_path: Path) -> None:
    web = github()
    kept = lists(web, tmp_path).exploited().path
    kept.write_text('{"vulnerabilities": []}')
    assert not lists(web, tmp_path).exploited().from_cache


def test_what_is_no_catalogue_is_not_kept(tmp_path: Path) -> None:
    for body in (b"<html>sign in</html>", b"{}", b'{"vulnerabilities": []}'):
        with pytest.raises(live.LiveError):
            lists(Web(known_exploited=body), tmp_path).exploited()
    with pytest.raises(live.LiveError):
        lists(Web(**{"end_of_day.zip": b"no zip"}), tmp_path).changed()


def test_at_midnight_only_yesterday_is_there_and_that_is_said(tmp_path: Path) -> None:
    night = dt.datetime(2027, 1, 1, 0, 5, tzinfo=dt.UTC)
    got = lists(Web(**{"end_of_day.zip": archive()}), tmp_path, night).changed()
    assert [f.name for f in got] == ["cve-yesterday"]
    told = result()
    early.hold_to_kev(told, parse(KEV), [f.told(night) for f in got])
    assert any("today's records are not out yet" in x for x in told["notDetermined"])
    with pytest.raises(live.LiveError):
        lists(Web(**{"end_of_day.zip": archive()}), tmp_path / "x", NOON).changed()


def result() -> dict[str, Any]:
    row = {"cve": "CVE-2026-0001", "answer": "affected", "exploited": False, "severity": "low"}
    other = {"cve": "CVE-2026-0002", "answer": "affected", "exploited": False, "severity": "critical"}
    return {"early": [other, row], "summary": {"exploited": 0}, "notDetermined": []}


def test_what_cisa_lists_comes_first_with_its_day(tmp_path: Path) -> None:
    told = result()
    early.hold_to_kev(told, parse(KEV), [{"name": "cve-today", "ageMinutes": 1}])
    assert told["early"][0]["cve"] == "CVE-2026-0001" and told["early"][0]["fixDue"] == "2027-01-21"
    assert told["summary"]["exploited"] == 1 and not told["notDetermined"]


def test_an_old_list_is_no_all_clear() -> None:
    told = {**result(), "early": []}
    early.hold_to_kev(told, parse(KEV), [{"name": "cve-today", "ageMinutes": 300, "problem": "no route"}])
    assert "300 minutes ago" in told["notDetermined"][0]
    told["summary"] |= {"affected": 0, "toCheck": 0, "records": 5}
    assert early.exit_code(told) == 5


def test_no_other_host_is_asked() -> None:
    with live.client(Settings.model_validate({})) as http:
        for url in ("https://example.com/x", "http://github.com/x"):
            with pytest.raises(DomainNotAllowedError):
                http.get(url)
