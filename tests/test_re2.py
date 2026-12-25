"""Go's regular expressions without Go (G648): `kube_noob.re2` held to what Go itself said."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from kube_noob import re2

RECORD = json.loads((Path(__file__).parent / "data" / "go_regexp_answers.json").read_text(encoding="utf-8"))


def _here(pattern: str, text: str, limit: int) -> dict[str, Any] | None:
    try:
        re2.compiled(pattern)
    except re2.Re2Error:
        return {"err": True}
    except re2.Re2Unsupported:
        return None
    try:
        found = re2.find(pattern, text)
        return {"err": False, "m": re2.matches(pattern, text), "f": found or "", "found": found is not None,
                "all": re2.find_all(pattern, text, limit)}  # fmt: skip
    except re2.Re2Unsupported:
        return None


def test_every_recorded_case_is_answered_as_go_answered_it() -> None:
    same = refused = unsaid = 0
    for pattern, text, limit, go in RECORD["cases"]:
        mine = _here(pattern, text, limit)
        if mine is None:
            unsaid += 1
        elif go["err"]:
            assert mine["err"], f"Go refuses {pattern!r} and it was taken here"
            refused += 1
        else:
            assert not mine["err"], f"Go takes {pattern!r} and it was refused here"
            assert {k: mine[k] for k in ("m", "f", "found", "all")} == {k: go[k] for k in ("m", "f", "found", "all")}, (
                pattern,
                text,
                limit,
            )
            same += 1
    assert RECORD["go"].startswith("go version go1.")
    # A record that held nothing would pass every line above.
    assert same > 1000 and refused > 500 and unsaid < len(RECORD["cases"]) // 10


@pytest.mark.parametrize(
    ("pattern", "text", "matches"),
    [
        ("^a{,3}$", "aa", False),  # no lower bound: Go reads the braces as text
        ("^a{,3}$", "a{,3}", True),
        (r"\141", "a", True),  # an octal escape
        (r"\x{61}", "a", True),
        (r"\10", "\b", True),
        ("^(a+)+$", "a" * 60 + "!", False),
        ("^(a|aa)+$", "a" * 60 + "!", False),
        ("(?m)^ab$", "x\nab\n", True),
        ("ab$", "x\nab\n", False),  # the end of the text, not of a line
        (r"^\w+$", "\u00e9t\u00e9", False),  # word characters are those of ASCII
        (r"\s", "\v", False),  # no vertical tab in Go's \s
        ("[[:space:]]", "\v", True),
        ("(?i)straSSe", "STRASSE", True),
        ("(?P<n>a)(?P<n>a)", "aa", True),  # Go takes a name twice
        (r"\Qa.c\E", "abc", False),
        (r"\Qa.c\E", "a.c", True),
        ("[^a]", "\n", True),
        (".", "\n", False),
        ("(?s).", "\n", True),
        ("", "anything", True),
    ],
)
def test_what_go_reads_differently_from_python(pattern: str, text: str, matches: bool) -> None:
    assert re2.matches(pattern, text) is matches


@pytest.mark.parametrize(
    "pattern",
    [r"\N{DIGIT ONE}", r"\u0041", "(?a)a", "(a{2}){600}", "a{1001}", "a**", "a{2}{3}", "(?=a)", "(?<=a)", r"\1", r"\Z",
     r"\C", "(?x)a", "[z-a]", "[[:foo:]]", "(a", "a)", "*a", "a{3,2}", r"[\b]", "(?i-)", "\\"],
)  # fmt: skip
def test_what_go_refuses_is_refused(pattern: str) -> None:
    with pytest.raises(re2.Re2Error):
        re2.compiled(pattern)


def test_what_is_not_followed_is_said_and_never_guessed() -> None:
    with pytest.raises(re2.Re2Unsupported):
        re2.matches("(?si)k", "\u212a")  # the Kelvin sign is a k to Go where case is not looked at
    with pytest.raises(re2.Re2Unsupported):
        re2.compiled(r"\pL+")
    with pytest.raises(re2.Re2Unsupported):
        re2.compiled("(?i)\u00e9")
    with pytest.raises(re2.Re2Unsupported):
        re2.compiled("(a{1000}){1}" * 80)  # more instructions than are followed
    with pytest.raises(re2.Re2Unsupported):
        re2.matches("(?i)[^k]", "\u212a")
    assert re2.matches("(?i)k", "K") and re2.matches("(?i)[^0-9]", "\u212a")  # no letter in it, so nothing to fold


def test_matches_one_after_another_are_gos() -> None:
    assert re2.find_all("a*", "baac") == ["", "aa", ""]  # no empty match right behind another; Python has four
    assert re2.find_all("a+?", "baac") == ["a", "a"]
    assert re2.find_all("(?U)a+", "baac") == ["a", "a"]
    assert re2.find_all("a|ab", "abab") == ["a", "a"]  # the first way that matches, not the longest
    assert re2.find_all("x*", "ab", 2) == ["", ""]
    assert re2.find("b+", "abbbc") == "bbb" and re2.find("z", "abc") is None


def test_work_grows_with_the_text_and_is_counted() -> None:
    # Python's re would still be at these two when the sun goes out. Here the steps are counted, not the seconds.
    meter = re2.Meter(2_000_000)
    assert re2.matches("^(a+)+$", "a" * 5000 + "!", meter) is False
    assert re2.matches("(?s)^" + ".*a" * 16 + ".*b$", "a" * 3000, meter) is False
    assert meter.left > 0
    with pytest.raises(re2.Re2Unsupported, match="more work"):
        re2.matches("(x+x+)+y", "x" * 4000, re2.Meter(5_000))
    shared = re2.Meter(3_000)
    with pytest.raises(re2.Re2Unsupported):
        for _ in range(100):
            re2.matches("[a-c]+d", "abcabcabc" * 20, shared)


def test_a_glob_is_walked_the_way_kyverno_walks_it() -> None:
    def glob(pattern: str, text: str) -> bool:
        return re2.glob([-2 if c == "*" else -1 if c == "?" else ord(c) for c in pattern], text, re2.Meter())

    assert glob("*", "") and glob("a*c", "abc") and glob("a*c", "ac") and not glob("a*c", "ab")
    assert glob("?b*", "abc") and not glob("?", "") and not glob("?", "ab") and glob("*?", "a")
    assert glob("*a*b", "xxaxxb") and not glob("*a*b", "xxbxxa") and glob("a*a", "aa") and not glob("a*a", "a")
    assert glob("**a", "a") and not glob("ab", "abc") and glob("*.io/*", "x.io/y")
    # what the compiler writes for a wildcard is this shape, and it is walked as a glob, not as threads
    assert re2.compiled("(?s)^a.*b.c$").glob == [97, -2, 98, -1, 99]
    assert re2.compiled("^a.*b$").glob is None  # without (?s) a dot stops at a line break
