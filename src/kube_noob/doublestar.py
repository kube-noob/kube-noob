"""Paths held to a pattern with ``**``, as the Go library ``doublestar`` holds them (G729).

StackRox's ``File Path`` is such a pattern. ``*`` and ``?`` stay within one part of the path, ``**`` between two
slashes stands for any number of parts, ``[a-z]`` and ``{a,b}`` are as in a shell. Written from the library's
documentation and held to recorded answers of the library itself (``tests/data/rhacs/doublestar.json``).
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache

#: A class of characters: whether it is turned round, and its ranges.
_Class = tuple[bool, tuple[tuple[str, str], ...]]
#: ``"/"`` or another character itself, ``("*",)``, ``("?",)``, ``("**",)`` with its slash, or a class.
_Token = str | tuple[str] | _Class

_STAR: tuple[str] = ("*",)
_ONE: tuple[str] = ("?",)
_MANY: tuple[str] = ("**/",)
_REST: tuple[str] = ("**",)

MAX_PATTERNS = 512
MAX_LENGTH = 4096


class BadPattern(ValueError):
    """The library refuses the pattern."""


class TooMany(ValueError):
    """More alternatives than are followed here."""


def _closing(text: str, at: int) -> int:
    """Where the brace that opens just before ``at`` closes, or -1."""
    depth = 1
    while at < len(text):
        c = text[at]
        if c == "\\":
            at += 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if not depth:
                return at
        at += 1
    return -1


def _opening(text: str) -> int:
    """The first brace that opens alternatives: one in a class of characters is a brace."""
    at = 0
    while at < len(text):
        c = text[at]
        if c == "\\":
            at += 2
            continue
        if c == "{":
            return at
        if c == "[":
            at = _class_end(text, at)
            continue
        at += 1
    return -1


def _alternatives(text: str) -> list[tuple[str, tuple[int, ...]]]:
    """The text with each choice of its braces taken, and where the braces were."""
    done: list[tuple[str, tuple[int, ...]]] = []
    waiting: list[tuple[str, tuple[int, ...]]] = [(text, ())]
    while waiting:
        now, braces = waiting.pop()
        at = _opening(now)
        if at < 0:
            done.append((now, braces))
            if len(done) > MAX_PATTERNS:
                raise TooMany(f"more than {MAX_PATTERNS} alternatives")
            continue
        end = _closing(now, at + 1)
        if end < 0:
            raise BadPattern("a brace that is not closed")
        parts, depth, start, i = [], 0, at + 1, at + 1
        while i < end:
            c = now[i]
            if c == "\\":
                i += 1
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            elif c == "," and not depth:
                parts.append(now[start:i])
                start = i + 1
            i += 1
        parts.append(now[start:end])
        waiting += [(now[:at] + p + now[end + 1 :], (*braces, at)) for p in parts]
        if len(waiting) > MAX_PATTERNS:
            raise TooMany(f"more than {MAX_PATTERNS} alternatives")
    return done


def _class_end(text: str, at: int) -> int:
    """Just past the class of characters that opens at ``at``."""
    return _class(text, at)[1]


def _class(text: str, at: int) -> tuple[_Class, int]:
    i = at + 1
    if i >= len(text):
        raise BadPattern("a class of characters that is not closed")
    turned = text[i] in "!^"
    i += turned
    ranges: list[tuple[str, str]] = []
    if i < len(text) and text[i] == "]":
        ranges.append(("]", "]"))
        i += 1
    last = ""
    while True:
        if i >= len(text):
            raise BadPattern("a class of characters that is not closed")
        c = text[i]
        if c == "]":
            return (turned, tuple(ranges)), i + 1
        i += 1
        if last and c == "-" and i < len(text) and text[i] != "]":
            if text[i] == "\\":
                i += 1
                if i >= len(text):
                    raise BadPattern("nothing after a backslash")
            ranges.append((last, text[i]))
            i += 1
            last = ""
            continue
        if c == "\\":
            if i >= len(text):
                raise BadPattern("nothing after a backslash")
            c = text[i]
            i += 1
        ranges.append((c, c))
        last = c


def expanded(pattern: str) -> list[str]:
    """The pattern with each choice of its braces taken."""
    return list(dict.fromkeys(text for text, _ in _alternatives(pattern)))


#: What may be left of a pattern when the path is at its end. The library looks at the letters and not at their meaning.
_EMPTY = frozenset({"*", "**", "/**", "**/", "/**/"})


@dataclass(frozen=True)
class _Pattern:
    tokens: tuple[_Token, ...]
    #: Whether nothing is needed for what is left of the pattern, by the token that it begins with
    empty: frozenset[int]
    #: How many of the tokens begin before the last of the braces: the library looks at a rest of the pattern before
    #: it takes such a brace apart, or after, by the way it came there.
    braced: int


def _read(text: str, braces: tuple[int, ...]) -> _Pattern:
    """A star before a brace is told from two stars before the brace is taken apart."""
    out: list[_Token] = []
    empty = []
    last = max(braces, default=-1)
    braced = i = 0
    while i < len(text):
        braced += i < last
        if text[i:] in _EMPTY:
            empty.append(len(out))
        c = text[i]
        if c == "*":
            first = i == 0 or text[i - 1] == "/"
            i += 1
            if i < len(text) and text[i] == "*" and i not in braces:
                i += 1
                first = first and i not in braces
                if first and i >= len(text):
                    out.append(_REST)
                    continue
                if first and text[i] == "/":
                    out.append(_MANY)
                    i += 1
                    continue
            out.append(_STAR)
        elif c == "?":
            out.append(_ONE)
            i += 1
        elif c == "[":
            made, i = _class(text, i)
            out.append(made)
        elif c == "\\":
            if i + 1 >= len(text):
                raise BadPattern("nothing after a backslash")
            out.append(text[i + 1])
            i += 2
        elif c == "}":
            raise BadPattern("a brace that closes nothing")
        else:
            out.append(c)
            i += 1
    return _Pattern(tuple(out), frozenset(empty), braced)


@lru_cache(maxsize=1024)
def compiled(pattern: str) -> tuple[_Pattern, ...]:
    """The pattern, read once. :class:`BadPattern` where the library refuses it."""
    if len(pattern) > MAX_LENGTH:
        raise TooMany("a pattern of more letters than are followed here")
    return tuple(dict.fromkeys(_read(text, braces) for text, braces in _alternatives(pattern)))


def _one(token: _Token, c: str) -> bool:
    if isinstance(token, str):
        return token == c
    if token == _ONE:
        return c != "/"
    turned, ranges = token  # type: ignore[misc]
    return any(lo <= c <= hi for lo, hi in ranges) != turned


def _matches(p: _Pattern, name: str) -> bool | None:
    """Every place of the pattern that the path so far can have led to, one letter at a time. None where the library
    says one or the other by the way it came to the end."""
    tokens, size = p.tokens, len(p.tokens)
    places: set[int] = {0}
    #: Stars that stand for some letters already, and can for more
    within: set[int] = set()
    for i, c in enumerate(name):
        start = i == 0 or name[i - 1] == "/"
        now: set[int] = set()
        waiting, seen = list(places), set(places)
        while waiting:
            at = waiting.pop()
            if at >= size:
                continue
            token = tokens[at]
            if token == _REST:
                return True
            if token == _STAR or (token == _MANY and start):
                within.add(at)
                if at + 1 not in seen:  # It stands for nothing as well
                    seen.add(at + 1)
                    waiting.append(at + 1)
            elif token != _MANY and _one(token, c):
                now.add(at + 1)
        if c == "/":
            now |= {at + 1 for at in within if tokens[at] == _MANY}
            within = {at for at in within if tokens[at] == _MANY}
        else:
            now |= {at + 1 for at in within if tokens[at] == _STAR}
        places = now
        if not places and not within:
            return False
    if size in places:
        return True
    left = places & p.empty
    if any(at >= p.braced for at in left):
        return True
    return None if left else False


def _loose(p: _Pattern) -> bool:
    """Whether the library can miss a way: it goes back to its last star alone."""
    if p.tokens[-1:] == (_MANY,) or (p.tokens[-1:] == ("/",) and {_STAR, _MANY} & set(p.tokens)):
        return True
    turned = [x for x in p.tokens if isinstance(x, tuple) and len(x) == 2]
    return any(_one(x, "/") for x in turned) and bool({_STAR, _MANY} & set(p.tokens))


@lru_cache(maxsize=65536)
def match(pattern: str, name: str) -> bool:
    held = compiled(pattern)
    said = [_matches(p, name) for p in held]
    if True in said:
        if any(yes and _loose(p) for p, yes in zip(held, said, strict=True)):
            raise TooMany("stars beside a class such as [!a] or before a last slash: the library does not try each way")
        return True
    if None in said:
        raise TooMany("braces at the end of a pattern and a path that ends before them")
    return False
