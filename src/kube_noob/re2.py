"""Go's regular expressions, read and matched as an API server does it, in time that grows with the text.

``matches``, ``find`` and ``findAll`` in CEL on an API server are Go's ``regexp``: the syntax of RE2 with the Perl
flags, the leftmost match that a backtracking reader would have found first, and no backtracking. Python's ``re``
reads another syntax (``a{,3}``, ``\\N{...}``, ``(?a)``, ``\\141`` all mean something else or nothing there) and can
spend longer than a day on forty characters. So this module is a reader of Go's syntax (``regexp/syntax``) and a
matcher that follows every thread at once (Pike's), with a count of the work it may spend.

What is said here is what Go says. A pattern Go refuses is :class:`Re2Error`. A pattern or a text this module does
not follow (a Unicode class, letters past ASCII under ``(?i)``, more work than the count allows) is
:class:`Re2Unsupported`, which callers hold to mean *cannot say*, never a match and never a miss.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Any

#: The most instructions one pattern may compile to. Go's own bound is far larger; past this it cannot be said here.
MAX_PROGRAM = 60_000
#: Groups inside groups. Go stops at 1000; past this it cannot be said here.
MAX_NEST = 60
#: The most steps one call may take when the caller gives no meter.
MAX_WORK = 10_000_000
_MAX_RUNE = 0x10FFFF
_REPEAT = 1000

_FOLD, _MULTI, _DOTALL, _LAZY = 1, 2, 4, 8
_CHAR, _SET, _ANY, _NOT_NL, _SPLIT, _JMP, _ASSERT, _MATCH = range(8)
_BOT, _EOT, _BOL, _EOL, _WORD, _NOT_WORD = range(6)

Node = tuple[Any, ...]
Ranges = tuple[tuple[int, int], ...]


class Re2Error(Exception):
    """Go refuses this pattern."""


class Re2Unsupported(Exception):
    """Go has an answer and this module does not follow it there."""


class Meter:
    """Steps that are left to spend. One meter may be shared by many calls."""

    def __init__(self, left: int = MAX_WORK) -> None:
        self.left = left

    def spend(self, steps: int) -> None:
        self.left -= steps
        if self.left < 0:
            raise Re2Unsupported("more work than is followed here")


def _r(*pairs: str) -> Ranges:
    return tuple(sorted((ord(p[0]), ord(p[-1])) for p in pairs))


_DIGIT, _WORDS = _r("09"), _r("09", "AZ", "az", "_")
_SPACE = ((9, 10), (12, 13), (32, 32))  # no vertical tab
_PERL = {"d": _DIGIT, "s": _SPACE, "w": _WORDS}
_POSIX = {
    "alnum": _r("09", "AZ", "az"), "alpha": _r("AZ", "az"), "ascii": ((0, 0x7F),), "blank": ((9, 9), (32, 32)),
    "cntrl": ((0, 0x1F), (0x7F, 0x7F)), "digit": _DIGIT, "graph": _r("!~"), "lower": _r("az"), "print": _r(" ~"),
    "punct": _r("!/", ":@", "[`", "{~"), "space": ((9, 13), (32, 32)), "upper": _r("AZ"), "word": _WORDS,
    "xdigit": _r("09", "AF", "af"),
}  # fmt: skip
_C_ESCAPES = {"a": 7, "f": 12, "n": 10, "r": 13, "t": 9, "v": 11}
_HEX = "0123456789abcdef"


def _merged(ranges: list[tuple[int, int]]) -> Ranges:
    out: list[tuple[int, int]] = []
    for lo, hi in sorted(ranges):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return tuple(out)


def _negated(ranges: Ranges) -> Ranges:
    out, at = [], 0
    for lo, hi in ranges:
        if lo > at:
            out.append((at, lo - 1))
        at = hi + 1
    if at <= _MAX_RUNE:
        out.append((at, _MAX_RUNE))
    return tuple(out)


def _folded(ranges: Ranges) -> Ranges:
    """The ranges and, for each ASCII letter in them, the letter of the other case."""
    more = list(ranges)
    for lo, hi in ranges:
        for a, z, shift in ((65, 90, 32), (97, 122, -32)):
            if lo <= z and hi >= a:
                more.append((max(lo, a) + shift, min(hi, z) + shift))
    return _merged(more)


class _Parser:
    """``regexp/syntax.Parse`` with the flags ``syntax.Perl``, as far as it is followed here."""

    def __init__(self, pattern: str) -> None:
        self.p = pattern
        self.i = 0
        self.flags = 0
        self.depth = 0
        self.folds = False

    def parse(self) -> Node:
        node = self.body()
        if self.i < len(self.p):
            raise Re2Error("unexpected )")
        return node

    def body(self) -> Node:
        p, repeated = self.p, False
        branches: list[Node] = []
        items: list[Node] = []
        while self.i < len(p):
            c, repeat_now = p[self.i], False
            if c == "|":
                branches.append(("cat", tuple(items)))
                items = []
                self.i += 1
            elif c == ")":
                break
            elif c == "(":
                self.group(items)
            elif c in "*+?":
                self.i += 1
                self.repeat(items, 0 if c != "+" else 1, 1 if c == "?" else -1, repeated, False)
                repeat_now = True
            elif c == "{":
                counted = self.counted()
                if counted is None:
                    items.append(self.literal("{"))
                    self.i += 1
                else:
                    lo, hi, self.i = counted
                    if lo < 0 or lo > _REPEAT or hi > _REPEAT or 0 <= hi < lo:
                        raise Re2Error("invalid repeat count")
                    self.repeat(items, lo, hi, repeated, True)
                    repeat_now = True
            elif c == "[":
                items.append(self.klass())
            elif c == "^":
                items.append(("assert", _BOL if self.flags & _MULTI else _BOT))
                self.i += 1
            elif c == "$":
                items.append(("assert", _EOL if self.flags & _MULTI else _EOT))
                self.i += 1
            elif c == ".":
                items.append(("any",) if self.flags & _DOTALL else ("notnl",))
                self.i += 1
            elif c == "\\":
                self.escape(items)
            else:
                items.append(self.literal(c))
                self.i += 1
            repeated = repeat_now
        branches.append(("cat", tuple(items)))
        return branches[0] if len(branches) == 1 else ("alt", tuple(branches))

    def repeat(self, items: list[Node], lo: int, hi: int, repeated: bool, counted: bool) -> None:
        greedy = True
        if self.p.startswith("?", self.i):
            greedy = False
            self.i += 1
        if self.flags & _LAZY:
            greedy = not greedy
        if repeated:
            raise Re2Error("invalid nested repetition operator")
        if not items:
            raise Re2Error("missing argument to repetition operator")
        node = ("rep", items[-1], lo, hi, greedy, counted)
        if counted and (lo >= 2 or hi >= 2) and not _repeat_fits(node, _REPEAT):
            raise Re2Error("invalid repeat count")
        items[-1] = node

    def number(self, at: int) -> tuple[int, int] | None:
        p = self.p
        if at >= len(p) or not "0" <= p[at] <= "9":
            return None
        if p[at] == "0" and at + 1 < len(p) and "0" <= p[at + 1] <= "9":
            return None  # no leading zeros
        end = at
        while end < len(p) and "0" <= p[end] <= "9":
            end += 1
        return (int(p[at:end]) if end - at <= 8 else -1), end

    def counted(self) -> tuple[int, int, int] | None:
        """``{n}``, ``{n,}`` or ``{n,m}`` at ``self.i``; None where the brace is only a brace."""
        p = self.p
        first = self.number(self.i + 1)
        if first is None:
            return None
        lo, at = first
        if at >= len(p):
            return None
        hi = lo
        if p[at] == ",":
            at += 1
            if at >= len(p):
                return None
            if p[at] == "}":
                hi = -1
            else:
                second = self.number(at)
                if second is None:
                    return None
                hi, at = second
                if hi < 0:
                    lo = -1
        if at >= len(p) or p[at] != "}":
            return None
        return lo, hi, at + 1

    def group(self, items: list[Node]) -> None:
        p, saved = self.p, self.flags
        if p.startswith("(?", self.i):
            named = 4 if p.startswith("(?P<", self.i) else 3 if p.startswith("(?<", self.i) else 0
            if named and len(p) > self.i + named:
                end = p.find(">", self.i + named)
                name = p[self.i + named : end] if end >= 0 else ""
                if not name or any(c != "_" and not (c.isascii() and c.isalnum()) for c in name):
                    raise Re2Error("invalid named capture")
                self.i = end + 1
            elif not self.group_flags():
                return
        else:
            self.i += 1
        self.depth += 1
        if self.depth > MAX_NEST:
            raise Re2Unsupported("groups nested deeper than is followed here")
        inner = self.body()
        if not p.startswith(")", self.i):
            raise Re2Error("missing closing )")
        self.i += 1
        self.depth -= 1
        self.flags = saved
        items.append(("group", inner))

    def group_flags(self) -> bool:
        """``(?flags)`` or ``(?flags:``. True where a group was opened."""
        p, at, flags, sign, saw = self.p, self.i + 2, self.flags, 1, False
        bits = {"i": _FOLD, "m": _MULTI, "s": _DOTALL, "U": _LAZY}
        while at < len(p):
            c = p[at]
            at += 1
            if c in bits:
                flags = flags | bits[c] if sign > 0 else flags & ~bits[c]
                saw = True
            elif c == "-" and sign > 0:
                sign, saw = -1, False
            elif c in ":)" and (sign > 0 or saw):
                self.flags, self.i = flags, at
                return c == ":"
            else:
                break
        raise Re2Error("invalid or unsupported Perl syntax")

    def literal(self, c: str) -> Node:
        if self.flags & _FOLD:
            if not c.isascii():
                raise Re2Unsupported("a letter past ASCII where the case of letters is not looked at")
            if c.isalpha():
                self.folds = True
                return ("set", _merged([(ord(c.lower()),) * 2, (ord(c.upper()),) * 2]))
        return ("lit", ord(c))

    def escape(self, items: list[Node]) -> None:
        p, i = self.p, self.i
        if i + 1 >= len(p):
            raise Re2Error("trailing backslash at end of expression")
        c = p[i + 1]
        asserts = {"A": _BOT, "z": _EOT, "b": _WORD, "B": _NOT_WORD}
        if c in asserts:
            items.append(("assert", asserts[c]))
            self.i += 2
        elif c == "C":
            raise Re2Error("invalid escape sequence")
        elif c == "Q":
            end = p.find("\\E", i + 2)
            items.extend(self.literal(x) for x in (p[i + 2 : end] if end >= 0 else p[i + 2 :]))
            self.i = end + 2 if end >= 0 else len(p)
        elif c in "pP":
            raise Re2Unsupported("a class of Unicode")
        elif c.lower() in _PERL:
            items.append(("set", self.named(_PERL[c.lower()], c.isupper())))
            self.i += 2
        else:
            rune, self.i = self.escaped(i)
            items.append(self.literal(chr(rune)))

    def escaped(self, i: int) -> tuple[int, int]:
        """The character an escape at ``i`` stands for, and where the pattern goes on."""
        p = self.p
        c, t = p[i + 1], i + 2
        bad = Re2Error("invalid escape sequence")
        if "0" <= c <= "7":
            if c != "0" and not (t < len(p) and "0" <= p[t] <= "7"):
                raise bad  # one digit would be a back-reference
            rune = int(c)
            for _ in range(2):
                if t < len(p) and "0" <= p[t] <= "7":
                    rune, t = rune * 8 + int(p[t]), t + 1
            return rune, t
        if c == "x":
            if p.startswith("{", t):
                end = p.find("}", t)
                digits = p[t + 1 : end].lower() if end >= 0 else ""
                if not digits or any(d not in _HEX for d in digits) or int(digits, 16) > _MAX_RUNE:
                    raise bad
                return int(digits, 16), end + 1
            digits = p[t : t + 2].lower()
            if len(digits) != 2 or any(d not in _HEX for d in digits):
                raise bad
            return int(digits, 16), t + 2
        if c in _C_ESCAPES:
            return _C_ESCAPES[c], t
        if c.isascii() and not c.isalnum():
            return ord(c), t
        raise bad

    def fold(self, ranges: Ranges) -> Ranges:
        """The ranges where the case of letters is not looked at; it is noted when a letter is among them."""
        if any(lo <= z and hi >= a for lo, hi in ranges for a, z in ((65, 90), (97, 122))):
            self.folds = True
        return _folded(ranges)

    def named(self, ranges: Ranges, negated: bool) -> Ranges:
        if self.flags & _FOLD:
            ranges = self.fold(ranges)
        return _negated(ranges) if negated else ranges

    def klass(self) -> Node:
        p, i = self.p, self.i + 1
        negated = p.startswith("^", i)
        if negated:
            i += 1
        ranges: list[tuple[int, int]] = []
        first = True
        while first or i >= len(p) or p[i] != "]":
            if i >= len(p):
                raise Re2Error("missing closing ]")
            first = False
            if p.startswith("[:", i) and len(p) > i + 2:
                end = p.find(":]", i + 1)
                if end >= 0:
                    name = p[i + 2 : end]
                    if name.removeprefix("^") not in _POSIX:
                        raise Re2Error("invalid character class range")
                    ranges.extend(self.named(_POSIX[name.removeprefix("^")], name.startswith("^")))
                    i = end + 2
                    continue
            if p[i] == "\\" and i + 1 < len(p):
                if p[i + 1] in "pP":
                    raise Re2Unsupported("a class of Unicode")
                if p[i + 1].lower() in _PERL:
                    ranges.extend(self.named(_PERL[p[i + 1].lower()], p[i + 1].isupper()))
                    i += 2
                    continue
            lo, i = self.class_char(i)
            hi = lo
            if i + 1 < len(p) and p[i] == "-" and p[i + 1] != "]":
                hi, i = self.class_char(i + 1)
                if hi < lo:
                    raise Re2Error("invalid character class range")
            if self.flags & _FOLD:
                if hi > 0x7F:
                    raise Re2Unsupported("a letter past ASCII where the case of letters is not looked at")
                ranges.extend(self.fold(((lo, hi),)))
            else:
                ranges.append((lo, hi))
        self.i = i + 1
        whole = _merged(ranges)
        return ("set", _negated(whole) if negated else whole)

    def class_char(self, i: int) -> tuple[int, int]:
        if i >= len(self.p):
            raise Re2Error("missing closing ]")
        if self.p[i] == "\\":
            if i + 1 >= len(self.p):
                raise Re2Error("trailing backslash at end of expression")
            return self.escaped(i)
        return ord(self.p[i]), i + 1


def _repeat_fits(node: Node, most: int) -> bool:
    """Go's ``repeatIsValid``: counted repeats inside one another may not multiply past a thousand."""
    kind = node[0]
    if kind == "rep":
        if node[5]:
            if node[3] == 0:
                return True
            count = node[3] if node[3] > 0 else node[2]
            if count > most:
                return False
            if count > 0:
                most //= count
        return _repeat_fits(node[1], most)
    if kind == "group":
        return _repeat_fits(node[1], most)
    if kind in {"cat", "alt"}:
        return all(_repeat_fits(n, most) for n in node[1])
    return True


def _nullable(node: Node) -> bool:
    kind = node[0]
    if kind in {"lit", "set", "any", "notnl"}:
        return False
    if kind == "assert":
        return True
    if kind == "cat":
        return all(_nullable(n) for n in node[1])
    if kind == "alt":
        return any(_nullable(n) for n in node[1])
    if kind == "rep":
        return node[2] == 0 or _nullable(node[1])
    return _nullable(node[1])


class _Set:
    __slots__ = ("high", "low")

    def __init__(self, ranges: Ranges) -> None:
        self.low = bytes(1 if any(lo <= c <= hi for lo, hi in ranges) else 0 for c in range(128))
        self.high = tuple((lo, hi) for lo, hi in ranges if hi >= 128)

    def has(self, c: int) -> bool:
        if c < 128:
            return self.low[c] == 1
        return any(lo <= c <= hi for lo, hi in self.high)


class Program:
    """A pattern as instructions, with the shorter ways to an answer where its shape allows one."""

    def __init__(self, pattern: str) -> None:
        parser = _Parser(pattern)
        tree = parser.parse()
        self.folds = parser.folds
        self.op: list[int] = []
        self.a: list[int] = []
        self.b: list[int] = []
        self.sets: list[_Set] = []
        self._known: dict[Ranges, int] = {}
        self._emit(tree)
        self._add(_MATCH)
        self.glob = _as_glob(tree) if not parser.folds else None

    def _add(self, op: int, a: int = 0, b: int = 0) -> int:
        if len(self.op) >= MAX_PROGRAM:
            raise Re2Unsupported("a pattern that is larger than is followed here")
        self.op.append(op)
        self.a.append(a)
        self.b.append(b)
        return len(self.op) - 1

    def _split(self, greedy: bool) -> int:
        """A fork whose way on is the next instruction; the other way is set by :meth:`_out`."""
        at = self._add(_SPLIT)
        self.a[at] = at + 1
        if not greedy:
            self.b[at] = at + 1
        return at

    def _out(self, at: int, greedy: bool) -> None:
        if greedy:
            self.b[at] = len(self.op)
        else:
            self.a[at] = len(self.op)

    def _emit(self, node: Node) -> None:
        kind = node[0]
        if kind == "lit":
            self._add(_CHAR, node[1])
        elif kind == "set":
            if node[1] not in self._known:
                self._known[node[1]] = len(self.sets)
                self.sets.append(_Set(node[1]))
            self._add(_SET, self._known[node[1]])
        elif kind == "any":
            self._add(_ANY)
        elif kind == "notnl":
            self._add(_NOT_NL)
        elif kind == "assert":
            self._add(_ASSERT, node[1])
        elif kind == "group":
            self._emit(node[1])
        elif kind == "cat":
            for n in node[1]:
                self._emit(n)
        elif kind == "alt":
            jumps = []
            for n in node[1][:-1]:
                fork = self._split(True)
                self._emit(n)
                jumps.append(self._add(_JMP))
                self._out(fork, True)
            self._emit(node[1][-1])
            for j in jumps:
                self.a[j] = len(self.op)
        else:
            self._repeat(node[1], node[2], node[3], node[4])

    def _plus(self, sub: Node, greedy: bool) -> None:
        start = len(self.op)
        self._emit(sub)
        at = self._add(_SPLIT)
        self.a[at], self.b[at] = (start, at + 1) if greedy else (at + 1, start)

    def _repeat(self, sub: Node, lo: int, hi: int, greedy: bool) -> None:
        if hi == -1 and lo == 0:
            if _nullable(sub):  # (x+)? is how Go keeps the order of an empty turn right
                fork = self._split(greedy)
                self._plus(sub, greedy)
                self._out(fork, greedy)
            else:
                fork = self._split(greedy)
                self._emit(sub)
                self._add(_JMP, fork)
                self._out(fork, greedy)
        elif hi == -1:
            for _ in range(lo - 1):
                self._emit(sub)
            self._plus(sub, greedy)
        else:
            for _ in range(lo):
                self._emit(sub)
            forks = []
            for _ in range(hi - lo):
                forks.append(self._split(greedy))
                self._emit(sub)
            for fork in forks:
                self._out(fork, greedy)


def _as_glob(tree: Node) -> list[int] | None:
    """``^`` literals, ``.`` and ``.*`` with ``(?s)``, ``$``: the pattern as a glob (-1 one character, -2 any run)."""
    items = tree[1] if tree[0] == "cat" else None
    if not items or len(items) < 2 or items[0] != ("assert", _BOT) or items[-1] != ("assert", _EOT):
        return None
    out: list[int] = []
    for n in items[1:-1]:
        if n[0] == "lit":
            out.append(n[1])
        elif n == ("any",):
            out.append(-1)
        elif n[0] == "rep" and n[1] == ("any",) and n[2:5] == (0, -1, True):
            out.append(-2)
        else:
            return None
    return out


def glob(pattern: list[int], text: str, meter: Meter) -> bool:
    """A glob with one-character and any-run wildcards, the way Kyverno and every shell walk it: no way back but one."""
    if -1 not in pattern:
        parts: list[str] = []
        piece: list[str] = []
        for c in pattern:
            if c == -2:
                parts.append("".join(piece))
                piece = []
            else:
                piece.append(chr(c))
        parts.append("".join(piece))
        meter.spend(len(text) // 8 + len(pattern))
        if len(parts) == 1:
            return text == parts[0]
        head, tail = parts[0], parts[-1]
        if len(text) < len(head) + len(tail) or not text.startswith(head) or not text.endswith(tail):
            return False
        at, end = len(head), len(text) - len(tail)
        for part in parts[1:-1]:
            found = text.find(part, at, end)
            if found < 0:
                return False
            at = found + len(part)
        return True
    s, p, star, resume, steps = 0, 0, -1, 0, 0
    n, m = len(text), len(pattern)
    while s < n:
        steps += 1
        if steps & 0xFFFF == 0:
            meter.spend(0x10000)
        if p < m and pattern[p] == -2:
            star, resume = p, s
            p += 1
        elif p < m and (pattern[p] == -1 or pattern[p] == ord(text[s])):
            s += 1
            p += 1
        elif star != -1:
            p = star + 1
            resume += 1
            s = resume
        else:
            return False
    meter.spend(steps & 0xFFFF)
    return all(c == -2 for c in pattern[p:])


def _is_word(text: str, at: int) -> bool:
    if not 0 <= at < len(text):
        return False
    c = text[at]
    return c.isascii() and (c.isalnum() or c == "_")


def _first(prog: Program, text: str, pos: int, any_end: bool, meter: Meter) -> tuple[int, int] | None:
    """The leftmost match at or after ``pos``, the one a backtracking reader would come to first."""
    op, a, b, sets = prog.op, prog.a, prog.b, prog.sets
    n = len(text)
    mark = [-1] * len(op)

    def add(threads: list[tuple[int, int]], pc: int, start: int, at: int) -> int:
        stack, taken = [pc], 0
        while stack:
            pc = stack.pop()
            if mark[pc] == at:
                continue
            mark[pc] = at
            taken += 1
            o = op[pc]
            if o == _JMP:
                stack.append(a[pc])
            elif o == _SPLIT:
                stack.append(b[pc])
                stack.append(a[pc])
            elif o == _ASSERT:
                kind = a[pc]
                if kind == _BOT:
                    holds = at == 0
                elif kind == _EOT:
                    holds = at == n
                elif kind == _BOL:
                    holds = at == 0 or text[at - 1] == "\n"
                elif kind == _EOL:
                    holds = at == n or text[at] == "\n"
                else:
                    holds = (_is_word(text, at - 1) != _is_word(text, at)) == (kind == _WORD)
                if holds:
                    stack.append(pc + 1)
            else:
                threads.append((pc, start))
        return taken

    anchored = op[0] == _ASSERT and a[0] == _BOT
    found: tuple[int, int] | None = None
    now: list[tuple[int, int]] = []
    at = pos
    steps = len(op) // 16
    while at <= n:
        if found is None:
            if not now:
                if anchored and at > 0:
                    break
                if op[0] == _CHAR:  # nothing is under way: go to where the pattern's first character stands
                    at = text.find(chr(a[0]), at)
                    if at < 0:
                        break
            steps += add(now, 0, at, at)
        if not now:
            if found is not None:
                break
            steps += 1
            at += 1
            continue
        c = ord(text[at]) if at < n else -1
        nxt_threads: list[tuple[int, int]] = []
        for pc, start in now:
            steps += 1
            o = op[pc]
            if o == _CHAR:
                if c == a[pc]:
                    steps += add(nxt_threads, pc + 1, start, at + 1)
            elif o == _SET:
                if c >= 0 and sets[a[pc]].has(c):
                    steps += add(nxt_threads, pc + 1, start, at + 1)
            elif o == _ANY:
                if c >= 0:
                    steps += add(nxt_threads, pc + 1, start, at + 1)
            elif o == _NOT_NL:
                if c >= 0 and c != 10:
                    steps += add(nxt_threads, pc + 1, start, at + 1)
            else:
                found = (start, at)
                if any_end:
                    meter.spend(steps)
                    return found
                break  # the threads after this one came later in the order; they lose
        if steps > 50_000:
            meter.spend(steps)
            steps = 0
        now = nxt_threads
        at += 1
    meter.spend(steps)
    return found


@lru_cache(maxsize=512)
def _program(pattern: str) -> Program:
    return Program(pattern)


def compiled(pattern: str) -> Program:
    """The pattern read as Go reads it: :class:`Re2Error` where Go refuses it."""
    if len(pattern) > 100_000:
        raise Re2Unsupported("a pattern that is longer than is followed here")
    return _program(pattern)


def _ready(pattern: str, text: str) -> Program:
    prog = compiled(pattern)
    if prog.folds and not text.isascii():
        raise Re2Unsupported("text past ASCII where the case of letters is not looked at")
    return prog


def matches(pattern: str, text: str, meter: Meter | None = None) -> bool:
    """Whether the pattern is found anywhere in the text (Go's ``MatchString``)."""
    meter = meter or Meter()
    prog = _ready(pattern, text)
    if prog.glob is not None:
        return glob(prog.glob, text, meter)
    return _first(prog, text, 0, True, meter) is not None


def find(pattern: str, text: str, meter: Meter | None = None) -> str | None:
    """The leftmost match (Go's ``FindString``), or None."""
    span = _first(_ready(pattern, text), text, 0, False, meter or Meter())
    return None if span is None else text[span[0] : span[1]]


def find_all(pattern: str, text: str, limit: int = -1, meter: Meter | None = None) -> list[str]:
    """Each match after the one before it (Go's ``FindAllString``): no empty match right behind another match."""
    meter = meter or Meter()
    prog = _ready(pattern, text)
    out: list[str] = []
    pos, last_end, end = 0, -1, len(text)
    while pos <= end and (limit < 0 or len(out) < limit):
        span = _first(prog, text, pos, False, meter)
        if span is None:
            break
        accept = True
        if span[1] == pos:
            accept = span[0] != last_end
            pos += 1
        else:
            pos = span[1]
        last_end = span[1]
        if accept:
            out.append(text[span[0] : span[1]])
    return out
