"""How much one `posture contain` run reads, and for how long (G524).

`posture contain` used to read under the parser's own cap of 1,000 objects, the one every command shares
(``yamlio.MAX_DOCUMENTS``). A whole-cluster export holds far more -- OpenShift's ClusterRoles alone are over a
thousand -- so a whole-cluster review was refused. It has its own budgets now, each independent and each a refusal:

- objects: ``DEFAULT_MAX_OBJECTS`` parsed objects (every item of every list counts), ``--max-objects`` up to
  ``MAX_OBJECTS_CEILING``, which is ``attack_paths.MAX_OBJECTS`` -- the inventory every reader is built on refuses
  more than that anyway, so a higher cap would only move the refusal;
- YAML nodes: the parser's alias-bomb budget, scaled with the object cap (``NODES_PER_OBJECT`` per object, the
  ratio the parser's own two caps have), so a cap of 20,000 objects is not refused by a node budget sized for
  1,000;
- bytes: ``DEFAULT_MAX_BYTES`` of manifest text, every file together, ``--max-bytes`` up to ``MAX_BYTES_CEILING``
  (G528). It was the command line's shared cap, ``limits.MAX_LOCAL_BYTES``, which no flag raised: 20,000 objects of
  the realistic mix are 23 MB, so that cap refused the input ``--max-objects 20000`` had just been told to read.
  Every other command keeps the shared cap;
- seconds: ``DEFAULT_TIME_BUDGET``, ``--time-budget`` up to ``TIME_BUDGET_CEILING``, checked between phases and once
  per object in the loops that grow with the input -- never a signal or a thread.

The defaults are measured, not guessed: ``scripts/bench_contain.py`` generates the bundles and ``docs/limits.md``
holds the table. Memory is measured there and not enforced: the only portable reading without a new dependency
is ``resource.getrusage``'s peak, which is the process's high-water mark for its whole life (in the MCP server an
earlier call's peak would refuse every later one), is not on Windows, and read after a phase it can only report an
allocation that already happened, never stop it. The object, node and byte budgets bound it instead.

Whatever runs out, the run exits 4 with one line naming the budget, the limit and what was observed, and nothing
else: no report, no SARIF, no OSCAL, no --fix file. An exhausted budget is never a verdict on the part that fitted.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from kube_noob import limits, yamlio
from kube_noob.errors import ConfigError

#: Parsed objects one run reads by default: the largest measured size of the realistic mix that took under 60 s and
#: 2 GB on the 2-CPU build machine. The runs are recorded in ``bench/contain.json`` (``scripts/bench_contain.py run
#: --record``), docs/limits.md's table is generated from that file, and a test holds the time budgets to it.
DEFAULT_MAX_OBJECTS = 5_000
#: The most ``--max-objects`` may ask for in this release: the attack-path inventory's own cap,
#: ``attack_paths.MAX_OBJECTS`` (a test holds them equal; not imported, so the command line's help can name it without
#: loading the readers).
MAX_OBJECTS_CEILING = 50_000
#: YAML nodes allowed per object: the ratio of the parser's own node budget to its object cap.
NODES_PER_OBJECT = yamlio.MAX_NODE_VISITS // yamlio.MAX_DOCUMENTS
#: UTF-8 bytes of manifest text one run reads by default, every file together (G528): the default object budget at
#: ``BYTES_PER_OBJECT``. The realistic mix measures 1,148 bytes an object (5,738,752 for 5,000, 11,526,175 for
#: 10,000, ``bench/contain.json``), and a real export carries more per object than the synthetic one -- status,
#: annotations, a last-applied configuration -- so the budget allows 6,400, five and a half times the measurement.
#: A byte budget below what the object budget admits would only refuse first, which is what the shared cap did.
BYTES_PER_OBJECT = 6_400
DEFAULT_MAX_BYTES = DEFAULT_MAX_OBJECTS * BYTES_PER_OBJECT
#: The most ``--max-bytes`` may ask for: 50,000 objects (``MAX_OBJECTS_CEILING``) at 5,120 bytes each. Measured at
#: 5,000 objects padded to 255.8 MB: 140 s and 1,060 MB, because bytes alone are cheap (about 3 MB of memory per MB
#: of text) and objects are not. Both ceilings at once were not measured, and docs/limits.md says so.
MAX_BYTES_CEILING = 256_000_000
#: Seconds one run may take by default: at least three times the slowest recorded run at the default object cap, for
#: a slower or busier machine. A larger --max-objects needs a larger --time-budget.
DEFAULT_TIME_BUDGET = 180
#: The most ``--time-budget`` may ask for.
TIME_BUDGET_CEILING = 3600
#: How many times the default time budget a run with ``--fix`` gets: remediation re-reads the manifests after each
#: pass, and a receipt or attestation of the fix reads the fixed manifests once more (rt30 M1). Measured, see
#: ``bench/contain.json``. Never past ``TIME_BUDGET_CEILING``.
FIX_TIME_FACTOR = 5

OWNER = "posture contain"
_FEWER = "review fewer namespaces at a time (`kube-noob collect --namespace`)"
#: What each refusal tells the person to do, by the budget that ran out.
ADVICE = {
    "object": f"give --max-objects (at most {MAX_OBJECTS_CEILING:,}) to read more, or {_FEWER}",
    "YAML node": f"the node budget is {NODES_PER_OBJECT} YAML nodes per object of --max-objects: raise --max-objects, "
    "or look for anchors and aliases that expand into far more than the text holds",
    "byte": f"give --max-bytes (at most {MAX_BYTES_CEILING:,}) to read more, or {_FEWER}",
    "time": f"give --time-budget (at most {TIME_BUDGET_CEILING:,} s), or {_FEWER}",
    "evidence": f"give a shorter window of evidence (fewer or smaller files, a shorter `kube-noob collect --since`), "
    f"or --time-budget (at most {TIME_BUDGET_CEILING:,} s)",
}
#: The same refusals as the MCP tool says them: it has no flags, and the command line reads more (rt30 L2).
_CLI = "`kube-noob posture contain` on the machine that has the files can be given more"
MCP_ADVICE = {
    "object": f"this tool reads at most {DEFAULT_MAX_OBJECTS:,} objects in one call: send fewer namespaces per call "
    f"({_CLI})",
    "YAML node": f"this tool reads at most {NODES_PER_OBJECT} YAML nodes per object: look for anchors and aliases "
    "that expand into far more than the text holds",
    "byte": "send fewer namespaces per call",
    "time": f"send fewer namespaces per call ({_CLI} time)",
    "evidence": f"send a shorter window of evidence per call ({_CLI} time)",
}


def default_seconds(*, fixing: bool = False) -> float:
    """The time budget a run gets when it names none: more with --fix, which reads the manifests again per pass."""
    return float(min(DEFAULT_TIME_BUDGET * (FIX_TIME_FACTOR if fixing else 1), TIME_BUDGET_CEILING))


def check_bytes(max_bytes: int | None) -> int:
    """The byte budget a run asked for, or ``ConfigError`` (exit 2) for one outside its range (G528)."""
    size = DEFAULT_MAX_BYTES if max_bytes is None else max_bytes
    if not 1 <= size <= MAX_BYTES_CEILING:
        raise ConfigError(
            f"--max-bytes is {size:,}; it is at least 1 and at most {MAX_BYTES_CEILING:,} in this release"
        )
    return size


def check(max_objects: int | None, seconds: float | None, *, fixing: bool = False) -> tuple[int, float]:
    """The budgets a run asked for, or ``ConfigError`` (exit 2) for one outside its range. Nothing is read first."""
    objects = DEFAULT_MAX_OBJECTS if max_objects is None else max_objects
    if not 1 <= objects <= MAX_OBJECTS_CEILING:
        raise ConfigError(
            f"--max-objects is {objects:,}; it is at least 1 and at most {MAX_OBJECTS_CEILING:,} in this release "
            "(the attack-path inventory every containment reader is built on refuses more)"
        )
    secs = default_seconds(fixing=fixing) if seconds is None else float(seconds)
    if not 0 < secs <= TIME_BUDGET_CEILING:
        raise ConfigError(f"--time-budget is {secs:g} s; it is more than 0 and at most {TIME_BUDGET_CEILING:,}")
    return objects, secs


@contextmanager
def applied(
    max_objects: int | None = None,
    seconds: float | None = None,
    *,
    fixing: bool = False,
    owner: str = OWNER,
    advice: dict[str, str] | None = None,
    max_bytes: int | None = None,
) -> Iterator[limits.Budget]:
    """Inside: every manifest parse counts against this run's budgets, and ``limits.check_time`` refuses once the
    time is spent. ``owner`` and ``advice`` are what a refusal says, for a surface that is not the command line."""
    objects, secs = check(max_objects, seconds, fixing=fixing)
    size = check_bytes(max_bytes)
    with limits.budget(
        max_bytes=size,
        owner=owner,
        max_objects=objects,
        max_nodes=objects * NODES_PER_OBJECT,
        seconds=secs,
        advice=ADVICE if advice is None else advice,
    ) as held:
        yield held
