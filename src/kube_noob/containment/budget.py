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
- bytes: the command line's own cap, ``limits.MAX_LOCAL_BYTES``, unchanged;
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
#: 2 GB on the 2-CPU build machine (5,000: 35 s, 302 MB; 10,000 took 91 s). ``scripts/bench_contain.py`` measures
#: it and docs/limits.md holds the table.
DEFAULT_MAX_OBJECTS = 5_000
#: The most ``--max-objects`` may ask for in this release: the attack-path inventory's own cap,
#: ``attack_paths.MAX_OBJECTS`` (a test holds them equal; not imported, so the command line's help can name it without
#: loading the readers).
MAX_OBJECTS_CEILING = 50_000
#: YAML nodes allowed per object: the ratio of the parser's own node budget to its object cap.
NODES_PER_OBJECT = yamlio.MAX_NODE_VISITS // yamlio.MAX_DOCUMENTS
#: Seconds one run may take by default: about five times the 35 s measured at the default object cap, for a slower or
#: busier machine (the same runs took 43 s with another test run on the box). Raise it with --max-objects: 10,000
#: objects took 91 s.
DEFAULT_TIME_BUDGET = 180
#: The most ``--time-budget`` may ask for.
TIME_BUDGET_CEILING = 3600

OWNER = "posture contain"
_FEWER = "review fewer namespaces at a time (`kube-noob collect --namespace`)"
#: What each refusal tells the person to do, by the budget that ran out.
ADVICE = {
    "object": f"give --max-objects (at most {MAX_OBJECTS_CEILING:,}) to read more, or {_FEWER}",
    "YAML node": f"the node budget is {NODES_PER_OBJECT} YAML nodes per object of --max-objects: raise --max-objects, "
    "or look for anchors and aliases that expand into far more than the text holds",
    "byte": f"no flag raises the byte budget, which every command line run shares: {_FEWER}",
    "time": f"give --time-budget (at most {TIME_BUDGET_CEILING:,} s), or {_FEWER}",
}


def check(max_objects: int | None, seconds: float | None) -> tuple[int, float]:
    """The budgets a run asked for, or ``ConfigError`` (exit 2) for one outside its range. Nothing is read first."""
    objects = DEFAULT_MAX_OBJECTS if max_objects is None else max_objects
    if not 1 <= objects <= MAX_OBJECTS_CEILING:
        raise ConfigError(
            f"--max-objects is {objects:,}; it is at least 1 and at most {MAX_OBJECTS_CEILING:,} in this release "
            "(the attack-path inventory every containment reader is built on refuses more)"
        )
    secs = float(DEFAULT_TIME_BUDGET if seconds is None else seconds)
    if not 0 < secs <= TIME_BUDGET_CEILING:
        raise ConfigError(f"--time-budget is {secs:g} s; it is more than 0 and at most {TIME_BUDGET_CEILING:,}")
    return objects, secs


@contextmanager
def applied(max_objects: int | None = None, seconds: float | None = None) -> Iterator[limits.Budget]:
    """Inside: every manifest parse counts against this run's budgets, and ``limits.check_time`` refuses once the
    time is spent."""
    objects, secs = check(max_objects, seconds)
    with limits.budget(
        owner=OWNER,
        max_objects=objects,
        max_nodes=objects * NODES_PER_OBJECT,
        seconds=secs,
        advice=ADVICE,
    ) as held:
        yield held
