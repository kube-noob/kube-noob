"""The lessons video (G541, G554): four mechanism lessons walked hop by hop, each on the two bundles it ships under
`examples:` in the curriculum, with every hop, mark, count and exit code taken from `kube-noob learn mechanism` when
the video is built (demos/video/facts.py), and every hop labelled with its short title instead of its id slug."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
VIDEO = ROOT / "demos" / "video"
sys.path.insert(0, str(VIDEO))
sys.path.insert(0, str(VIDEO / "stage"))

import facts as vfacts  # noqa: E402

LESSON_WALK_NAMES = [f"{k}_{run}" for k in ("rbac", "netpol", "scaling", "rollout") for run in ("holds", "broken")]


@pytest.fixture(scope="module")
def facts() -> vfacts.Facts:
    return vfacts.Facts()


def _spec() -> dict[str, Any]:
    return json.loads((VIDEO / "stage" / "videos.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _schema() -> dict[str, Any]:
    return json.loads((VIDEO / "stage" / "videos.schema.json").read_text(encoding="utf-8"))  # type: ignore[no-any-return]


def _lessons() -> dict[str, dict[str, Any]]:
    from kube_noob.learn import mechanism as mech

    return mech.lessons()


def _run(lesson: str, path: str) -> tuple[int, dict[str, Any], str]:
    out = [
        subprocess.run(
            [sys.executable, "-m", "kube_noob", "learn", "mechanism", lesson, "-f", path, *fmt],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        for fmt in (["--format", "json"], [])
    ]
    return out[0].returncode, json.loads(out[0].stdout), out[1].stdout


# -- the short labels ---------------------------------------------------------------------------------------------


def test_every_walkable_hop_has_a_short_title_of_at_most_24_characters() -> None:
    """The stage writes a hop's short title under its dot. A hop with none would have to fall back to its id slug
    (`edge-names-a-service-here`), which is what a learner could not read, so every hop of every walkable lesson
    carries one, it fits, and no two hops of one lesson share it."""
    missing, long_, clash = [], [], []
    for lid, lesson in _lessons().items():
        shorts = [s.get("short") for s in lesson["steps"]]
        for s in lesson["steps"]:
            short = s.get("short")
            if not isinstance(short, str) or not short.strip():
                missing.append(f"{lid}/{s['id']}")
            elif len(short) > vfacts.SHORT_MAX or short != short.strip():
                long_.append(f"{lid}/{s['id']}: {short!r} ({len(short)})")
            elif short == s["id"]:
                missing.append(f"{lid}/{s['id']} (its short title is its id)")
        if len(set(shorts)) != len(shorts):
            clash.append(lid)
    assert vfacts.SHORT_MAX == 24
    assert not missing, f"hops with no short title: {missing}"
    assert not long_, f"short titles over {vfacts.SHORT_MAX} characters: {long_}"
    assert not clash, f"lessons where two hops share a short title: {clash}"


def test_every_hop_any_video_draws_is_labelled_with_its_short_title_never_its_slug(facts: vfacts.Facts) -> None:
    lessons = _lessons()
    for name in [*vfacts.WALKS, *LESSON_WALK_NAMES]:
        shown = facts.walk(name)
        lesson = lessons[shown["command"].split()[3]]
        short = {str(s["id"]): s["short"] for s in lesson["steps"]}
        assert [s["label"] for s in shown["steps"]] == [short[s["id"]] for s in shown["steps"]], name
        assert all(s["label"] != s["id"] for s in shown["steps"]), name
    stage = (VIDEO / "stage" / "stage.html").read_text(encoding="utf-8")
    body = stage[stage.index("function buildHops") : stage.index("/* ---", stage.index("function buildHops"))]
    assert "esc(s.label)" in body and "esc(s.id)" not in body  # the slug is drawn nowhere


def test_a_hop_with_no_short_title_refuses_to_render(monkeypatch: pytest.MonkeyPatch) -> None:
    from kube_noob.learn import mechanism as mech

    real = mech.lessons()

    def without(lesson: str) -> Any:
        def lessons() -> dict[str, dict[str, Any]]:
            out = json.loads(json.dumps(real))
            del out[lesson]["steps"][0]["short"]
            return out  # type: ignore[no-any-return]

        return lessons

    monkeypatch.setattr(mech, "lessons", without(vfacts.LESSON_WALKS["netpol"]))
    with pytest.raises(vfacts.FactError, match="no short title"):
        vfacts.Facts().walk("netpol_holds")
    monkeypatch.setattr(mech, "lessons", without(vfacts.WALK_LESSON))
    with pytest.raises(vfacts.FactError, match="no short title"):
        vfacts.Facts().walk("complete")


# -- the lessons video ----------------------------------------------------------------------------------------------


def test_the_lessons_video_walks_four_lessons_on_the_bundles_each_one_ships(facts: vfacts.Facts) -> None:
    from kube_noob.learn import mechanism as mech

    spec = _spec()["videos"]["lessons"]
    drawn = [s["walk"] for s in spec["scenes"] if s["kind"] == "hops"]
    assert drawn == LESSON_WALK_NAMES
    lessons = _lessons()
    for key, lid in vfacts.LESSON_WALKS.items():
        examples = mech.examples(lessons[lid])
        for run, example, code in (("holds", examples[0], 0), ("broken", examples[1], 1)):
            path = f"tests/fixtures/{example}"
            real_code, real, text = _run(lid, path)
            shown = facts.walk(f"{key}_{run}")
            assert shown["command"] == f"kube-noob learn mechanism {lid} -f {path}"
            assert shown["exit"] == real_code == real["exitCode"] == code, (key, run)
            assert (shown["title"], shown["reason"]) == (real["title"], real["verdictReason"])
            assert [(s["id"], s["state"], s["why"]) for s in shown["steps"]] == [
                (s["step"], s["verdict"], s["why"]) for s in real["steps"]
            ]
            assert [s["mark"] for s in shown["steps"]] == re.findall(r"^\d+\. \[([^\]]+)\] ", text, re.M)
            for s, r in zip(shown["steps"], real["steps"], strict=True):
                assert all(f["ruleId"] in s["finding"] for f in r.get("findings", [])), s


def test_the_lessons_facts_are_the_counts_the_command_reports(facts: vfacts.Facts) -> None:
    assert facts.get("lessons.count") == len(vfacts.LESSON_WALKS) == 4
    for key in vfacts.LESSON_WALKS:
        ok, bad = facts.walk(f"{key}_holds"), facts.walk(f"{key}_broken")
        states = [s["state"] for s in ok["steps"]]
        assert facts.get(f"lessons.{key}.hops") == len(states) == len(bad["steps"])
        assert facts.get(f"lessons.{key}.holds") == states.count("holds") >= 1
        assert facts.get(f"lessons.{key}.unchecked") == states.count("not-observable") >= 1
        fails = [s for s in bad["steps"] if s["state"] == "fails"]
        assert facts.get(f"lessons.{key}.broken") == len(fails) >= 1
        rules = sorted({r for s in fails for r in re.findall(r"\bKN-[A-Z]+\d+\b", s["finding"])})
        assert facts.get(f"lessons.{key}.rules") == ", ".join(rules)
        assert (facts.get(f"lessons.{key}.holds_exit"), facts.get(f"lessons.{key}.broken_exit")) == (0, 1)
        # the card under the panel reads out the hop the story is about: the first BROKEN one
        assert bad["steps"][bad["focus"]]["state"] == "fails"
        assert ok["steps"][ok["focus"]]["state"] == "not-observable"


def test_the_lessons_video_refuses_to_render_a_story_the_command_no_longer_tells(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from kube_noob.learn import mechanism as mech

    real = mech.lessons()
    lid = vfacts.LESSON_WALKS["rbac"]
    for examples, why in (
        (["mechanism/rbac/broken", "mechanism/rbac/complete"], "no longer holds"),
        (["mechanism/rbac/complete", "mechanism/complete"], "no hop is BROKEN"),
        (["mechanism/rbac/complete"], "a bundle that holds and one that breaks"),
    ):
        swapped = json.loads(json.dumps(real))
        swapped[lid]["examples"] = examples
        monkeypatch.setattr(mech, "lessons", lambda s=swapped: s)
        with pytest.raises(vfacts.FactError, match=why):
            vfacts.Facts().get("lessons.rbac.hops")
        monkeypatch.undo()


def test_a_hops_scene_cannot_carry_hops_typed_into_the_script() -> None:
    """The hops come from the command when the video is built. The schema refuses a scene that types its own hop
    list, or names a walk facts.py does not run."""
    schema = _schema()
    assert sorted(schema["$defs"]["scene"]["properties"]["walk"]["enum"]) == sorted([*vfacts.WALKS, *LESSON_WALK_NAMES])
    validator = jsonschema.Draft202012Validator(schema)
    assert not list(validator.iter_errors(_spec()))
    for change in (
        lambda s: s.__setitem__("hops", {"steps": [{"id": "a", "state": "holds", "mark": "holds"}], "exit": 0}),
        lambda s: s.__setitem__("steps", [{"id": "a", "state": "holds"}]),
        lambda s: s.__setitem__("walk", "rbac_typed"),
    ):
        bad = json.loads(json.dumps(_spec()))
        change(next(s for s in bad["videos"]["lessons"]["scenes"] if s["kind"] == "hops"))
        assert list(validator.iter_errors(bad))


def test_the_lessons_video_types_no_number(facts: vfacts.Facts) -> None:
    """Every count and exit code the lessons video says is a {fact}; a typed one fails, as in every other video."""
    import video_script

    from tests.test_video_facts import _typed_numbers

    scenes = _spec()["videos"]["lessons"]["scenes"]
    texts = [s[k] for s in scenes for k in ("caption", "vo", "say") if k in s]
    assert any("{lessons." in t for t in texts)
    assert not [t for t in texts if _typed_numbers(t)]
    assert _typed_numbers("RBAC and ServiceAccounts. 6 hops hold.") == ["6"]
    v = video_script.load("lessons", facts)
    assert not vfacts.PLACEHOLDER.search(json.dumps(v))


def test_the_opening_terminal_lists_the_bundles_the_lessons_name(facts: vfacts.Facts) -> None:
    from kube_noob.learn import mechanism as mech

    lessons = _lessons()
    want = ["# examples: in curriculum.yaml, under tests/fixtures/"]
    for lid in vfacts.LESSON_WALKS.values():
        holds, breaks = mech.examples(lessons[lid])[:2]
        parent = holds.rsplit("/", 1)[0]
        assert breaks.rsplit("/", 1)[0] == parent, lid
        want += [lid, f"  {parent}/{{{holds.rsplit('/', 1)[1]},{breaks.rsplit('/', 1)[1]}}}"]
    assert facts.recording("lessons:examples") == want
    # Four lessons at three lines each overflowed the terminal and cut its first lines under the title bar (G554):
    # each pair is one shell brace line, so the opening terminal is one line per lesson and one per pair.
    assert len(want) <= 1 + 2 * len(vfacts.LESSON_WALKS) <= 10
    assert _spec()["videos"]["lessons"]["scenes"][0]["term"] == ["@lessons:examples"]


def test_the_rollout_lesson_is_in_the_video_and_its_lines_say_what_its_bundles_show(facts: vfacts.Facts) -> None:
    """G554: the rollout walk joins the lessons video. Its broken scene names the three mistakes its bundle carries,
    and the rules the command returns for them are the three that read those fields."""
    assert vfacts.LESSON_WALKS["rollout"] == "mech-cp-roll-out-a-new-version"
    assert facts.get("lessons.rollout.rules") == "KN-C003, KN-C011, KN-S012"
    assert facts.get("lessons.rollout.broken") == 3
    assert facts.get("lessons.rollout.unchecked") == 3
    scenes = {s.get("walk"): s for s in _spec()["videos"]["lessons"]["scenes"] if s["kind"] == "hops"}
    broken = scenes["rollout_broken"]["vo"]
    assert "tag" in broken and "liveness" in broken and "grace period" in broken
    # The words the line types are the broken bundle's own values, so the line cannot outlive the bundle.
    bundle = (ROOT / "tests" / "fixtures" / "mechanism" / "rollout" / "broken" / "bundle.yaml").read_text("utf-8")
    pod = yaml.safe_load(bundle)["spec"]["template"]["spec"]
    assert "every second" in broken and pod["containers"][0]["livenessProbe"]["periodSeconds"] == 1
    assert "grace period of zero" in broken and pod["terminationGracePeriodSeconds"] == 0
    assert "@sha256:" not in pod["containers"][0]["image"]
