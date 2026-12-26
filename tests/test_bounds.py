"""tests/bounds.py tells a block that is slow from one that a shared runner held up (G681)."""

from __future__ import annotations

import time

import pytest

from tests import bounds


def _busy(seconds: float) -> None:
    end = time.process_time() + seconds
    while time.process_time() < end:
        sum(range(1000))


@pytest.fixture(autouse=True)
def small(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bounds, "ceiling_for", lambda *_: 0.1)


def test_a_block_that_does_too_much_work_fails() -> None:
    with (
        pytest.raises(AssertionError, match=r"over a ceiling of 0\.10s"),
        bounds.bounded(bounds.SMALL_MULTIPLE, honest_seconds=1, guards="this"),
    ):
        _busy(0.3)


def test_a_block_that_was_held_up_does_not() -> None:
    with bounds.bounded(bounds.SMALL_MULTIPLE, honest_seconds=1, guards="this"):
        time.sleep(0.3)


def test_one_that_waits_for_longer_than_any_stall_does(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(bounds, "LONGEST_STALL", 0.1)
    with (
        pytest.raises(AssertionError, match="at work"),
        bounds.bounded(bounds.SMALL_MULTIPLE, honest_seconds=1, guards="this"),
    ):
        time.sleep(0.3)
