import os
from datetime import timedelta
from pathlib import Path

from phishing_radar.storage.compaction_lock import STALE_LOCK_AGE, CompactionLock
from tests.fakes.fake_clock import FakeClock


def _set_age(path: Path, clock: FakeClock, age: timedelta) -> None:
    modified_at = (clock.now() - age).timestamp()
    os.utime(path, (modified_at, modified_at))


def test_only_one_holder_at_a_time(tmp_path: Path) -> None:
    clock = FakeClock()
    lock_path = tmp_path / ".compaction.lock"
    first = CompactionLock(lock_path, clock=clock)
    second = CompactionLock(lock_path, clock=clock)

    assert first.acquire()
    _set_age(lock_path, clock, timedelta(seconds=1))
    assert not second.acquire()
    first.release()
    assert second.acquire()
    assert lock_path.exists()


def test_a_lock_younger_than_the_stale_age_is_respected(tmp_path: Path) -> None:
    clock = FakeClock()
    lock_path = tmp_path / ".compaction.lock"
    lock_path.touch()
    _set_age(lock_path, clock, STALE_LOCK_AGE - timedelta(minutes=1))

    assert not CompactionLock(lock_path, clock=clock).acquire()


def test_a_lock_older_than_the_stale_age_is_taken_over(tmp_path: Path) -> None:
    clock = FakeClock()
    lock_path = tmp_path / ".compaction.lock"
    lock_path.touch()
    _set_age(lock_path, clock, STALE_LOCK_AGE + timedelta(minutes=1))
    lock = CompactionLock(lock_path, clock=clock)

    assert lock.acquire()
    lock.release()
    assert not lock_path.exists()


def test_releasing_a_lock_that_is_already_gone_is_harmless(tmp_path: Path) -> None:
    lock = CompactionLock(tmp_path / ".compaction.lock", clock=FakeClock())

    lock.release()

    assert not (tmp_path / ".compaction.lock").exists()
