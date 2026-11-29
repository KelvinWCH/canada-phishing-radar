import os
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.storage.parquet_record_store import ParquetRecordStore
from phishing_radar.storage.parquet_table import LOCK_FILE_NAME, SCHEMA_VERSION_KEY, ParquetTable
from phishing_radar.storage.sighting_codec import SIGHTINGS_TABLE, SightingCodec
from phishing_radar.storage.unsupported_schema_version_error import UnsupportedSchemaVersionError
from tests.fakes.fake_clock import FakeClock

FINISHED_DAY = date(2026, 12, 8)
FINISHED_DAY_START = datetime(2026, 12, 8, tzinfo=UTC)
TODAY = date(2026, 12, 9)


def _sighting(seen_at: datetime, index: int = 0) -> Sighting:
    return Sighting(
        domain_name=DomainName(f"login{index}.examplebank-secure.test"),
        source=SightingSource.CERTIFICATE_STREAM,
        seen_at=seen_at,
    )


def _store(data_folder: Path, clock: FakeClock) -> ParquetRecordStore[Sighting]:
    return ParquetRecordStore(SightingCodec(), data_folder=data_folder, clock=clock)


def _day_files(data_folder: Path, day: date) -> list[Path]:
    return sorted((data_folder / "sightings" / f"day={day.isoformat()}").glob("*.parquet"))


def _save_one_file_each(
    store: ParquetRecordStore[Sighting], clock: FakeClock, sightings: list[Sighting]
) -> None:
    for sighting in sightings:
        store.save([sighting])
        clock.advance(0.001)


def _set_age(path: Path, clock: FakeClock, age: timedelta) -> None:
    modified_at = (clock.now() - age).timestamp()
    os.utime(path, (modified_at, modified_at))


def test_compact_merges_a_finished_days_files_into_one(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    sightings = [
        _sighting(FINISHED_DAY_START + timedelta(hours=hour), index)
        for index, hour in enumerate([5, 1, 3, 3])
    ]
    _save_one_file_each(store, clock, sightings)
    before = store.find_all()

    merged_count = store.compact(FINISHED_DAY)

    assert merged_count == 4
    assert len(_day_files(tmp_path, FINISHED_DAY)) == 1
    assert store.find_all() == before
    assert before == [sightings[1], sightings[2], sightings[3], sightings[0]]


def test_a_merged_file_holds_many_small_files_in_one_row_group(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    sightings = [_sighting(FINISHED_DAY_START + timedelta(seconds=index), index) for index in range(30)]
    _save_one_file_each(store, clock, sightings)

    store.compact(FINISHED_DAY)

    [merged_path] = _day_files(tmp_path, FINISHED_DAY)
    metadata = pq.read_metadata(merged_path)
    assert (metadata.num_rows, metadata.num_row_groups) == (30, 1)
    assert store.find_all() == sightings


def test_compact_leaves_other_days_alone(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    earlier_day_start = FINISHED_DAY_START - timedelta(days=1)
    _save_one_file_each(store, clock, [_sighting(earlier_day_start), _sighting(earlier_day_start)])
    _save_one_file_each(store, clock, [_sighting(FINISHED_DAY_START), _sighting(FINISHED_DAY_START)])

    store.compact(FINISHED_DAY)

    assert len(_day_files(tmp_path, earlier_day_start.date())) == 2


@pytest.mark.parametrize("day", [TODAY, TODAY + timedelta(days=1)], ids=["today", "tomorrow"])
def test_compact_refuses_days_that_are_not_finished(day: date, tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    store.save([_sighting(datetime(day.year, day.month, day.day, tzinfo=UTC))])

    with pytest.raises(InvalidValueError, match="finished"):
        store.compact(day)


def test_compact_does_nothing_for_a_day_with_one_file_or_none(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    store.save([_sighting(FINISHED_DAY_START)])
    [path] = _day_files(tmp_path, FINISHED_DAY)

    assert store.compact(FINISHED_DAY) == 0
    assert store.compact(FINISHED_DAY - timedelta(days=1)) == 0
    assert _day_files(tmp_path, FINISHED_DAY) == [path]


def test_files_a_crash_left_behind_after_a_merge_are_never_read_twice_and_are_deleted_later(
    tmp_path: Path,
) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    sightings = [_sighting(FINISHED_DAY_START + timedelta(minutes=index), index) for index in range(3)]
    _save_one_file_each(store, clock, sightings)
    content_by_path = {path: path.read_bytes() for path in _day_files(tmp_path, FINISHED_DAY)}
    store.compact(FINISHED_DAY)
    for path, content in content_by_path.items():
        path.write_bytes(content)

    assert store.find_all() == sightings
    assert _store(tmp_path, clock).find_all() == sightings
    assert store.compact(FINISHED_DAY) == 0
    assert len(_day_files(tmp_path, FINISHED_DAY)) == 1
    assert store.find_all() == sightings


def test_a_file_saved_after_a_compaction_is_read_and_merged_by_the_next_one(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    sightings = [_sighting(FINISHED_DAY_START + timedelta(minutes=index), index) for index in range(3)]
    _save_one_file_each(store, clock, sightings[:2])
    store.compact(FINISHED_DAY)
    _save_one_file_each(store, clock, sightings[2:])

    assert store.find_all() == sightings
    assert store.compact(FINISHED_DAY) == 2
    assert len(_day_files(tmp_path, FINISHED_DAY)) == 1
    assert store.find_all() == sightings


def test_compaction_skips_a_table_that_another_compaction_has_locked(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    _save_one_file_each(store, clock, [_sighting(FINISHED_DAY_START), _sighting(FINISHED_DAY_START)])
    lock_path = tmp_path / "sightings" / LOCK_FILE_NAME
    lock_path.touch()
    _set_age(lock_path, clock, timedelta(minutes=5))

    assert store.compact(FINISHED_DAY) == 0
    assert len(_day_files(tmp_path, FINISHED_DAY)) == 2
    assert lock_path.exists()


def test_compaction_takes_over_a_lock_that_a_crash_left_behind(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    _save_one_file_each(store, clock, [_sighting(FINISHED_DAY_START), _sighting(FINISHED_DAY_START)])
    lock_path = tmp_path / "sightings" / LOCK_FILE_NAME
    lock_path.touch()
    _set_age(lock_path, clock, timedelta(hours=2))

    assert store.compact(FINISHED_DAY) == 2
    assert not lock_path.exists()


def test_compaction_refuses_a_day_with_a_file_of_another_schema_version(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    _save_one_file_each(store, clock, [_sighting(FINISHED_DAY_START), _sighting(FINISHED_DAY_START)])
    row = SightingCodec().encode(_sighting(FINISHED_DAY_START))
    newer_schema = SIGHTINGS_TABLE.schema.with_metadata({SCHEMA_VERSION_KEY: b"2"})
    pq.write_table(
        pa.Table.from_pylist([dict(row)], schema=newer_schema),
        tmp_path / "sightings" / f"day={FINISHED_DAY.isoformat()}" / "newer.parquet",
    )

    with pytest.raises(UnsupportedSchemaVersionError):
        store.compact(FINISHED_DAY)
    assert len(_day_files(tmp_path, FINISHED_DAY)) == 3
    assert not (tmp_path / "sightings" / LOCK_FILE_NAME).exists()


def test_compact_finished_days_merges_every_day_before_today(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    for days_ago in (2, 1, 0):
        day_start = datetime(TODAY.year, TODAY.month, TODAY.day, tzinfo=UTC) - timedelta(days=days_ago)
        _save_one_file_each(store, clock, [_sighting(day_start), _sighting(day_start)])
    before = store.find_all()

    assert store.compact_finished_days() == 4

    file_count_by_folder = Counter(
        path.parent.name for path in (tmp_path / "sightings").glob("day=*/*.parquet")
    )
    assert file_count_by_folder == {"day=2026-12-07": 1, "day=2026-12-08": 1, "day=2026-12-09": 2}
    assert store.find_all() == before


def test_find_days_lists_day_folders_oldest_first_and_ignores_other_folders(tmp_path: Path) -> None:
    clock = FakeClock()
    table = ParquetTable(SIGHTINGS_TABLE, data_folder=tmp_path, clock=clock)
    store = _store(tmp_path, clock)
    store.save([_sighting(FINISHED_DAY_START), _sighting(FINISHED_DAY_START - timedelta(days=30))])
    (tmp_path / "sightings" / "day=2026-1-5").mkdir()
    (tmp_path / "sightings" / "backup").mkdir()

    assert table.find_days() == [date(2026, 11, 8), FINISHED_DAY]


def _read_until_stopped(
    store: ParquetRecordStore[Sighting],
    expected: Counter[Sighting],
    has_read: threading.Event,
    stop: threading.Event,
) -> None:
    while not (stop.is_set() and has_read.is_set()):
        assert Counter(store.find_all()) == expected
        has_read.set()


def test_readers_see_every_record_exactly_once_while_a_day_is_compacted(tmp_path: Path) -> None:
    clock = FakeClock()
    writer = _store(tmp_path, clock)
    expected: Counter[Sighting] = Counter()
    for round_index in range(3):
        sightings = [
            _sighting(FINISHED_DAY_START + timedelta(minutes=round_index, seconds=index), index)
            for index in range(20)
        ]
        _save_one_file_each(writer, clock, sightings)
        expected.update(sightings)
        stop = threading.Event()
        readers = [_store(tmp_path, clock) for _ in range(2)]
        has_read_events = [threading.Event() for _ in readers]
        with ThreadPoolExecutor(max_workers=len(readers)) as executor:
            futures = [
                executor.submit(_read_until_stopped, reader, expected, has_read, stop)
                for reader, has_read in zip(readers, has_read_events, strict=True)
            ]
            for has_read in has_read_events:
                has_read.wait(timeout=30)
            merged_count = writer.compact(FINISHED_DAY)
            stop.set()
            for future in futures:
                future.result()

        assert merged_count == (20 if round_index == 0 else 21)
