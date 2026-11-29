import logging
import re
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.storage.parquet_record_store import ParquetRecordStore
from phishing_radar.storage.parquet_table import SCHEMA_VERSION_KEY, ParquetTable
from phishing_radar.storage.sighting_codec import SIGHTINGS_TABLE, SightingCodec
from phishing_radar.storage.unsupported_schema_version_error import UnsupportedSchemaVersionError
from tests.fakes.fake_clock import FakeClock
from tests.unit.storage.record_strategies import RECENT_UTC_TIMES

DAY_START = datetime(2026, 12, 7, tzinfo=UTC)
DAY_FOLDER_NAME = "day=2026-12-07"
LOGIN_NAME = DomainName("login.examplebank-secure.test")


def _sighting(
    seen_at: datetime,
    *,
    domain_name: DomainName = LOGIN_NAME,
    source: SightingSource = SightingSource.CERTIFICATE_STREAM,
) -> Sighting:
    return Sighting(domain_name=domain_name, source=source, seen_at=seen_at)


def _store(data_folder: Path, clock: FakeClock | None = None) -> ParquetRecordStore[Sighting]:
    return ParquetRecordStore(SightingCodec(), data_folder=data_folder, clock=clock or FakeClock())


def _data_files(data_folder: Path) -> list[Path]:
    return sorted((data_folder / "sightings").glob("day=*/*.parquet"))


def test_an_empty_table_has_no_records(tmp_path: Path) -> None:
    store = _store(tmp_path)

    assert store.find_all() == []
    assert store.find_since(DAY_START) == []


def test_saving_no_records_writes_nothing(tmp_path: Path) -> None:
    _store(tmp_path).save([])

    assert list(tmp_path.iterdir()) == []


def test_find_all_returns_records_oldest_first(tmp_path: Path) -> None:
    sightings = [_sighting(DAY_START + timedelta(hours=hours)) for hours in (30, 2, 50, 2.5, 0)]
    store = _store(tmp_path)
    store.save(sightings[:2])
    store.save(sightings[2:])

    assert store.find_all() == sorted(sightings, key=lambda sighting: sighting.seen_at)


def test_records_with_the_same_time_come_back_in_the_order_they_were_saved(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    sightings = [_sighting(DAY_START, source=source) for source in SightingSource]
    store.save(sightings[:3])
    clock.advance(0.001)
    store.save(sightings[3:])

    assert store.find_all() == sightings


def test_find_since_returns_the_records_at_or_after_the_time(tmp_path: Path) -> None:
    since = DAY_START + timedelta(hours=12)
    before = _sighting(since - timedelta(microseconds=1))
    at = _sighting(since)
    later = _sighting(since + timedelta(days=1))
    store = _store(tmp_path)
    store.save([later, at, before])

    assert store.find_since(since) == [at, later]


def test_find_since_refuses_a_time_without_a_zone(tmp_path: Path) -> None:
    with pytest.raises(InvalidValueError, match="since"):
        _store(tmp_path).find_since(datetime(2026, 12, 7))  # noqa: DTZ001


@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(seen_at_times=st.lists(RECENT_UTC_TIMES, max_size=8), since=RECENT_UTC_TIMES)
def test_find_since_keeps_exactly_the_records_from_that_time_on(
    seen_at_times: list[datetime], since: datetime, tmp_path: Path
) -> None:
    store = _store(Path(tempfile.mkdtemp(dir=tmp_path)))
    store.save([_sighting(seen_at) for seen_at in seen_at_times])

    found_times = [sighting.seen_at for sighting in store.find_since(since)]

    assert found_times == sorted(seen_at for seen_at in seen_at_times if seen_at >= since)


def test_find_since_does_not_open_the_files_of_earlier_days(tmp_path: Path) -> None:
    next_day = DAY_START + timedelta(days=1)
    store = _store(tmp_path)
    store.save([_sighting(DAY_START), _sighting(next_day)])
    (tmp_path / "sightings" / DAY_FOLDER_NAME / "unreadable.parquet").write_bytes(b"")

    assert store.find_since(next_day) == [_sighting(next_day)]
    with pytest.raises(UnsupportedSchemaVersionError):
        store.find_all()


def test_each_record_goes_in_the_folder_of_its_utc_day(tmp_path: Path) -> None:
    last_moment = datetime(2026, 12, 7, 23, 59, 59, 999999, tzinfo=UTC)
    store = _store(tmp_path)
    store.save(
        [_sighting(last_moment), _sighting(last_moment + timedelta(microseconds=1)), _sighting(last_moment)]
    )

    row_count_by_folder = {
        path.parent.name: pq.read_metadata(path).num_rows for path in _data_files(tmp_path)
    }

    assert row_count_by_folder == {DAY_FOLDER_NAME: 2, "day=2026-12-08": 1}


def test_file_names_start_with_the_utc_time_they_were_written(tmp_path: Path) -> None:
    store = _store(tmp_path, FakeClock(datetime(2026, 12, 9, 5, 6, 7, 890123, tzinfo=UTC)))
    store.save([_sighting(DAY_START)])

    [path] = _data_files(tmp_path)

    assert re.fullmatch(r"20261209T050607890123Z-[0-9a-f]{16}\.parquet", path.name)


def test_each_save_adds_a_file_and_never_changes_earlier_ones(tmp_path: Path) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    store.save([_sighting(DAY_START)])
    [first_path] = _data_files(tmp_path)
    first_content = first_path.read_bytes()
    clock.advance(1)
    store.save([_sighting(DAY_START + timedelta(hours=1))])

    paths = _data_files(tmp_path)

    assert len(paths) == 2
    assert first_path in paths
    assert first_path.read_bytes() == first_content


def test_a_save_leaves_no_temporary_file(tmp_path: Path) -> None:
    _store(tmp_path).save([_sighting(DAY_START)])

    [path] = _data_files(tmp_path)

    assert [child.name for child in path.parent.iterdir()] == [path.name]


def test_files_left_unfinished_by_a_crash_are_never_read(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save([_sighting(DAY_START)])
    [path] = _data_files(tmp_path)
    content = path.read_bytes()
    (path.parent / ".20261209T050000000001Z-0123456789abcdef.parquet.tmp").write_bytes(content)
    (path.parent / ".20261209T050000000002Z-0123456789abcdef.parquet.tmp").write_bytes(content[:100])

    assert store.find_all() == [_sighting(DAY_START)]
    assert store.find_since(DAY_START) == [_sighting(DAY_START)]


FOREIGN_SCHEMA_CASES = [
    pytest.param(
        SIGHTINGS_TABLE.schema.with_metadata({SCHEMA_VERSION_KEY: b"2"}),
        "schema version 2; this build reads version 1 only",
        id="newer-version",
    ),
    pytest.param(SIGHTINGS_TABLE.schema, "schema version none", id="no-version"),
    pytest.param(
        SIGHTINGS_TABLE.schema.remove(3).with_metadata({SCHEMA_VERSION_KEY: b"1"}),
        "doesn't have the columns of schema version 1",
        id="other-columns",
    ),
]


@pytest.mark.parametrize(("schema", "message"), FOREIGN_SCHEMA_CASES)
def test_reads_refuse_a_file_of_another_schema_version(
    schema: pa.Schema, message: str, tmp_path: Path
) -> None:
    store = _store(tmp_path)
    store.save([_sighting(DAY_START)])
    row = SightingCodec().encode(_sighting(DAY_START + timedelta(hours=1)))
    foreign_table = pa.Table.from_pylist([{name: row[name] for name in schema.names}], schema=schema)
    pq.write_table(foreign_table, tmp_path / "sightings" / DAY_FOLDER_NAME / "foreign.parquet")

    with pytest.raises(UnsupportedSchemaVersionError, match=message):
        store.find_all()


def test_reads_refuse_a_file_that_is_not_parquet(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save([_sighting(DAY_START)])
    (tmp_path / "sightings" / DAY_FOLDER_NAME / "notes.parquet").write_text("not parquet")

    with pytest.raises(UnsupportedSchemaVersionError, match="no readable footer"):
        store.find_all()


def test_rows_that_break_a_rule_are_skipped_counted_and_logged(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    clock = FakeClock()
    store = _store(tmp_path, clock)
    store.save([_sighting(DAY_START)])
    bad_row = {
        **SightingCodec().encode(_sighting(DAY_START + timedelta(hours=1))),
        "domain_name": "not a name",
    }
    ParquetTable(SIGHTINGS_TABLE, data_folder=tmp_path, clock=clock).append(DAY_START.date(), [bad_row])

    with caplog.at_level(logging.WARNING):
        found = store.find_all()

    assert found == [_sighting(DAY_START)]
    assert store.skipped_row_count == 1
    assert "Skipped 1 invalid rows in sightings" in caplog.text
    assert store.find_since(DAY_START + timedelta(hours=2)) == []
    assert store.skipped_row_count == 0


def test_read_times_are_utc_whatever_the_host_time_zone(tmp_path: Path) -> None:
    near_midnight = datetime(2026, 12, 7, 23, 30, tzinfo=UTC)
    store = _store(tmp_path)
    store.save([_sighting(near_midnight)])

    [sighting] = store.find_since(near_midnight)

    assert sighting.seen_at == near_midnight
    assert sighting.seen_at.tzinfo is UTC


@pytest.mark.parametrize("shares_one_store", [True, False], ids=["one-store", "a-store-each"])
def test_two_writers_can_save_to_one_table_at_the_same_time(shares_one_store: bool, tmp_path: Path) -> None:
    save_count = 25
    clock = FakeClock()
    shared_store = _store(tmp_path, clock)
    start_together = threading.Barrier(2)

    def write(writer_index: int) -> list[Sighting]:
        store = shared_store if shares_one_store else _store(tmp_path, clock)
        domain_name = DomainName(f"writer{writer_index}.example.com")
        batches = [
            [
                _sighting(DAY_START + timedelta(minutes=save_index, seconds=row), domain_name=domain_name)
                for row in range(3)
            ]
            for save_index in range(save_count)
        ]
        start_together.wait()
        for batch in batches:
            store.save(batch)
        return [sighting for batch in batches for sighting in batch]

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(write, writer_index) for writer_index in range(2)]
        saved = [sighting for future in futures for sighting in future.result()]

    assert Counter(_store(tmp_path).find_all()) == Counter(saved)
    assert len(_data_files(tmp_path)) == 2 * save_count


def test_ten_thousand_records_save_and_load_well_within_a_few_seconds(tmp_path: Path) -> None:
    sightings = [
        _sighting(
            DAY_START + timedelta(seconds=17 * index),
            domain_name=DomainName(f"login{index}.example.com"),
            source=SightingSource.PHISHUNT,
        )
        for index in range(10_000)
    ]
    store = _store(tmp_path)

    started_at = time.perf_counter()
    store.save(sightings)
    saved_at = time.perf_counter()
    found = store.find_all()
    loaded_at = time.perf_counter()

    assert found == sightings
    assert saved_at - started_at < 2.0
    assert loaded_at - saved_at < 2.0


@pytest.mark.skipif(not Path("/proc/self/task").is_dir(), reason="counts threads through Linux /proc")
def test_reads_from_many_stores_leave_no_database_threads_behind(tmp_path: Path) -> None:
    stores = [_store(tmp_path / f"store-{number}") for number in range(6)]
    for store in stores:
        store.save([_sighting(FakeClock().now())])
    stores[0].find_all()
    thread_count_before = len(list(Path("/proc/self/task").iterdir()))

    for store in stores:
        store.find_all()
        store.find_since(FakeClock().now())

    assert len(list(Path("/proc/self/task").iterdir())) <= thread_count_before
