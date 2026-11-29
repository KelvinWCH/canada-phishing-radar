import dataclasses
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq
import pytest

from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.evidence.models.evidence import parse_capture_id
from phishing_radar.storage.parquet_record_store import ParquetRecordStore
from phishing_radar.storage.parquet_table import REPLACED_FILES_KEY, SCHEMA_VERSION_KEY, ParquetTable
from phishing_radar.storage.record_codec import CellValue, Row
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)
from phishing_radar.storage.unsupported_schema_version_error import UnsupportedSchemaVersionError
from phishing_radar.storage.visual_brand_check_codec import (
    BRAND_CLOSENESS_TYPE,
    RESEMBLANCE_MAP_TYPE,
    VISUAL_BRAND_CHECKS_TABLE,
    VisualBrandCheckCodec,
)
from phishing_radar.storage.visual_brand_check_upgrade import upgrade_visual_brand_checks
from tests.fakes.fake_clock import FakeClock
from tests.fakes.visual_closeness_examples import closeness_at

FIRST_DAY = date(2026, 12, 7)
SECOND_DAY = date(2026, 12, 8)
VERSION_2_TABLE = TableDefinition(
    name=VISUAL_BRAND_CHECKS_TABLE.name,
    schema_version=2,
    schema=pa.schema(
        [
            required_field("capture_id", pa.string()),
            required_field("candidate_id", pa.string()),
            required_field("checked_at", UTC_TIMESTAMP_TYPE),
            required_field("matcher_version", pa.string()),
            required_field(
                "closeness",
                pa.struct(
                    [
                        required_field("brands", pa.list_(BRAND_CLOSENESS_TYPE)),
                        nullable_field("unbranded_similarity_ratio", pa.float64()),
                        nullable_field("unbranded_source", pa.string()),
                        required_field(
                            "thresholds",
                            pa.struct(
                                [
                                    required_field("min_similarity", pa.float64()),
                                    required_field("min_margin_over_unbranded", pa.float64()),
                                    required_field("min_margin_over_next_brand", pa.float64()),
                                ]
                            ),
                        ),
                    ]
                ),
            ),
            nullable_field("resemblance_map", RESEMBLANCE_MAP_TYPE),
        ]
    ),
    time_column="checked_at",
)


def _check(index: int, day: date, similarity: float) -> VisualBrandCheck:
    closeness = closeness_at(similarity)
    return VisualBrandCheck(
        capture_id=parse_capture_id(f"{index:016x}"),
        candidate_id=CandidateId(f"{index:012x}"),
        checked_at=datetime(day.year, day.month, day.day, 12, tzinfo=UTC) + timedelta(minutes=index),
        matcher_version="clip-b32-0a1b2c3d4e5f",
        closeness=dataclasses.replace(
            closeness, thresholds=dataclasses.replace(closeness.thresholds, min_default_page_similarity=None)
        ),
    )


def _version_2_row(check: VisualBrandCheck) -> Row:
    row = VisualBrandCheckCodec().encode(check)
    closeness = row["closeness"]
    assert isinstance(closeness, Mapping)
    thresholds = closeness["thresholds"]
    assert isinstance(thresholds, Mapping)
    old_thresholds: dict[str, CellValue] = {
        name: value for name, value in thresholds.items() if name != "min_default_page_similarity"
    }
    old_closeness: dict[str, CellValue] = {
        name: value for name, value in closeness.items() if name != "default_page"
    }
    return {**row, "closeness": {**old_closeness, "thresholds": old_thresholds}}


def _write_version_2(
    data_folder: Path, clock: FakeClock, day: date, checks: Sequence[VisualBrandCheck]
) -> None:
    ParquetTable(VERSION_2_TABLE, data_folder=data_folder, clock=clock).append(
        day, [_version_2_row(check) for check in checks]
    )
    clock.advance(0.001)


def _day_files(data_folder: Path, day: date) -> list[Path]:
    return sorted((data_folder / VISUAL_BRAND_CHECKS_TABLE.name / f"day={day.isoformat()}").glob("*.parquet"))


def _read_all(data_folder: Path, clock: FakeClock) -> list[VisualBrandCheck]:
    return ParquetRecordStore(VisualBrandCheckCodec(), data_folder=data_folder, clock=clock).find_all()


def test_version_2_checks_are_rewritten_in_version_3_and_judge_as_before(tmp_path: Path) -> None:
    clock = FakeClock()
    checks = [_check(1, FIRST_DAY, 0.81), _check(2, FIRST_DAY, 0.6), _check(3, SECOND_DAY, 0.9)]
    _write_version_2(tmp_path, clock, FIRST_DAY, checks[:1])
    _write_version_2(tmp_path, clock, FIRST_DAY, checks[1:2])
    _write_version_2(tmp_path, clock, SECOND_DAY, checks[2:])
    with pytest.raises(UnsupportedSchemaVersionError):
        _read_all(tmp_path, clock)

    upgraded_count = upgrade_visual_brand_checks(tmp_path, clock)

    assert upgraded_count == 3
    upgraded = sorted(_read_all(tmp_path, clock), key=lambda check: check.capture_id)
    assert upgraded == checks
    assert [check.visual_brand_match is not None for check in upgraded] == [True, False, True]
    assert all(check.closeness.default_page is None for check in upgraded)
    first_day_files = _day_files(tmp_path, FIRST_DAY)
    assert len(first_day_files) == 1
    metadata = pq.read_schema(first_day_files[0]).metadata or {}
    assert metadata[SCHEMA_VERSION_KEY] == b"3"
    assert len(metadata[REPLACED_FILES_KEY].split(b"\n")) == 2


def test_running_it_again_rewrites_nothing(tmp_path: Path) -> None:
    clock = FakeClock()
    _write_version_2(tmp_path, clock, FIRST_DAY, [_check(1, FIRST_DAY, 0.81)])
    upgrade_visual_brand_checks(tmp_path, clock)
    files = _day_files(tmp_path, FIRST_DAY)

    assert upgrade_visual_brand_checks(tmp_path, clock) == 0
    assert _day_files(tmp_path, FIRST_DAY) == files


def test_an_old_file_a_crash_left_behind_is_deleted_without_reading_it_twice(tmp_path: Path) -> None:
    clock = FakeClock()
    check = _check(1, FIRST_DAY, 0.81)
    _write_version_2(tmp_path, clock, FIRST_DAY, [check])
    (old_path,) = _day_files(tmp_path, FIRST_DAY)
    old_bytes = old_path.read_bytes()
    upgrade_visual_brand_checks(tmp_path, clock)
    old_path.write_bytes(old_bytes)

    assert upgrade_visual_brand_checks(tmp_path, clock) == 0
    assert not old_path.exists()
    assert _read_all(tmp_path, clock) == [check]


def test_rows_of_old_files_an_old_compaction_replaced_are_read_once(tmp_path: Path) -> None:
    clock = FakeClock()
    checks = [_check(1, FIRST_DAY, 0.81), _check(2, FIRST_DAY, 0.6)]
    _write_version_2(tmp_path, clock, FIRST_DAY, checks[:1])
    _write_version_2(tmp_path, clock, FIRST_DAY, checks[1:])
    old_paths = _day_files(tmp_path, FIRST_DAY)
    old_bytes = [path.read_bytes() for path in old_paths]
    ParquetTable(VERSION_2_TABLE, data_folder=tmp_path, clock=clock).compact(FIRST_DAY)
    for path, content in zip(old_paths, old_bytes, strict=True):
        path.write_bytes(content)

    assert upgrade_visual_brand_checks(tmp_path, clock) == 2
    assert sorted(_read_all(tmp_path, clock), key=lambda check: check.capture_id) == checks
    assert len(_day_files(tmp_path, FIRST_DAY)) == 1


def test_a_file_of_another_version_is_refused(tmp_path: Path) -> None:
    clock = FakeClock()
    _write_version_2(tmp_path, clock, FIRST_DAY, [_check(1, FIRST_DAY, 0.81)])
    (path,) = _day_files(tmp_path, FIRST_DAY)
    table = pq.read_table(path)
    pq.write_table(table.replace_schema_metadata({SCHEMA_VERSION_KEY: b"1"}), path)

    with pytest.raises(UnsupportedSchemaVersionError, match="schema version 1"):
        upgrade_visual_brand_checks(tmp_path, clock)


def test_a_table_with_no_files_needs_nothing(tmp_path: Path) -> None:
    assert upgrade_visual_brand_checks(tmp_path, FakeClock()) == 0
