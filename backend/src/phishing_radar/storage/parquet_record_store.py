import logging
from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Final, override

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_utc
from phishing_radar.storage.duckdb_table_reader import READ_PARQUET_SQL, DuckdbTableReader, quote_identifier
from phishing_radar.storage.interfaces.compactable_store import CompactableStore
from phishing_radar.storage.interfaces.record_store import RecordStore
from phishing_radar.storage.parquet_table import ParquetTable
from phishing_radar.storage.record_codec import RecordCodec, Row

SINCE_PARAMETER: Final = "since"
_LOGGER: Final = logging.getLogger(__name__)


class ParquetRecordStore[T](RecordStore[T], CompactableStore):
    """Saves records of one type to Parquet through a codec, and reads them back oldest first."""

    def __init__(self, codec: RecordCodec[T], *, data_folder: Path, clock: Clock) -> None:
        self._codec = codec
        self._table = ParquetTable(codec.table_definition, data_folder=data_folder, clock=clock)
        self._reader = DuckdbTableReader(self._table)
        self._skipped_row_count = 0
        definition = codec.table_definition
        columns = ", ".join(quote_identifier(name) for name in definition.column_names)
        time_column = quote_identifier(definition.time_column)
        select_sql = f"SELECT {columns} FROM {READ_PARQUET_SQL}"  # noqa: S608
        order_sql = f"ORDER BY {time_column}, filename, file_row_number"
        self._find_all_sql = f"{select_sql} {order_sql}"
        self._find_since_sql = f"{select_sql} WHERE {time_column} >= ${SINCE_PARAMETER} {order_sql}"

    @property
    def skipped_row_count(self) -> int:
        return self._skipped_row_count

    @override
    def save(self, records: Sequence[T]) -> None:
        rows_by_day: defaultdict[date, list[Row]] = defaultdict(list)
        for record in records:
            rows_by_day[_utc_day(self._codec.time_of(record))].append(self._codec.encode(record))
        for day in sorted(rows_by_day):
            self._table.append(day, rows_by_day[day])

    @override
    def find_since(self, since: datetime) -> list[T]:
        require_utc(since, field_name="since")
        return self.find_by_sql(self._find_since_sql, {SINCE_PARAMETER: since}, first_day=_utc_day(since))

    @override
    def find_all(self) -> list[T]:
        return self.find_by_sql(self._find_all_sql, {})

    def find_by_sql(
        self, sql: str, parameters: Mapping[str, object], *, first_day: date | None = None
    ) -> list[T]:
        records: list[T] = []
        skipped_row_count = 0
        for row in self._reader.read_rows(sql, parameters, first_day=first_day):
            try:
                records.append(self._codec.decode(row))
            except (InvalidValueError, ValueError):
                skipped_row_count += 1
        self._skipped_row_count = skipped_row_count
        if skipped_row_count:
            _LOGGER.warning(
                "Skipped %d invalid rows in %s", skipped_row_count, self._codec.table_definition.name
            )
        return records

    def compact(self, day: date) -> int:
        return self._table.compact(day)

    @override
    def compact_finished_days(self) -> int:
        return self._table.compact_finished_days()


def _utc_day(moment: datetime) -> date:
    return moment.astimezone(UTC).date()
