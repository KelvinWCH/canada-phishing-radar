from collections.abc import Iterator, Mapping
from datetime import date
from typing import Final

import duckdb
import pyarrow as pa

from phishing_radar.storage.parquet_table import ParquetTable

READ_PARQUET_SQL: Final = (
    "read_parquet($files, filename = true, file_row_number = true, hive_partitioning = false)"
)

FILES_PARAMETER: Final = "files"
MAX_READ_ATTEMPTS: Final = 5
ROW_BATCH_SIZE: Final = 10_000
DUCKDB_THREAD_COUNT: Final = 2
DUCKDB_MEMORY_LIMIT: Final = "512MB"


def quote_identifier(name: str) -> str:
    """A column name quoted for DuckDB SQL."""
    return '"' + name.replace('"', '""') + '"'


class DuckdbTableReader:
    """Reads rows from a Parquet table with DuckDB SQL that selects from ``READ_PARQUET_SQL``."""

    def __init__(self, table: ParquetTable) -> None:
        self._table = table

    def read_rows(
        self, sql: str, parameters: Mapping[str, object], *, first_day: date | None = None
    ) -> Iterator[dict[str, object]]:
        attempts_left = MAX_READ_ATTEMPTS
        while True:
            paths = self._table.find_readable_files(first_day)
            if not paths:
                return iter(())
            try:
                arrow_table = self._query(sql, {**parameters, FILES_PARAMETER: [str(path) for path in paths]})
            except duckdb.IOException:
                attempts_left -= 1
                if not attempts_left or all(path.exists() for path in paths):
                    raise
            else:
                return _rows_of(arrow_table)

    def _query(self, sql: str, parameters: dict[str, object]) -> pa.Table:
        connection = _connect()
        try:
            arrow_table: pa.Table = connection.sql(sql, params=parameters).to_arrow_table()
        finally:
            connection.close()
        return arrow_table


def _connect() -> duckdb.DuckDBPyConnection:
    connection = duckdb.connect(
        ":memory:",
        config={
            "threads": DUCKDB_THREAD_COUNT,
            "memory_limit": DUCKDB_MEMORY_LIMIT,
            "autoinstall_known_extensions": False,
            "autoload_known_extensions": False,
        },
    )
    connection.execute("SET TimeZone = 'UTC'")
    return connection


def _rows_of(arrow_table: pa.Table) -> Iterator[dict[str, object]]:
    for batch in arrow_table.to_batches(max_chunksize=ROW_BATCH_SIZE):
        yield from batch.to_pylist()
