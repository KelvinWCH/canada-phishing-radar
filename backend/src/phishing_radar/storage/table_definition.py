import re
from dataclasses import dataclass
from typing import Final

import pyarrow as pa

from phishing_radar.common.models.errors import InvalidValueError

UTC_TIMESTAMP_TYPE: Final = pa.timestamp("us", tz="UTC")

DATE_TYPE: Final = pa.date32()

_NAME_PATTERN: Final = re.compile(r"[a-z][a-z0-9_]*")

type ArrowField = pa.Field[pa.DataType]


def required_field(name: str, data_type: pa.DataType) -> ArrowField:
    """A column that never holds null."""
    return pa.field(name, data_type, nullable=False)


def nullable_field(name: str, data_type: pa.DataType) -> ArrowField:
    """A column that may hold null."""
    return pa.field(name, data_type, nullable=True)


@dataclass(frozen=True, slots=True, kw_only=True)
class TableDefinition:
    """The fixed shape of one table, whose files live under ``<data folder>/<name>/``."""

    name: str
    schema_version: int
    schema: pa.Schema
    time_column: str

    def __post_init__(self) -> None:
        if not _NAME_PATTERN.fullmatch(self.name):
            raise InvalidValueError(f"table name must be snake_case: {self.name!r}")
        if self.schema_version < 1:
            raise InvalidValueError("schema versions start at 1")
        for column_name in self.schema.names:
            if not _NAME_PATTERN.fullmatch(column_name):
                raise InvalidValueError(f"column name must be snake_case: {column_name!r}")
        if self.time_column not in self.schema.names:
            raise InvalidValueError(f"time column {self.time_column!r} is not in table {self.name!r}")
        if self.schema.field(self.time_column).type not in (UTC_TIMESTAMP_TYPE, DATE_TYPE):
            raise InvalidValueError("the time column must be a UTC timestamp or a date")
        if self.schema.metadata:
            raise InvalidValueError("a table schema carries no metadata; each file gets its own")

    @property
    def column_names(self) -> list[str]:
        return list(self.schema.names)
