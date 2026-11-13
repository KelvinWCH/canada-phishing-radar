from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from datetime import date, datetime

from phishing_radar.storage.table_definition import TableDefinition

type CellValue = (
    str | int | float | bool | date | datetime | Sequence[CellValue] | Mapping[str, CellValue] | None
)

type Row = Mapping[str, CellValue]


class RecordCodec[T](ABC):
    """Turns one record type into Parquet rows and back."""

    @property
    @abstractmethod
    def table_definition(self) -> TableDefinition: ...

    @abstractmethod
    def time_of(self, record: T) -> datetime: ...

    @abstractmethod
    def encode(self, record: T) -> Row: ...

    @abstractmethod
    def decode(self, row: Mapping[str, object]) -> T: ...
