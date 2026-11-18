from collections.abc import Callable, Sequence
from datetime import datetime
from typing import override

from phishing_radar.storage.interfaces.record_store import RecordStore


class InMemoryRecordStore[T](RecordStore[T]):
    """Keeps records in memory, ordered by the time field that ``time_of`` reads."""

    def __init__(self, time_of: Callable[[T], datetime]) -> None:
        self._time_of = time_of
        self._records: list[T] = []

    @override
    def save(self, records: Sequence[T]) -> None:
        self._records.extend(records)
        self._records.sort(key=self._time_of)

    @override
    def find_since(self, since: datetime) -> list[T]:
        return [record for record in self._records if self._time_of(record) >= since]

    @override
    def find_all(self) -> list[T]:
        return list(self._records)
