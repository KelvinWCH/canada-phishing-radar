from abc import ABC, abstractmethod
from collections.abc import Sequence
from datetime import datetime


class RecordStore[T](ABC):
    """Saves records of one type and reads them back."""

    @abstractmethod
    def save(self, records: Sequence[T]) -> None: ...

    @abstractmethod
    def find_since(self, since: datetime) -> list[T]: ...

    @abstractmethod
    def find_all(self) -> list[T]: ...
