from abc import ABC, abstractmethod


class StorageMeter(ABC):
    """Measures how much the data folder holds and how much disk space is left."""

    @abstractmethod
    def measure_data_bytes(self) -> int: ...

    @abstractmethod
    def measure_free_bytes(self) -> int: ...
