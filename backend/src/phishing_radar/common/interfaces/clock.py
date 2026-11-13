from abc import ABC, abstractmethod
from datetime import datetime


class Clock(ABC):
    """Tells the current time as a timezone-aware UTC datetime."""

    @abstractmethod
    def now(self) -> datetime: ...
