from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime

from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_utc


@dataclass(frozen=True, slots=True, kw_only=True)
class CertificateLogTile:
    """One tile of a log: when its first entry was logged, how many entries it holds and their certificates.

    ``certificates`` leaves out entries whose names aren't domain names, so it can be shorter than
    ``entry_count``. Each certificate's ``seen_at`` is the time the log added it.
    """

    tile_index: int
    first_logged_at: datetime
    entry_count: int
    certificates: list[Certificate]

    def __post_init__(self) -> None:
        require_utc(self.first_logged_at, field_name="first_logged_at")
        if self.tile_index < 0 or self.entry_count < len(self.certificates):
            raise InvalidValueError("a tile's index can't be negative or hold more certificates than entries")


class CertificateLog(ABC):
    """A log whose entries can be read in tiles of a fixed size, in the order the log added them."""

    @property
    @abstractmethod
    def log_name(self) -> str: ...

    @abstractmethod
    def find_full_tile_count(self) -> int: ...

    @abstractmethod
    def read_tile(self, tile_index: int) -> CertificateLogTile: ...
