import hashlib
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import override

from phishing_radar.certificates.interfaces.certificate_log import CertificateLog, CertificateLogTile
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import SourceUnavailableError

type NamesForTile = Callable[[int], list[str]]


class FakeCertificateLog(CertificateLog):
    """Tile ``n`` starts ``n`` seconds after ``first_logged_at`` and holds one certificate per name."""

    def __init__(
        self,
        *,
        first_logged_at: datetime,
        tile_count: int,
        names_for_tile: NamesForTile,
        failing_tile_indexes: frozenset[int] = frozenset(),
    ) -> None:
        self._first_logged_at = first_logged_at
        self._tile_count = tile_count
        self._names_for_tile = names_for_tile
        self._failing_tile_indexes = failing_tile_indexes
        self.read_tile_indexes: list[int] = []

    @property
    @override
    def log_name(self) -> str:
        return "Example Log"

    @override
    def find_full_tile_count(self) -> int:
        return self._tile_count

    @override
    def read_tile(self, tile_index: int) -> CertificateLogTile:
        self.read_tile_indexes.append(tile_index)
        if tile_index in self._failing_tile_indexes:
            raise SourceUnavailableError(f"tile {tile_index} is unavailable")
        logged_at = self._first_logged_at + timedelta(seconds=tile_index)
        certificates = [
            Certificate(
                fingerprint=hashlib.sha256(f"{tile_index}|{name}".encode()).hexdigest(),
                domain_names=frozenset({DomainName.parse(name)}),
                issuer_name="Example CA",
                not_before=None,
                not_after=None,
                seen_at=logged_at,
                log_name=self.log_name,
            )
            for name in self._names_for_tile(tile_index)
        ]
        return CertificateLogTile(
            tile_index=tile_index,
            first_logged_at=logged_at,
            entry_count=max(len(certificates), 1),
            certificates=certificates,
        )
