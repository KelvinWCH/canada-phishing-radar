import logging
from pathlib import Path
from typing import Final

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError

DEFAULT_MAX_RANK: Final = 100_000
_LOGGER: Final = logging.getLogger(__name__)


class TrancoPopularDomainList:
    """Reads the top-ranked domain names from a Tranco CSV file of ``rank,domain`` lines (no header)."""

    def __init__(self, csv_path: Path, *, max_rank: int = DEFAULT_MAX_RANK) -> None:
        if max_rank < 1:
            raise ConfigurationError(f"max_rank must be at least 1, got {max_rank}")
        self._csv_path = csv_path
        self._max_rank = max_rank

    def load(self) -> frozenset[DomainName]:
        if not self._csv_path.exists():
            _LOGGER.warning(
                "Tranco list not found at %s; popular domain names will not be skipped", self._csv_path
            )
            return frozenset()
        domain_names: set[DomainName] = set()
        skipped_line_count = 0
        try:
            with self._csv_path.open(encoding="utf-8") as csv_file:
                for line in csv_file:
                    if not line.strip():
                        continue
                    try:
                        domain_name = _parse_line(line, max_rank=self._max_rank)
                    except InvalidValueError:
                        skipped_line_count += 1
                        continue
                    if domain_name is not None:
                        domain_names.add(domain_name)
        except (OSError, UnicodeDecodeError) as error:
            raise ConfigurationError(f"cannot read the Tranco list at {self._csv_path}") from error
        _LOGGER.info(
            "Loaded %d popular domain names from %s (%d lines skipped)",
            len(domain_names),
            self._csv_path,
            skipped_line_count,
        )
        return frozenset(domain_names)


def _parse_line(line: str, *, max_rank: int) -> DomainName | None:
    rank_text, separator, domain_text = line.strip().partition(",")
    if not separator or not rank_text.isascii() or not rank_text.isdigit():
        raise InvalidValueError(f"not a rank,domain line: {line[:40]!r}")
    if int(rank_text) > max_rank:
        return None
    return DomainName.parse(domain_text)
