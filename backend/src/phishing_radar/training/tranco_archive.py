import io
import zipfile
from pathlib import Path
from typing import Final

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.training.training_example import SourceReading, TrainingExample, TrainingSource

TRANCO_ARCHIVE_NAME: Final = "tranco-top-1m.csv.zip"
TRANCO_MEMBER_NAME: Final = "top-1m.csv"
TRANCO_LIST_ID_FILE_NAME: Final = "tranco-list-id.txt"


class TrancoArchive:
    """The Tranco zip archive of ``rank,domain`` lines (no header), read in memory."""

    def __init__(self, archive_path: Path) -> None:
        self._archive_path = archive_path

    def read(self, row_limit: int) -> tuple[SourceReading, frozenset[DomainName]]:
        if row_limit < 1:
            raise ConfigurationError(f"the Tranco row limit must be at least 1, got {row_limit}")
        examples: list[TrainingExample] = []
        listed_names: set[DomainName] = set()
        rows_read = unparseable_rows_skipped = 0
        try:
            with zipfile.ZipFile(self._archive_path) as archive, archive.open(TRANCO_MEMBER_NAME) as member:
                for line in io.TextIOWrapper(member, encoding="utf-8"):
                    if not line.strip():
                        continue
                    rank, domain_name = _parse_line(line)
                    is_within_limit = rank is None or rank <= row_limit
                    rows_read += is_within_limit
                    if domain_name is None:
                        unparseable_rows_skipped += is_within_limit
                        continue
                    listed_names.add(domain_name)
                    if is_within_limit:
                        examples.append(
                            TrainingExample(
                                domain_name=domain_name, is_phishing=False, source=TrainingSource.TRANCO
                            )
                        )
        except (OSError, KeyError, zipfile.BadZipFile, UnicodeDecodeError) as error:
            raise ConfigurationError(f"cannot read the Tranco archive at {self._archive_path}") from error
        reading = SourceReading(
            source=TrainingSource.TRANCO,
            examples=tuple(examples),
            rows_read=rows_read,
            unparseable_rows_skipped=unparseable_rows_skipped,
        )
        return reading, frozenset(listed_names)


def _parse_line(line: str) -> tuple[int | None, DomainName | None]:
    rank_text, separator, domain_text = line.strip().partition(",")
    rank = int(rank_text) if rank_text.isascii() and rank_text.isdigit() else None
    if not separator or rank is None:
        return rank, None
    try:
        return rank, DomainName.parse(domain_text)
    except InvalidValueError:
        return rank, None
