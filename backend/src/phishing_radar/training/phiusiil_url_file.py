import csv
import io
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.training.training_example import SourceReading, TrainingExample, TrainingSource

PHIUSIIL_ARCHIVE_NAME: Final = "phiusiil.zip"
PHIUSIIL_MEMBER_NAME: Final = "PhiUSIIL_Phishing_URL_Dataset.csv"
URL_COLUMN: Final = "URL"
DOMAIN_COLUMN: Final = "Domain"
LABEL_COLUMN: Final = "label"
PHISHING_LABEL: Final = "0"
LEGITIMATE_LABEL: Final = "1"


class PhiusiilUrlFile:
    """The PhiUSIIL zip archive."""

    def __init__(self, archive_path: Path) -> None:
        self._archive_path = archive_path

    def read(self) -> SourceReading:
        examples: list[TrainingExample] = []
        rows_read = ip_hosts_skipped = unparseable_rows_skipped = mismatch_count = 0
        try:
            with (
                zipfile.ZipFile(self._archive_path) as archive,
                archive.open(PHIUSIIL_MEMBER_NAME) as member,
            ):
                reader = csv.DictReader(io.TextIOWrapper(member, encoding="utf-8-sig", newline=""))
                _check_columns(reader.fieldnames)
                for row in reader:
                    rows_read += 1
                    try:
                        url = Url.parse(row[URL_COLUMN])
                        is_phishing = _read_label(row[LABEL_COLUMN])
                    except InvalidValueError:
                        unparseable_rows_skipped += 1
                        continue
                    if url.domain_name is None:
                        ip_hosts_skipped += 1
                        continue
                    if url.domain_name.value != row[DOMAIN_COLUMN].strip().rstrip(".").lower():
                        mismatch_count += 1
                    examples.append(
                        TrainingExample(
                            domain_name=url.domain_name,
                            is_phishing=is_phishing,
                            source=TrainingSource.PHIUSIIL,
                        )
                    )
        except (OSError, KeyError, zipfile.BadZipFile, UnicodeDecodeError, csv.Error) as error:
            raise ConfigurationError(f"cannot read the PhiUSIIL archive at {self._archive_path}") from error
        return SourceReading(
            source=TrainingSource.PHIUSIIL,
            examples=tuple(examples),
            rows_read=rows_read,
            ip_hosts_skipped=ip_hosts_skipped,
            unparseable_rows_skipped=unparseable_rows_skipped,
            host_mismatch_count=mismatch_count,
        )


def _check_columns(field_names: Sequence[str] | None) -> None:
    if field_names is None or not {URL_COLUMN, DOMAIN_COLUMN, LABEL_COLUMN} <= set(field_names):
        raise ConfigurationError(f"the PhiUSIIL file needs {URL_COLUMN}, {DOMAIN_COLUMN} and {LABEL_COLUMN}")


def _read_label(text: str) -> bool:
    if text == PHISHING_LABEL:
        return True
    if text == LEGITIMATE_LABEL:
        return False
    raise InvalidValueError(f"unknown PhiUSIIL label {text[:10]!r}")
