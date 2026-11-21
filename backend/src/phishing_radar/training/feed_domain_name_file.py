import ipaddress
from pathlib import Path
from typing import Final

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.training.training_example import SourceReading, TrainingExample, TrainingSource

FEED_DOMAIN_NAMES_FILE_NAME: Final = "feed-domain-names.txt"
_COMMENT_START: Final = "#"


class FeedDomainNameFile:
    """A text file of domain names that public phishing feeds listed: one per line, ``#`` starts a comment."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def exists(self) -> bool:
        return self._path.is_file()

    def read(self) -> SourceReading:
        examples: list[TrainingExample] = []
        rows_read = ip_hosts_skipped = unparseable_rows_skipped = 0
        try:
            lines = self._path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError) as error:
            raise ConfigurationError(f"cannot read the feed domain names at {self._path}") from error
        for line in lines:
            text = line.split(_COMMENT_START, 1)[0].strip()
            if not text:
                continue
            rows_read += 1
            if _is_ip_address(text):
                ip_hosts_skipped += 1
                continue
            try:
                domain_name = DomainName.parse(text)
            except InvalidValueError:
                unparseable_rows_skipped += 1
                continue
            examples.append(
                TrainingExample(
                    domain_name=domain_name, is_phishing=True, source=TrainingSource.PHISHING_FEEDS
                )
            )
        return SourceReading(
            source=TrainingSource.PHISHING_FEEDS,
            examples=tuple(examples),
            rows_read=rows_read,
            ip_hosts_skipped=ip_hosts_skipped,
            unparseable_rows_skipped=unparseable_rows_skipped,
        )


def _is_ip_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return False
    return True
