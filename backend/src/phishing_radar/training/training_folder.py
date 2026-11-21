import hashlib
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.scoring.risk_model_metadata import InputFile
from phishing_radar.training.feed_domain_name_file import FEED_DOMAIN_NAMES_FILE_NAME, FeedDomainNameFile
from phishing_radar.training.phiusiil_url_file import PHIUSIIL_ARCHIVE_NAME, PhiusiilUrlFile
from phishing_radar.training.training_set_builder import TrainingSet, TrainingSetBuilder
from phishing_radar.training.tranco_archive import (
    TRANCO_ARCHIVE_NAME,
    TRANCO_LIST_ID_FILE_NAME,
    TrancoArchive,
)

_LOGGER: Final = logging.getLogger(__name__)
_HASH_CHUNK_BYTES: Final = 1 << 20
_MAX_LIST_ID_LENGTH: Final = 32


@dataclass(frozen=True, slots=True, kw_only=True)
class TrainingSources:
    """The training set read from a folder, with each input file's SHA-256 and the Tranco list id."""

    training_set: TrainingSet
    input_files: tuple[InputFile, ...]
    tranco_list_id: str | None


class TrainingFolder:
    """The datasets in one training folder."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder

    def read(self, builder: TrainingSetBuilder, *, tranco_row_limit: int) -> TrainingSources:
        phiusiil_path = self._folder / PHIUSIIL_ARCHIVE_NAME
        tranco_path = self._folder / TRANCO_ARCHIVE_NAME
        feed_path = self._folder / FEED_DOMAIN_NAMES_FILE_NAME
        feed_file = FeedDomainNameFile(feed_path)
        readings = [PhiusiilUrlFile(phiusiil_path).read()]
        tranco_reading, popular_names = TrancoArchive(tranco_path).read(tranco_row_limit)
        readings.append(tranco_reading)
        input_paths = [phiusiil_path, tranco_path]
        if feed_file.exists():
            readings.append(feed_file.read())
            input_paths.append(feed_path)
        else:
            _LOGGER.warning(
                "No %s in %s: reading without feed names", FEED_DOMAIN_NAMES_FILE_NAME, self._folder
            )
        return TrainingSources(
            training_set=builder.build(readings, popular_names),
            input_files=tuple(
                InputFile(file_name=path.name, sha256=_hash_file(path)) for path in input_paths
            ),
            tranco_list_id=_read_list_id(self._folder / TRANCO_LIST_ID_FILE_NAME),
        )


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(_HASH_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def _read_list_id(path: Path) -> str | None:
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8").strip()
    if not text.isalnum() or len(text) > _MAX_LIST_ID_LENGTH:
        raise ConfigurationError(f"the Tranco list id in {path} must be a short alphanumeric code")
    return text
