import hashlib
from pathlib import Path

import pytest

from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.training.feed_domain_name_file import FEED_DOMAIN_NAMES_FILE_NAME
from phishing_radar.training.phiusiil_url_file import PHIUSIIL_ARCHIVE_NAME
from phishing_radar.training.training_folder import TrainingFolder
from phishing_radar.training.training_set_builder import TrainingSetBuilder
from phishing_radar.training.tranco_archive import TRANCO_ARCHIVE_NAME, TRANCO_LIST_ID_FILE_NAME
from tests.examples.risk_model_examples import TRANCO_LIST_ID, write_training_folder


def _builder(public_suffix_list: PublicSuffixList) -> TrainingSetBuilder:
    return TrainingSetBuilder(public_suffix_list, frozenset(), seed=7, validation_share=0.15, test_share=0.15)


def test_reading_hashes_every_input_file_in_reading_order(
    tmp_path: Path, fictional_public_suffix_list: PublicSuffixList
) -> None:
    folder = write_training_folder(tmp_path)

    sources = TrainingFolder(folder).read(_builder(fictional_public_suffix_list), tranco_row_limit=150)

    assert [input_file.file_name for input_file in sources.input_files] == [
        PHIUSIIL_ARCHIVE_NAME,
        TRANCO_ARCHIVE_NAME,
        FEED_DOMAIN_NAMES_FILE_NAME,
    ]
    assert (
        sources.input_files[0].sha256
        == hashlib.sha256((folder / PHIUSIIL_ARCHIVE_NAME).read_bytes()).hexdigest()
    )
    assert sources.tranco_list_id == TRANCO_LIST_ID
    assert sum(len(examples) for examples in sources.training_set.examples_by_split.values()) > 0


def test_reading_without_feed_names_or_a_list_id_still_works(
    tmp_path: Path, fictional_public_suffix_list: PublicSuffixList
) -> None:
    folder = write_training_folder(tmp_path, with_feed_names=False)
    (folder / TRANCO_LIST_ID_FILE_NAME).unlink()

    sources = TrainingFolder(folder).read(_builder(fictional_public_suffix_list), tranco_row_limit=150)

    assert [input_file.file_name for input_file in sources.input_files] == [
        PHIUSIIL_ARCHIVE_NAME,
        TRANCO_ARCHIVE_NAME,
    ]
    assert sources.tranco_list_id is None


def test_a_list_id_that_is_not_a_short_code_is_refused(
    tmp_path: Path, fictional_public_suffix_list: PublicSuffixList
) -> None:
    folder = write_training_folder(tmp_path)
    (folder / TRANCO_LIST_ID_FILE_NAME).write_text("../../etc\n", encoding="utf-8")

    with pytest.raises(ConfigurationError, match="Tranco list id"):
        TrainingFolder(folder).read(_builder(fictional_public_suffix_list), tranco_row_limit=150)
