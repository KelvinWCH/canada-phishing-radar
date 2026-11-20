import dataclasses
import json
from pathlib import Path

import pytest

from phishing_radar.brand_matching.brand_reference_file import (
    MATCHER_VERSION_PREFIX,
    REFERENCE_FILE_NAME,
    BrandReferenceFile,
    DefaultPageEmbedding,
    ReferenceEmbedding,
    UnbrandedEmbedding,
    matcher_version_for,
)
from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind

THRESHOLDS = MatchThresholds(
    min_similarity=0.75, min_margin_over_unbranded=0.15, min_margin_over_next_brand=0.08
)
REFERENCES = (
    ReferenceEmbedding(brand_id="example-bank", source="urlscan:one", embedding=(0.6, 0.8)),
    ReferenceEmbedding(brand_id="maple-trust", source="urlscan:two", embedding=(1.0, 0.0)),
)
UNBRANDED_PAGES = (UnbrandedEmbedding(source="capture:0123456789abcdef", embedding=(0.0, 1.0)),)
DEFAULT_PAGE_THRESHOLDS = dataclasses.replace(THRESHOLDS, min_default_page_similarity=0.9)
DEFAULT_PAGES = (
    DefaultPageEmbedding(
        source="capture:fedcba9876543210",
        kind=DefaultPageKind.PARKED,
        product_name="Sedo",
        embedding=(0.8, 0.6),
    ),
)
KNOWN_MATCHER_VERSION = "clip-b32-b0aa19c26013"


def _reference_file(
    *,
    references: tuple[ReferenceEmbedding, ...] = REFERENCES,
    unbranded_pages: tuple[UnbrandedEmbedding, ...] = UNBRANDED_PAGES,
    default_pages: tuple[DefaultPageEmbedding, ...] = DEFAULT_PAGES,
    thresholds: MatchThresholds = DEFAULT_PAGE_THRESHOLDS,
) -> BrandReferenceFile:
    return BrandReferenceFile(
        schema_version=2,
        matcher_version="clip-b32-000000000000",
        encoder_sha256="ab" * 32,
        built_at="2026-12-10T00:00:00+00:00",
        thresholds=thresholds,
        references=references,
        unbranded_pages=unbranded_pages,
        default_pages=default_pages,
    )


def test_a_written_file_reads_back_the_same(tmp_path: Path) -> None:
    reference_file = _reference_file()

    path = reference_file.write(tmp_path / "models")

    assert path == tmp_path / "models" / REFERENCE_FILE_NAME
    assert BrandReferenceFile.read(tmp_path / "models") == reference_file
    assert reference_file.default_pages[0].default_page == DefaultPage(
        kind=DefaultPageKind.PARKED, product_name="Sedo"
    )
    assert path.stat().st_mode & 0o777 == 0o644
    assert [entry.name for entry in (tmp_path / "models").iterdir()] == [REFERENCE_FILE_NAME]


def test_a_missing_file_turns_matching_off(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="no readable brand reference file"):
        BrandReferenceFile.read(tmp_path)


def test_a_file_from_before_default_pages_is_refused_until_rebuilt(tmp_path: Path) -> None:
    content = json.loads(_reference_file(default_pages=(), thresholds=THRESHOLDS).model_dump_json())
    content["schema_version"] = 1
    del content["default_pages"]
    del content["thresholds"]["min_default_page_similarity"]
    (tmp_path / REFERENCE_FILE_NAME).write_text(json.dumps(content))

    with pytest.raises(ConfigurationError, match="no readable brand reference file"):
        BrandReferenceFile.read(tmp_path)


def test_default_pages_need_their_cut_off(tmp_path: Path) -> None:
    _reference_file(thresholds=THRESHOLDS).write(tmp_path)

    with pytest.raises(ConfigurationError, match="min_default_page_similarity"):
        BrandReferenceFile.read(tmp_path)


def test_a_file_with_unknown_fields_is_refused(tmp_path: Path) -> None:
    content = json.loads(_reference_file().model_dump_json())
    content["quantization"] = "int8"
    (tmp_path / REFERENCE_FILE_NAME).write_text(json.dumps(content))

    with pytest.raises(ConfigurationError):
        BrandReferenceFile.read(tmp_path)


@pytest.mark.parametrize(
    "reference_file",
    [
        pytest.param(_reference_file(references=()), id="no-references"),
        pytest.param(
            _reference_file(
                unbranded_pages=(UnbrandedEmbedding(source="capture:x", embedding=(1.0, 0.0, 0.0)),)
            ),
            id="mixed-sizes",
        ),
        pytest.param(
            _reference_file(
                default_pages=(
                    DefaultPageEmbedding(
                        source="capture:x", kind=DefaultPageKind.ERROR, product_name=None, embedding=(1.0,)
                    ),
                )
            ),
            id="a-default-page-of-another-size",
        ),
    ],
)
def test_a_file_without_references_or_with_mixed_sizes_is_refused(
    tmp_path: Path, reference_file: BrandReferenceFile
) -> None:
    reference_file.write(tmp_path)

    with pytest.raises(ConfigurationError, match="one size"):
        BrandReferenceFile.read(tmp_path)


def test_thresholds_must_be_in_range() -> None:
    with pytest.raises(InvalidValueError, match="min_similarity"):
        MatchThresholds(min_similarity=1.5, min_margin_over_unbranded=0.1, min_margin_over_next_brand=0.1)
    with pytest.raises(InvalidValueError, match="min_default_page_similarity"):
        dataclasses.replace(THRESHOLDS, min_default_page_similarity=1.2)


def test_a_page_named_other_than_kind_colon_id_is_refused(tmp_path: Path) -> None:
    (tmp_path / REFERENCE_FILE_NAME).write_text(
        _reference_file().model_dump_json().replace('"urlscan:', '"URLSCAN '), encoding="utf-8"
    )

    with pytest.raises(ConfigurationError, match="no readable brand reference file"):
        BrandReferenceFile.read(tmp_path)


def test_the_matcher_version_of_a_known_file_never_changes() -> None:
    assert (
        matcher_version_for(
            encoder_sha256="ab" * 32,
            thresholds=THRESHOLDS,
            references=REFERENCES,
            unbranded_pages=UNBRANDED_PAGES,
            default_pages=(),
        )
        == KNOWN_MATCHER_VERSION
    )


def test_the_matcher_version_changes_with_the_encoder_thresholds_and_every_page() -> None:
    def version(**changes: object) -> str:
        arguments: dict[str, object] = {
            "encoder_sha256": "ab" * 32,
            "thresholds": THRESHOLDS,
            "references": REFERENCES,
            "unbranded_pages": UNBRANDED_PAGES,
            "default_pages": DEFAULT_PAGES,
            **changes,
        }
        return matcher_version_for(**arguments)  # type: ignore[arg-type]

    versions = {
        version(),
        version(encoder_sha256="cd" * 32),
        version(thresholds=dataclasses.replace(THRESHOLDS, min_similarity=0.8)),
        version(thresholds=DEFAULT_PAGE_THRESHOLDS),
        version(references=REFERENCES[:1]),
        version(unbranded_pages=()),
        version(default_pages=()),
        version(default_pages=(DEFAULT_PAGES[0].model_copy(update={"kind": DefaultPageKind.ERROR}),)),
    }

    assert len(versions) == 8
    assert version() == version()
    assert all(entry.startswith(MATCHER_VERSION_PREFIX) and len(entry) == 21 for entry in versions)
