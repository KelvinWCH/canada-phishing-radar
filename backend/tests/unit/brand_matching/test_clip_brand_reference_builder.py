import dataclasses
from pathlib import Path

import pytest

from phishing_radar.brand_matching.brand_reference_file import MATCHER_VERSION_PREFIX
from phishing_radar.brand_matching.clip_brand_reference_builder import (
    EMBEDDING_DECIMALS,
    ClipBrandReferenceBuilder,
    DefaultPageScreenshot,
    ReferenceScreenshot,
    UnbrandedScreenshot,
)
from phishing_radar.brand_matching.clip_screenshot_embedder import ClipScreenshotEmbedder
from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind
from tests.examples.clip_model_files import (
    BLUE,
    GREEN,
    RED,
    TINY_EMBEDDING_SIZE,
    install_tiny_encoder,
    page_png,
)
from tests.fakes.fake_clock import DEFAULT_START, FakeClock

THRESHOLDS = MatchThresholds(
    min_similarity=0.75,
    min_margin_over_unbranded=0.15,
    min_margin_over_next_brand=0.08,
    min_default_page_similarity=0.9,
)
PARKING_PAGE = DefaultPage(kind=DefaultPageKind.PARKED, product_name="ParkLogic")
EXAMPLE_BANK = BrandId("example-bank")
MAPLE_TRUST = BrandId("maple-trust")
REFERENCES = (
    ReferenceScreenshot(brand_id=EXAMPLE_BANK, source="urlscan:red", png_bytes=page_png(background=RED)),
    ReferenceScreenshot(
        brand_id=EXAMPLE_BANK,
        source="urlscan:red-card",
        png_bytes=page_png(boxes=[((40, 20, 280, 180), RED)]),
    ),
    ReferenceScreenshot(brand_id=MAPLE_TRUST, source="urlscan:blue", png_bytes=page_png(background=BLUE)),
)


@pytest.fixture
def builder(tmp_path: Path) -> ClipBrandReferenceBuilder:
    install_tiny_encoder(tmp_path)
    return ClipBrandReferenceBuilder(ClipScreenshotEmbedder(tmp_path, thread_count=1), FakeClock())


def test_a_build_embeds_every_page_and_ties_the_file_to_the_encoder(
    tmp_path: Path, builder: ClipBrandReferenceBuilder
) -> None:
    unbranded = [UnbrandedScreenshot(source="capture:0123456789abcdef", png_bytes=page_png(background=GREEN))]
    default_pages = [
        DefaultPageScreenshot(
            source="capture:fedcba9876543210", default_page=PARKING_PAGE, png_bytes=page_png(background=BLUE)
        )
    ]

    reference_file = builder.build(REFERENCES, unbranded, default_pages, THRESHOLDS)

    metadata = ClipScreenshotEmbedder(tmp_path).read_metadata()
    assert reference_file.encoder_sha256 == metadata.encoder_sha256
    assert reference_file.built_at == DEFAULT_START.isoformat()
    assert reference_file.thresholds == THRESHOLDS
    assert reference_file.matcher_version.startswith(MATCHER_VERSION_PREFIX)
    assert [(entry.brand_id, entry.source) for entry in reference_file.references] == [
        ("example-bank", "urlscan:red"),
        ("example-bank", "urlscan:red-card"),
        ("maple-trust", "urlscan:blue"),
    ]
    assert [entry.source for entry in reference_file.unbranded_pages] == ["capture:0123456789abcdef"]
    assert [(entry.source, entry.default_page) for entry in reference_file.default_pages] == [
        ("capture:fedcba9876543210", PARKING_PAGE)
    ]
    assert reference_file.schema_version == 2
    embeddings = [
        entry.embedding
        for entries in (
            reference_file.references,
            reference_file.unbranded_pages,
            reference_file.default_pages,
        )
        for entry in entries
    ]
    assert all(len(embedding) == 2 * TINY_EMBEDDING_SIZE for embedding in embeddings)
    assert all(round(value, EMBEDDING_DECIMALS) == value for embedding in embeddings for value in embedding)


def test_new_thresholds_give_a_new_matcher_version(builder: ClipBrandReferenceBuilder) -> None:
    first = builder.build(REFERENCES, [], [], THRESHOLDS)
    second = builder.build(REFERENCES, [], [], dataclasses.replace(THRESHOLDS, min_similarity=0.9))

    assert first.matcher_version != second.matcher_version
    assert first.unbranded_pages == ()
    assert first.default_pages == ()


def test_a_build_needs_a_reference(builder: ClipBrandReferenceBuilder) -> None:
    with pytest.raises(ConfigurationError, match="at least one reference"):
        builder.build([], [], [], THRESHOLDS)


def test_default_pages_need_their_cut_off(builder: ClipBrandReferenceBuilder) -> None:
    default_pages = [
        DefaultPageScreenshot(
            source="capture:a", default_page=PARKING_PAGE, png_bytes=page_png(background=BLUE)
        )
    ]

    with pytest.raises(ConfigurationError, match="min_default_page_similarity"):
        builder.build(
            REFERENCES, [], default_pages, dataclasses.replace(THRESHOLDS, min_default_page_similarity=None)
        )


def test_the_check_names_ordinary_pages_that_would_match_a_brand_when_left_out(
    builder: ClipBrandReferenceBuilder,
) -> None:
    unbranded = [
        UnbrandedScreenshot(source="capture:almost-red", png_bytes=page_png(background=(205, 32, 40))),
        UnbrandedScreenshot(source="capture:green", png_bytes=page_png(background=GREEN)),
    ]
    default_pages = [
        DefaultPageScreenshot(
            source="capture:almost-blue",
            default_page=PARKING_PAGE,
            png_bytes=page_png(background=(22, 62, 205)),
        )
    ]
    reference_file = builder.build(REFERENCES, unbranded, default_pages, THRESHOLDS)

    report = builder.check(reference_file)

    assert report.matcher_version == reference_file.matcher_version
    assert report.reference_count_by_brand_id == {EXAMPLE_BANK: 2, MAPLE_TRUST: 1}
    assert report.unbranded_count == 2
    assert report.default_page_count_by_kind == {DefaultPageKind.PARKED: 1}
    assert report.ordinary_sources_that_match == ("capture:almost-red", "capture:almost-blue")
    assert report.unbranded_sources_that_look_default == ()
    assert report.describe().splitlines() == [
        f"matcher version {reference_file.matcher_version}",
        "references by brand: example-bank 2, maple-trust 1",
        "unbranded pages: 2",
        "default pages: 1 (parked 1)",
        "ordinary pages that match a brand when left out: 2",
        "  capture:almost-red",
        "  capture:almost-blue",
        "unbranded pages that look like a default page: 0",
    ]


def test_the_check_names_unbranded_pages_that_look_like_a_default_page(
    builder: ClipBrandReferenceBuilder,
) -> None:
    unbranded = [UnbrandedScreenshot(source="capture:green", png_bytes=page_png(background=GREEN))]
    default_pages = [
        DefaultPageScreenshot(
            source="capture:almost-green",
            default_page=PARKING_PAGE,
            png_bytes=page_png(background=(32, 158, 62)),
        )
    ]

    report = builder.check(builder.build(REFERENCES, unbranded, default_pages, THRESHOLDS))

    assert report.unbranded_sources_that_look_default == ("capture:green",)
    assert report.ordinary_sources_that_match == ()


def test_the_check_of_a_file_without_ordinary_pages_finds_nothing(
    builder: ClipBrandReferenceBuilder,
) -> None:
    report = builder.check(builder.build(REFERENCES, [], [], THRESHOLDS))

    assert report.unbranded_count == 0
    assert report.default_page_count_by_kind == {}
    assert report.ordinary_sources_that_match == ()
    assert report.unbranded_sources_that_look_default == ()
    assert "default pages: 0 (none)" in report.describe().splitlines()
