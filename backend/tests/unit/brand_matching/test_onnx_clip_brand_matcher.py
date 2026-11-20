from pathlib import Path

import pytest

from phishing_radar.brand_matching.brand_reference_file import BrandReferenceFile
from phishing_radar.brand_matching.clip_brand_reference_builder import (
    ClipBrandReferenceBuilder,
    ReferenceScreenshot,
)
from phishing_radar.brand_matching.clip_screenshot_embedder import (
    ClipScreenshotEmbedder,
    EncoderSession,
    open_cpu_session,
)
from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.brand_matching.onnx_clip_brand_matcher import COVER_WINDOW_GRID, OnnxClipBrandMatcher
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.errors import ConfigurationError
from tests.examples.clip_model_files import BLUE, GREEN, RED, install_tiny_encoder, page_png
from tests.fakes.fake_clock import FakeClock
from tests.fakes.visual_closeness_examples import closeness_at

THRESHOLDS = MatchThresholds(
    min_similarity=0.75, min_margin_over_unbranded=0.15, min_margin_over_next_brand=0.08
)
RED_PAGE = page_png(background=RED)
BLUE_PAGE = page_png(background=BLUE)
RED_CORNER_PAGE = page_png(boxes=[((0, 0, 80, 80), RED)])
REFERENCES = (
    ReferenceScreenshot(brand_id=BrandId("example-bank"), source="urlscan:red", png_bytes=RED_PAGE),
    ReferenceScreenshot(brand_id=BrandId("maple-trust"), source="urlscan:blue", png_bytes=BLUE_PAGE),
    ReferenceScreenshot(brand_id=BrandId("northwind"), source="urlscan:corner", png_bytes=RED_CORNER_PAGE),
)


def _install_references(folder: Path) -> BrandReferenceFile:
    builder = ClipBrandReferenceBuilder(ClipScreenshotEmbedder(folder, thread_count=1), FakeClock())
    reference_file = builder.build(REFERENCES, [], [], THRESHOLDS)
    reference_file.write(folder)
    return reference_file


def test_with_no_model_installed_matching_is_off(tmp_path: Path) -> None:
    matcher = OnnxClipBrandMatcher(tmp_path)

    assert matcher.version is None
    with pytest.raises(ConfigurationError, match="brand matching is off"):
        matcher.compare_screenshots([RED_PAGE])
    with pytest.raises(ConfigurationError, match="brand matching is off"):
        matcher.map_resemblance(RED_PAGE, closeness_at(0.8))


def test_an_installed_model_finds_each_screenshots_closest_brand_page(tmp_path: Path) -> None:
    install_tiny_encoder(tmp_path)
    reference_file = _install_references(tmp_path)
    matcher = OnnxClipBrandMatcher(tmp_path)

    red, blue = matcher.compare_screenshots([RED_PAGE, BLUE_PAGE])

    assert matcher.version == reference_file.matcher_version
    assert (red.closest.brand_id, red.closest.reference_source) == ("example-bank", "urlscan:red")
    assert (blue.closest.brand_id, blue.closest.reference_source) == ("maple-trust", "urlscan:blue")
    assert {brand.brand_id for brand in red.brands} == {"example-bank", "maple-trust", "northwind"}
    assert red.closest.similarity_ratio == pytest.approx(1.0, abs=1e-5)
    assert red.thresholds == THRESHOLDS
    assert red.unbranded_similarity_ratio is None


def test_no_screenshots_need_no_encoder_run(tmp_path: Path) -> None:
    install_tiny_encoder(tmp_path)
    _install_references(tmp_path)

    assert OnnxClipBrandMatcher(tmp_path).compare_screenshots([]) == []


def test_a_resemblance_map_marks_the_part_of_the_page_the_resemblance_depends_on(tmp_path: Path) -> None:
    install_tiny_encoder(tmp_path)
    _install_references(tmp_path)
    matcher = OnnxClipBrandMatcher(tmp_path)
    (closeness,) = matcher.compare_screenshots([RED_CORNER_PAGE])

    resemblance_map = matcher.map_resemblance(RED_CORNER_PAGE, closeness)

    columns = COVER_WINDOW_GRID.column_count
    drops = resemblance_map.similarity_drops
    assert (resemblance_map.brand_id, resemblance_map.reference_source) == ("northwind", "urlscan:corner")
    assert (resemblance_map.column_count, resemblance_map.row_count) == (8, 5)
    assert len(drops) == 40
    assert max(drops) == drops[0] > 0.0
    assert all(drops[row * columns + column] == 0.0 for row in range(5) for column in range(4, 8))


class _CountingOpener:
    """Opens the real encoder, counting how often."""

    def __init__(self) -> None:
        self.open_count = 0

    def __call__(self, encoder_path: Path, thread_count: int) -> EncoderSession:
        self.open_count += 1
        return open_cpu_session(encoder_path, thread_count)


def _compare_and_map_all(matcher: OnnxClipBrandMatcher, pages: list[bytes]) -> list[tuple[float, ...]]:
    closenesses = matcher.compare_screenshots(pages)
    return [
        matcher.map_resemblance(page, closeness).similarity_drops
        for page, closeness in zip(pages, closenesses, strict=True)
    ]


def test_a_run_inside_keep_model_loaded_opens_the_encoder_once_whatever_the_number_of_maps(
    tmp_path: Path,
) -> None:
    install_tiny_encoder(tmp_path)
    _install_references(tmp_path)
    pages = [RED_CORNER_PAGE, RED_PAGE, BLUE_PAGE]
    per_call_opener = _CountingOpener()
    per_run_opener = _CountingOpener()
    per_call_matcher = OnnxClipBrandMatcher(tmp_path, session_factory=per_call_opener)
    per_run_matcher = OnnxClipBrandMatcher(tmp_path, session_factory=per_run_opener)

    per_call_maps = _compare_and_map_all(per_call_matcher, pages)
    with per_run_matcher.keep_model_loaded():
        per_run_maps = _compare_and_map_all(per_run_matcher, pages)
    with per_run_matcher.keep_model_loaded():
        assert per_run_matcher.version is not None

    assert per_call_opener.open_count == 1 + len(pages)
    assert per_run_opener.open_count == 1
    assert per_run_maps == per_call_maps


def test_references_built_with_another_encoder_turn_matching_off(tmp_path: Path) -> None:
    install_tiny_encoder(tmp_path)
    reference_file = _install_references(tmp_path)
    reference_file.model_copy(update={"encoder_sha256": "f" * 64}).write(tmp_path)

    assert OnnxClipBrandMatcher(tmp_path).version is None


def test_a_model_installed_later_is_used_without_a_restart(tmp_path: Path) -> None:
    matcher = OnnxClipBrandMatcher(tmp_path)
    version_before = matcher.version

    install_tiny_encoder(tmp_path)
    reference_file = _install_references(tmp_path)

    assert version_before is None
    assert matcher.version == reference_file.matcher_version
    (green,) = matcher.compare_screenshots([page_png(background=GREEN)])
    assert green.find_match() is None
