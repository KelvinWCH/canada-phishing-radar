import os
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest

from phishing_radar.candidates.models.candidate_review import CandidateReview, ReviewFinding, ReviewVerdict
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.evidence.models.evidence import CaptureId
from phishing_radar.site import contract
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.site.json_site_publisher import JsonSitePublisher
from phishing_radar.site.reviews_file_builder import ReviewsFileBuilder
from tests.examples.site_snapshot_examples import (
    COMBO_CAPTURE_ID,
    COMBO_ID,
    COMBO_NAME,
    HOMOGLYPH_CAPTURE_ID,
    HOMOGLYPH_ID,
    MODEL_FILE,
    MODEL_VERSION,
    NOW,
    PIPELINE_VERSION,
    THRESHOLDS,
    UNKNOWN_BRAND_ID,
    UNSCORED_ID,
    FakeGraphLayout,
    FakeScreenshotStore,
    build_candidate_assessor,
    build_empty_snapshot,
    build_reordered_snapshot,
    build_screenshot_store,
    build_site_snapshot,
    build_test_split_insights,
    make_png,
)
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_name_variant_maker import FakeNameVariantMaker
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder
from tests.fakes.fake_risk_model import FakeRiskModel
from tests.fakes.fake_score_combiner import FakeScoreCombiner
from tests.fakes.in_memory_candidate_review_log import InMemoryCandidateReviewLog

COMBO_SCREENSHOT: Final = f"screenshots/{COMBO_CAPTURE_ID}.png"
HOMOGLYPH_SCREENSHOT: Final = f"screenshots/{HOMOGLYPH_CAPTURE_ID}.png"
OLD_TIME_NS: Final = 1_000_000_000_000_000_000
WRITTEN_DATA_FILE_NAMES: Final = [name for name in contract.DATA_FILE_NAMES if name != "live.json"]
REVIEWS: Final = (
    CandidateReview(
        domain_name=COMBO_NAME,
        verdict=ReviewVerdict.REAL_LOOKALIKE,
        note="Registered the day we saw it.",
        reviewer="A. Reviewer",
        reviewed_on=NOW.date(),
        finding=ReviewFinding.IMPERSONATION,
    ),
)


def make_publisher(  # noqa: PLR0913
    folder: Path,
    *,
    model_file: contract.ModelFile | None = MODEL_FILE,
    screenshot_store: FakeScreenshotStore | None = None,
    has_test_split_insights: bool = True,
    has_score_combiner: bool = True,
    reviews: Sequence[CandidateReview] = REVIEWS,
) -> JsonSitePublisher:
    """A publisher with every collaborator; without a model file there are no test-split insights either."""
    store = screenshot_store or build_screenshot_store()
    has_insights = has_test_split_insights and model_file is not None
    return JsonSitePublisher(
        site_data_folder=folder,
        thresholds=THRESHOLDS,
        model_file=model_file,
        graph_layout=FakeGraphLayout(),
        read_screenshot_png=store.read_screenshot_png,
        pipeline_version=PIPELINE_VERSION,
        candidate_assessor=build_candidate_assessor(),
        registrable_name_finder=FakeRegistrableDomainNameFinder(),
        score_combiner=FakeScoreCombiner() if has_score_combiner else None,
        risk_model=FakeRiskModel(FakeClock(NOW)),
        name_variant_maker=FakeNameVariantMaker({}),
        test_split_insights=build_test_split_insights() if has_insights else None,
        reviews_file_builder=ReviewsFileBuilder(
            review_log=InMemoryCandidateReviewLog(reviews),
            registrable_domain_name_finder=FakeRegistrableDomainNameFinder(),
            fine_tuning=None,
        ),
    )


def read_manifest(folder: Path) -> contract.SiteManifest:
    return contract.SiteManifest.model_validate_json((folder / "manifest.json").read_text("utf-8"))


def written_data_file_names(manifest: contract.SiteManifest) -> list[str]:
    return [name for name in manifest.files if name != "live.json"]


def read_candidates(folder: Path) -> contract.CandidatesFile:
    return contract.CandidatesFile.model_validate_json((folder / "candidates.json").read_text("utf-8"))


def published_bytes_by_path(folder: Path) -> dict[str, bytes]:
    return {
        path.relative_to(folder).as_posix(): path.read_bytes()
        for path in sorted(folder.rglob("*"))
        if path.is_file()
    }


def test_publish_writes_every_contract_file_and_each_one_validates(tmp_path: Path) -> None:
    written = make_publisher(tmp_path).publish(build_site_snapshot())

    assert written == [COMBO_SCREENSHOT, *WRITTEN_DATA_FILE_NAMES, "manifest.json"]
    for file_name in written[1:]:
        contract.FILE_MODEL_BY_NAME[file_name].model_validate_json((tmp_path / file_name).read_text("utf-8"))
    manifest = read_manifest(tmp_path)
    assert manifest.files == list(contract.DATA_FILE_NAMES)
    assert manifest.model_version == MODEL_VERSION
    assert manifest.dataset_kind == "live"
    assert manifest.pipeline_version == PIPELINE_VERSION
    assert not list(tmp_path.rglob(".tmp-*"))


def test_live_json_is_always_listed_but_left_to_the_certificate_watcher(tmp_path: Path) -> None:
    written = make_publisher(tmp_path, model_file=None).publish(build_site_snapshot())

    assert "live.json" not in written
    assert not (tmp_path / "live.json").exists()
    assert read_manifest(tmp_path).files[-1] == "live.json"


def test_publish_copies_the_model_file_as_given(tmp_path: Path) -> None:
    make_publisher(tmp_path).publish(build_site_snapshot())

    assert contract.ModelFile.model_validate_json((tmp_path / "model.json").read_text("utf-8")) == MODEL_FILE


def test_before_a_model_is_trained_model_json_is_left_out(tmp_path: Path) -> None:
    written = make_publisher(tmp_path, model_file=None).publish(build_site_snapshot())

    assert "model.json" not in written
    assert not (tmp_path / "model.json").exists()
    manifest = read_manifest(tmp_path)
    assert manifest.files == [
        name for name in contract.DATA_FILE_NAMES if name not in {"model.json", "model-insights.json"}
    ]
    assert manifest.model_version == MODEL_VERSION
    for file_name in written_data_file_names(manifest):
        contract.FILE_MODEL_BY_NAME[file_name].model_validate_json((tmp_path / file_name).read_text("utf-8"))


def test_before_the_model_is_described_model_insights_json_is_left_out(tmp_path: Path) -> None:
    written = make_publisher(tmp_path, has_test_split_insights=False).publish(build_site_snapshot())

    assert "model-insights.json" not in written
    assert not (tmp_path / "model-insights.json").exists()
    assert read_manifest(tmp_path).files == [
        name for name in contract.DATA_FILE_NAMES if name != "model-insights.json"
    ]


def test_without_a_score_combiner_combined_score_json_is_left_out(tmp_path: Path) -> None:
    written = make_publisher(tmp_path, has_score_combiner=False).publish(build_site_snapshot())

    assert "combined-score.json" not in written
    assert not (tmp_path / "combined-score.json").exists()
    assert read_manifest(tmp_path).files == [
        name for name in contract.DATA_FILE_NAMES if name != "combined-score.json"
    ]
    assert all(record.combined_score is None for record in read_candidates(tmp_path).candidates)


def test_with_a_score_combiner_every_candidate_carries_its_combined_score(tmp_path: Path) -> None:
    make_publisher(tmp_path).publish(build_site_snapshot())

    records = read_candidates(tmp_path).candidates
    assert records
    assert all(record.combined_score is not None for record in records)
    combined_score_file = contract.CombinedScoreFile.model_validate_json(
        (tmp_path / "combined-score.json").read_text("utf-8")
    )
    assert combined_score_file.generated_at == NOW


def test_model_insights_json_carries_the_described_test_split(tmp_path: Path) -> None:
    make_publisher(tmp_path).publish(build_site_snapshot())

    insights_file = contract.ModelInsightsFile.model_validate_json(
        (tmp_path / "model-insights.json").read_text("utf-8")
    )
    assert insights_file.test_split.counts_by_threshold == build_test_split_insights().counts_by_threshold
    assert insights_file.generated_at == NOW


def test_an_empty_snapshot_still_gives_valid_files(tmp_path: Path) -> None:
    store = FakeScreenshotStore({})

    written = make_publisher(tmp_path, model_file=None, screenshot_store=store).publish(
        build_empty_snapshot()
    )

    assert written[-1] == "manifest.json"
    manifest = read_manifest(tmp_path)
    assert manifest.model_version == "none"
    for file_name in written_data_file_names(manifest):
        contract.FILE_MODEL_BY_NAME[file_name].model_validate_json((tmp_path / file_name).read_text("utf-8"))
    overview = contract.OverviewFile.model_validate_json((tmp_path / "overview.json").read_text("utf-8"))
    assert overview.totals.candidates == 0
    assert len(overview.daily) == contract.WINDOW_DAYS
    assert sum(bucket.candidates for bucket in overview.score_histogram) == 0
    assert read_candidates(tmp_path).candidates == []
    health = contract.PipelineHealthFile.model_validate_json(
        (tmp_path / "pipeline-health.json").read_text("utf-8")
    )
    assert health.vpn.status == "unknown"
    assert health.sandbox.reason == "not set up"
    assert not health.certificate_stream.connected
    assert store.requested_capture_ids == []


def test_the_same_snapshot_gives_byte_identical_files_whatever_its_order(tmp_path: Path) -> None:
    snapshot = build_site_snapshot()
    first_folder = tmp_path / "first"
    second_folder = tmp_path / "second"

    make_publisher(first_folder).publish(snapshot)
    make_publisher(first_folder).publish(snapshot)
    make_publisher(second_folder).publish(build_reordered_snapshot(snapshot))

    first_files = published_bytes_by_path(first_folder)
    assert first_files == published_bytes_by_path(second_folder)
    assert set(first_files) == {*WRITTEN_DATA_FILE_NAMES, "manifest.json", COMBO_SCREENSHOT}


def test_screenshots_are_published_only_for_captured_candidates(tmp_path: Path) -> None:
    store = build_screenshot_store()

    make_publisher(tmp_path, screenshot_store=store).publish(build_site_snapshot())

    assert store.requested_capture_ids == sorted([COMBO_CAPTURE_ID, HOMOGLYPH_CAPTURE_ID])
    assert [path.name for path in (tmp_path / "screenshots").iterdir()] == [f"{COMBO_CAPTURE_ID}.png"]
    assert (tmp_path / COMBO_SCREENSHOT).read_bytes() == make_png()
    page_by_candidate_id = {
        record.candidate_id: record.page for record in read_candidates(tmp_path).candidates
    }
    combo_page = page_by_candidate_id[COMBO_ID]
    homoglyph_page = page_by_candidate_id[HOMOGLYPH_ID]
    assert combo_page is not None
    assert combo_page.screenshot == COMBO_SCREENSHOT
    assert homoglyph_page is not None
    assert homoglyph_page.screenshot is None


def test_a_screenshot_that_is_not_a_small_png_is_skipped(tmp_path: Path) -> None:
    store = FakeScreenshotStore({COMBO_CAPTURE_ID: make_png(1920, 1080), HOMOGLYPH_CAPTURE_ID: b"GIF89a"})

    written = make_publisher(tmp_path, screenshot_store=store).publish(build_site_snapshot())

    assert not any(name.startswith("screenshots/") for name in written)
    assert all(
        record.page is None or record.page.screenshot is None
        for record in read_candidates(tmp_path).candidates
    )


def test_a_second_publish_neither_reads_nor_rewrites_a_screenshot_already_published(tmp_path: Path) -> None:
    snapshot = build_site_snapshot()
    png_bytes_by_capture_id = {COMBO_CAPTURE_ID: make_png(), HOMOGLYPH_CAPTURE_ID: make_png(32, 20)}
    first_written = make_publisher(
        tmp_path, screenshot_store=FakeScreenshotStore(png_bytes_by_capture_id)
    ).publish(snapshot)
    screenshot_paths = sorted((tmp_path / "screenshots").iterdir())
    for path in screenshot_paths:
        os.utime(path, ns=(OLD_TIME_NS, OLD_TIME_NS))
    second_store = FakeScreenshotStore(png_bytes_by_capture_id)

    second_written = make_publisher(tmp_path, screenshot_store=second_store).publish(snapshot)

    assert first_written[:2] == [COMBO_SCREENSHOT, HOMOGLYPH_SCREENSHOT]
    assert second_store.requested_capture_ids == []
    assert second_written == [*WRITTEN_DATA_FILE_NAMES, "manifest.json"]
    assert sorted((tmp_path / "screenshots").iterdir()) == screenshot_paths
    assert all(path.stat().st_mtime_ns == OLD_TIME_NS for path in screenshot_paths)
    page_by_candidate_id = {
        record.candidate_id: record.page for record in read_candidates(tmp_path).candidates
    }
    assert {
        page.screenshot for page in page_by_candidate_id.values() if page is not None and page.screenshot
    } == {COMBO_SCREENSHOT, HOMOGLYPH_SCREENSHOT}


def test_a_screenshot_is_deleted_once_its_candidate_leaves_the_snapshot(tmp_path: Path) -> None:
    snapshot = build_site_snapshot()
    make_publisher(tmp_path).publish(snapshot)
    without_combo = replace(
        snapshot,
        risk_score_by_candidate_id={
            candidate_id: risk_score
            for candidate_id, risk_score in snapshot.risk_score_by_candidate_id.items()
            if candidate_id != COMBO_ID
        },
    )

    make_publisher(tmp_path).publish(without_combo)

    assert not (tmp_path / COMBO_SCREENSHOT).exists()
    assert COMBO_ID not in {record.candidate_id for record in read_candidates(tmp_path).candidates}


def test_an_empty_screenshot_left_in_the_folder_is_written_again(tmp_path: Path) -> None:
    empty_screenshot = tmp_path / COMBO_SCREENSHOT
    empty_screenshot.parent.mkdir(parents=True)
    empty_screenshot.write_bytes(b"")

    written = make_publisher(tmp_path).publish(build_site_snapshot())

    assert written[0] == COMBO_SCREENSHOT
    assert empty_screenshot.read_bytes() == make_png()


def test_screenshots_no_candidate_uses_any_more_are_removed(tmp_path: Path) -> None:
    stale_screenshot = tmp_path / "screenshots" / f"{CaptureId('ffffffffffffffff')}.png"
    stale_screenshot.parent.mkdir(parents=True)
    stale_screenshot.write_bytes(make_png())

    make_publisher(tmp_path).publish(build_site_snapshot())

    assert not stale_screenshot.exists()
    assert (tmp_path / COMBO_SCREENSHOT).exists()


def test_unscored_candidates_and_unknown_brands_are_not_published(tmp_path: Path) -> None:
    make_publisher(tmp_path).publish(build_site_snapshot())

    published_ids = {record.candidate_id for record in read_candidates(tmp_path).candidates}
    assert UNSCORED_ID not in published_ids
    assert UNKNOWN_BRAND_ID not in published_ids
    assert len(published_ids) == 5


@pytest.mark.parametrize("pipeline_version", ["", "   "])
def test_the_publisher_needs_a_pipeline_version(tmp_path: Path, pipeline_version: str) -> None:
    with pytest.raises(ConfigurationError):
        JsonSitePublisher(
            site_data_folder=tmp_path,
            thresholds=THRESHOLDS,
            model_file=None,
            graph_layout=FakeGraphLayout(),
            read_screenshot_png=build_screenshot_store().read_screenshot_png,
            pipeline_version=pipeline_version,
            candidate_assessor=build_candidate_assessor(),
            registrable_name_finder=FakeRegistrableDomainNameFinder(),
        )


def test_every_file_is_dated_by_the_snapshot_not_the_wall_clock(tmp_path: Path) -> None:
    snapshot: SiteSnapshot = build_site_snapshot()

    make_publisher(tmp_path).publish(snapshot)

    assert read_manifest(tmp_path).generated_at == snapshot.generated_at
    assert read_candidates(tmp_path).generated_at == snapshot.generated_at


def test_reviews_json_is_left_out_while_the_review_log_is_empty(tmp_path: Path) -> None:
    written = make_publisher(tmp_path, reviews=()).publish(build_site_snapshot())

    assert "reviews.json" not in written
    assert written_data_file_names(read_manifest(tmp_path)) == [
        name for name in WRITTEN_DATA_FILE_NAMES if name != "reviews.json"
    ]
