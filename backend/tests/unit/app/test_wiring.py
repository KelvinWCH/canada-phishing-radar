import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from phishing_radar.app.settings import Settings
from phishing_radar.app.system_clock import SystemClock
from phishing_radar.app.wiring import (
    RiskModelChoice,
    build_capture_queue,
    build_certificate_watcher,
    build_pipeline_jobs,
    build_record_stores,
    build_regulator_warning_feeds,
    build_risk_model_choice,
    build_scheduled_jobs,
)
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.certificates.models.certificate_name_sample import CertificateNameSample
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.jobs.enrich_candidates_job import RDAP_SOURCE_ID, URLSCAN_SOURCE_ID
from phishing_radar.evidence.models.evidence import CaptureId
from phishing_radar.evidence.screenshot_image import ScreenshotImage
from phishing_radar.scoring.lightgbm_risk_model import RISK_MODEL_VERSION, LightgbmRiskModel
from phishing_radar.scoring.models.risk_score import RiskThresholds
from phishing_radar.scoring.risk_model_metadata import InputFile, RiskModelMetadata
from phishing_radar.scoring.rule_based_risk_model import RULE_THRESHOLDS, RuleBasedRiskModel
from phishing_radar.site import contract
from phishing_radar.site.contract import ModelFile
from phishing_radar.site.demo_model_insights import build_demo_model_insights
from phishing_radar.site.source_catalog import SOURCE_CATALOG
from phishing_radar.training.risk_model_insights import (
    INSIGHTS_FILE_NAME,
    INSIGHTS_SCHEMA_VERSION,
    RiskModelInsights,
    SiteTestSplitInsights,
)
from tests.examples.sandbox_files import make_png
from tests.fakes.fake_http_client import FakeHttpClient


def test_every_source_id_the_jobs_record_is_in_the_websites_catalog() -> None:
    catalog_ids = {description.source_id for description in SOURCE_CATALOG}
    recorded_ids = {
        *(source.value for source in SightingSource),
        *build_regulator_warning_feeds(FakeHttpClient()),
        RDAP_SOURCE_ID,
        URLSCAN_SOURCE_ID,
    }

    assert recorded_ids <= catalog_ids


BACKEND_FOLDER = Path(__file__).resolve().parents[3]


def _settings(monkeypatch: pytest.MonkeyPatch, trained_models_folder: Path) -> Settings:
    monkeypatch.setenv("PHISHING_RADAR_CONFIG_FOLDER", str(BACKEND_FOLDER / "config"))
    monkeypatch.setenv("PHISHING_RADAR_TRAINED_MODELS_FOLDER", str(trained_models_folder))
    return Settings()


def test_the_committed_model_scores_and_the_site_gets_its_thresholds_and_summary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    trained_models_folder = BACKEND_FOLDER / "trained_models"
    choice = build_risk_model_choice(_settings(monkeypatch, trained_models_folder), SystemClock())

    metadata_path = trained_models_folder / RISK_MODEL_VERSION / "metadata.json"
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    assert isinstance(choice.risk_model, LightgbmRiskModel)
    assert (choice.thresholds.high, choice.thresholds.medium) == (
        metadata["thresholds"]["high"],
        metadata["thresholds"]["medium"],
    )
    assert choice.model_file == ModelFile.model_validate_json(json.dumps(metadata["site"]))
    insights = json.loads((metadata_path.parent / INSIGHTS_FILE_NAME).read_text(encoding="utf-8"))
    assert insights["model_version"] == metadata["model_version"]
    assert insights["input_files"] == metadata["input_files"]
    site_insights = contract.TestSplitInsights.model_validate_json(json.dumps(insights["site"]))
    assert choice.test_split_insights == site_insights


def test_the_schedule_collects_and_matches_captures_before_scoring_and_queues_new_ones_after_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PHISHING_RADAR_DATA_FOLDER", str(tmp_path / "data"))
    settings = _settings(monkeypatch, BACKEND_FOLDER / "trained_models")
    clock = SystemClock()
    jobs = build_pipeline_jobs(settings, clock, build_record_stores(settings, clock))

    job_names = [scheduled_job.job.name for scheduled_job in build_scheduled_jobs(jobs)]

    assert job_names == [
        "collect-feeds",
        "collect-regulator-warnings",
        "find-lookalikes",
        "enrich-candidates",
        "collect-captures",
        "match-screenshots",
        "score-candidates",
        "queue-captures",
        "publish-site-data",
        "compact-storage",
    ]


def test_the_capture_queue_reads_a_pruned_captures_screenshot_from_the_published_site(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PHISHING_RADAR_DATA_FOLDER", str(tmp_path / "data"))
    settings = _settings(monkeypatch, tmp_path / "trained_models")
    capture_id = CaptureId("0123456789abcdef")
    published_folder = settings.site_data_folder / "screenshots"
    published_folder.mkdir(parents=True)
    (published_folder / f"{capture_id}.png").write_bytes(make_png())

    queue = build_capture_queue(settings, SystemClock())

    assert queue.read_screenshot(capture_id) == ScreenshotImage.parse(make_png()).encode_pixels_only()


def test_without_a_trained_model_the_rules_score_and_the_site_has_no_model_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    choice = build_risk_model_choice(_settings(monkeypatch, tmp_path), SystemClock())

    assert isinstance(choice.risk_model, RuleBasedRiskModel)
    assert choice.thresholds == RULE_THRESHOLDS
    assert choice.model_file is None
    assert choice.test_split_insights is None


def _committed_metadata() -> RiskModelMetadata:
    metadata_path = BACKEND_FOLDER / "trained_models" / RISK_MODEL_VERSION / "metadata.json"
    return RiskModelMetadata.model_validate_json(metadata_path.read_text(encoding="utf-8"))


def _insights_json(
    model_version: str,
    *,
    described_at: datetime | None = None,
    input_files: list[InputFile] | None = None,
    thresholds: RiskThresholds | None = None,
) -> str:
    metadata = _committed_metadata()
    site_thresholds = thresholds or RiskThresholds(
        high=metadata.thresholds.high, medium=metadata.thresholds.medium
    )
    test_split = build_demo_model_insights(
        (),
        thresholds=site_thresholds,
        model_version=model_version,
        generated_at=metadata.trained_at,
    ).test_split
    return RiskModelInsights(
        schema_version=INSIGHTS_SCHEMA_VERSION,
        model_version=model_version,
        described_at=described_at or metadata.trained_at + timedelta(hours=1),
        input_files=metadata.input_files if input_files is None else input_files,
        site=SiteTestSplitInsights.model_validate_json(test_split.model_dump_json()),
    ).model_dump_json()


def _choose_with_insights(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, insights_text: str
) -> RiskModelChoice:
    model_folder = tmp_path / RISK_MODEL_VERSION
    model_folder.mkdir()
    shutil.copy(BACKEND_FOLDER / "trained_models" / RISK_MODEL_VERSION / "metadata.json", model_folder)
    (model_folder / INSIGHTS_FILE_NAME).write_text(insights_text, encoding="utf-8")
    return build_risk_model_choice(_settings(monkeypatch, tmp_path), SystemClock())


def test_insights_written_after_the_training_for_its_files_and_cut_offs_are_used(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    choice = _choose_with_insights(monkeypatch, tmp_path, _insights_json(RISK_MODEL_VERSION))

    assert choice.test_split_insights is not None
    assert choice.test_split_insights.high_threshold == _committed_metadata().thresholds.high


@pytest.mark.parametrize(
    "insights_text",
    [
        pytest.param("{}", id="does-not-parse"),
        pytest.param(_insights_json("risk-model-v0"), id="older-model"),
        pytest.param(
            _insights_json(
                RISK_MODEL_VERSION, described_at=_committed_metadata().trained_at - timedelta(hours=1)
            ),
            id="written-before-the-model-was-trained-again",
        ),
        pytest.param(_insights_json(RISK_MODEL_VERSION, input_files=[]), id="other-training-files"),
        pytest.param(
            _insights_json(RISK_MODEL_VERSION, thresholds=RiskThresholds(high=0.9, medium=0.6)),
            id="other-cut-offs",
        ),
    ],
)
def test_insights_that_do_not_parse_or_describe_another_training_are_left_out(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, insights_text: str
) -> None:
    choice = _choose_with_insights(monkeypatch, tmp_path, insights_text)

    assert isinstance(choice.risk_model, LightgbmRiskModel)
    assert choice.test_split_insights is None


def test_the_certificate_watcher_keeps_its_live_view_in_its_own_folder_and_writes_nothing_until_it_watches(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PHISHING_RADAR_DATA_FOLDER", str(tmp_path / "data"))
    settings = _settings(monkeypatch, BACKEND_FOLDER / "trained_models")

    build_certificate_watcher(settings)

    assert settings.live_activity_folder == tmp_path / "data" / "site-live"
    assert settings.live_activity_folder != settings.site_data_folder
    assert not settings.live_activity_folder.exists()


def test_certificate_name_samples_sit_beside_the_other_stores_and_their_days_get_compacted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("PHISHING_RADAR_DATA_FOLDER", str(tmp_path / "data"))
    settings = _settings(monkeypatch, BACKEND_FOLDER / "trained_models")
    stores = build_record_stores(settings, SystemClock())

    stores.certificate_name_samples.save(
        [
            CertificateNameSample(
                domain_name=DomainName("www.example.com"),
                registrable_domain_name=DomainName("example.com"),
                seen_at=datetime(2026, 12, 10, 4, 0, tzinfo=UTC),
            )
        ]
    )

    sample_folder = tmp_path / "data" / "parquet" / "certificate_name_samples"
    assert sample_folder.parent == settings.parquet_folder
    assert [path.name for path in sample_folder.iterdir()] == ["day=2026-12-10"]
    assert stores.certificate_name_samples in stores.find_compactable_stores()
