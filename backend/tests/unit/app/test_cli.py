import json
import logging
import shutil
from pathlib import Path

import pytest

from phishing_radar.app.cli import build_parser, main
from phishing_radar.app.settings import Settings
from phishing_radar.app.system_clock import SystemClock
from phishing_radar.app.wiring import build_risk_model_choice
from phishing_radar.scoring.lightgbm_risk_model import RISK_MODEL_VERSION
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site import contract
from phishing_radar.training.risk_model_fine_tuner import FINE_TUNED_RISK_MODEL_VERSION
from phishing_radar.training.risk_model_insights import INSIGHTS_FILE_NAME, RiskModelInsights
from phishing_radar.training.risk_model_trainer import TRAINED_RISK_MODEL_VERSION
from tests.examples.published_candidate_examples import make_candidate_record, make_candidates_file
from tests.examples.risk_model_examples import write_training_folder


def test_publish_demo_writes_the_synthetic_dataset(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "demo"

    status = main(["publish-demo", "--output", str(output)])

    assert status == 0
    manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["dataset_kind"] == "synthetic-demo"
    assert "wrote" in capsys.readouterr().out


def test_an_unknown_command_is_refused() -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(["delete-everything"])


def test_forbidden_addresses_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PHISHING_RADAR_FORBIDDEN_ADDRESSES", "192.0.2.1:80,192.0.2.2:22")

    addresses = Settings().parse_forbidden_addresses()

    assert [str(address) for address in addresses] == ["192.0.2.1:80", "192.0.2.2:22"]


BACKEND_FOLDER = Path(__file__).resolve().parents[3]


def _use_local_folders(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    data_folder = tmp_path / "data"
    monkeypatch.setenv("PHISHING_RADAR_DATA_FOLDER", str(data_folder))
    monkeypatch.setenv("PHISHING_RADAR_CONFIG_FOLDER", str(BACKEND_FOLDER / "config"))
    monkeypatch.setenv("PHISHING_RADAR_TRAINED_MODELS_FOLDER", str(BACKEND_FOLDER / "trained_models"))
    monkeypatch.setenv("PHISHING_RADAR_INTERFACES_FOLDER", str(tmp_path / "no-interfaces"))
    return data_folder


@pytest.mark.parametrize(
    "command",
    [
        "collect-feeds",
        "collect-regulator-warnings",
        "enrich-candidates",
        "run-schedule",
        "watch-certificates",
        "build-brand-references",
        "upload-public-site",
    ],
)
def test_network_commands_refuse_to_run_outside_the_tunnel(
    command: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_folder = _use_local_folders(monkeypatch, tmp_path)

    status = main([command])

    assert status == 2
    assert "refusing to run: no wg0 tunnel" in capsys.readouterr().err
    assert not data_folder.exists()


def test_find_lookalikes_runs_on_local_files_and_records_its_run(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_folder = _use_local_folders(monkeypatch, tmp_path)

    status = main(["find-lookalikes"])

    assert status == 0
    assert "find-lookalikes: ok, 0 items. 0 reported URLs checked" in capsys.readouterr().out
    assert any((data_folder / "parquet").rglob("*.parquet"))


def test_match_screenshots_says_matching_is_off_without_a_model(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _use_local_folders(monkeypatch, tmp_path)

    status = main(["match-screenshots"])

    assert status == 0
    assert (
        "match-screenshots: ok, 0 items. brand matching is off: no CLIP model is installed"
        in capsys.readouterr().out
    )


def test_compact_storage_runs_on_local_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _use_local_folders(monkeypatch, tmp_path)

    status = main(["compact-storage"])

    assert status == 0
    assert "compact-storage: ok, 0 items. 16 stores compacted" in capsys.readouterr().out


def test_publish_writes_the_site_files_from_local_stores(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_folder = _use_local_folders(monkeypatch, tmp_path)

    status = main(["publish"])

    assert status == 0
    assert "publish-site-data: ok," in capsys.readouterr().out
    manifest = json.loads((data_folder / "site-data" / "manifest.json").read_text(encoding="utf-8"))
    assert "model.json" in manifest["files"]
    assert manifest["dataset_kind"] != "synthetic-demo"


def test_score_candidates_runs_on_local_files(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _use_local_folders(monkeypatch, tmp_path)

    status = main(["score-candidates"])

    assert status == 0
    assert "score-candidates: ok, 0 items. no candidates yet" in capsys.readouterr().out


def test_http_libraries_do_not_log_request_lines(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _use_local_folders(monkeypatch, tmp_path)

    main(["compact-storage"])

    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING
    assert logging.getLogger("httpcore").getEffectiveLevel() >= logging.WARNING


def test_describe_risk_model_writes_the_insights_the_site_then_publishes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_folder = _use_local_folders(monkeypatch, tmp_path)
    write_training_folder(data_folder / "training")
    models_folder = tmp_path / "trained_models"
    monkeypatch.setenv("PHISHING_RADAR_TRAINED_MODELS_FOLDER", str(models_folder))
    model_folder = models_folder / RISK_MODEL_VERSION
    assert main(["train-risk-model", "--output", str(model_folder)]) == 0

    status = main(["describe-risk-model"])

    assert status == 0
    assert f"{TRAINED_RISK_MODEL_VERSION} described in" in capsys.readouterr().out
    insights = RiskModelInsights.model_validate_json(
        (model_folder / INSIGHTS_FILE_NAME).read_text(encoding="utf-8")
    )
    test_split = build_risk_model_choice(Settings(), SystemClock()).test_split_insights
    assert test_split == contract.TestSplitInsights.model_validate_json(insights.site.model_dump_json())
    assert test_split is not None
    assert all("[.]" in name.display_domain_name for name in test_split.threshold_sample)


REVIEW_LOG_TEXT = """
schema_version = 1
reviewer = "A. Reviewer"

[[reviews]]
domain_name = "examplebank-login[.]test"
verdict = "real_lookalike"
note = "Registered the day we saw it"
reviewed_on = 2026-12-09

[[reviews]]
domain_name = "polarpay-park[.]test"
verdict = "false_alarm"
note = "A car park, not the brand"
reviewed_on = 2026-12-09
"""


def _write_review_log(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    config_folder = tmp_path / "config"
    config_folder.mkdir()
    (config_folder / "candidate_reviews.toml").write_text(REVIEW_LOG_TEXT, encoding="utf-8")
    monkeypatch.setenv("PHISHING_RADAR_CONFIG_FOLDER", str(config_folder))


def _write_published_candidates(data_folder: Path) -> None:
    candidates_file = make_candidates_file(
        [
            make_candidate_record("examplebank-login.test", risk_score=0.9, risk_level=RiskLevel.HIGH),
            make_candidate_record("polarpay-park.test", risk_score=0.2, risk_level=RiskLevel.LOW),
            make_candidate_record("examplebank-new.test", risk_score=0.5, risk_level=RiskLevel.MEDIUM),
        ]
    )
    site_data_folder = data_folder / "site-data"
    site_data_folder.mkdir(parents=True)
    (site_data_folder / "candidates.json").write_text(candidates_file.model_dump_json(), encoding="utf-8")


def test_summarize_reviews_prints_how_the_published_levels_did(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_folder = _use_local_folders(monkeypatch, tmp_path)
    _write_review_log(monkeypatch, tmp_path)
    _write_published_candidates(data_folder)

    status = main(["summarize-reviews"])

    output = capsys.readouterr().out
    assert status == 0
    assert "Every reviewed domain name: 2 reviewed, 2 judged" in output
    assert "flagging HIGH: precision 100.0%, recall 100.0%, accuracy 100.0%" in output
    assert "Published candidates not reviewed yet: 1" in output
    assert "examplebank-login" not in output


def test_summarize_reviews_fails_without_published_candidates(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _use_local_folders(monkeypatch, tmp_path)
    _write_review_log(monkeypatch, tmp_path)

    status = main(["summarize-reviews"])

    assert status == 1
    assert "cannot summarize the reviews: cannot read the published candidates" in capsys.readouterr().err


def test_summarize_reviews_fails_on_published_candidates_that_break_the_contract(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_folder = _use_local_folders(monkeypatch, tmp_path)
    _write_review_log(monkeypatch, tmp_path)
    (data_folder / "site-data").mkdir(parents=True)
    (data_folder / "site-data" / "candidates.json").write_text('{"candidates": "none"}', encoding="utf-8")

    status = main(["summarize-reviews"])

    assert status == 1
    assert "cannot read the published candidates" in capsys.readouterr().err


def test_summarize_reviews_fails_without_a_review_log(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_folder = _use_local_folders(monkeypatch, tmp_path)
    _write_published_candidates(data_folder)
    monkeypatch.setenv("PHISHING_RADAR_CONFIG_FOLDER", str(tmp_path / "no-config"))

    status = main(["summarize-reviews"])

    assert status == 1
    assert "cannot summarize the reviews: cannot read the candidate review log" in capsys.readouterr().err


def test_summarize_reviews_reads_the_committed_review_log(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_folder = _use_local_folders(monkeypatch, tmp_path)
    _write_published_candidates(data_folder)

    status = main(["summarize-reviews"])

    output = capsys.readouterr().out
    assert status == 0
    assert "Every reviewed domain name: 0 reviewed, 0 judged" in output
    assert "Published candidates not reviewed yet: 3" in output


def test_fine_tune_risk_model_reads_the_review_log_and_needs_enough_reviews(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_folder = _use_local_folders(monkeypatch, tmp_path)
    write_training_folder(data_folder / "training")
    models_folder = tmp_path / "trained_models"
    monkeypatch.setenv("PHISHING_RADAR_TRAINED_MODELS_FOLDER", str(models_folder))
    assert main(["train-risk-model"]) == 0
    _write_review_log(monkeypatch, tmp_path)
    shutil.copy(BACKEND_FOLDER / "config" / "brands.toml", tmp_path / "config" / "brands.toml")

    status = main(["fine-tune-risk-model"])

    assert status == 1
    assert "needs reviews of at least 5 registrable domain names" in capsys.readouterr().err
    assert (models_folder / TRAINED_RISK_MODEL_VERSION / "metadata.json").is_file()
    assert not (models_folder / FINE_TUNED_RISK_MODEL_VERSION).exists()


def test_upload_public_site_to_a_folder_writes_the_public_copy_without_a_tunnel(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    data_folder = _use_local_folders(monkeypatch, tmp_path)
    assert main(["publish-demo", "--output", str(data_folder / "site-data")]) == 0
    (data_folder / "site-live").mkdir()
    (data_folder / "site-data" / "live.json").rename(data_folder / "site-live" / "live.json")
    public_folder = tmp_path / "public"

    status = main(["upload-public-site", "--to-folder", str(public_folder)])

    assert status == 0
    assert "28 uploaded, 0 unchanged, 0 deleted" in capsys.readouterr().out
    health = contract.PipelineHealthFile.model_validate_json(
        (public_folder / "pipeline-health.json").read_bytes()
    )
    assert health.is_public_copy
    assert (public_folder / "live.json").is_file()
    assert not (public_folder / "screenshots").exists()
    assert not (data_folder / "parquet").exists()


def test_upload_public_site_to_a_folder_with_webp_screenshots_encodes_them(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    data_folder = _use_local_folders(monkeypatch, tmp_path)
    monkeypatch.setenv("PHISHING_RADAR_PUBLIC_SCREENSHOTS", "webp")
    assert main(["publish-demo", "--output", str(data_folder / "site-data")]) == 0
    public_folder = tmp_path / "public"

    assert main(["upload-public-site", "--to-folder", str(public_folder)]) == 0

    assert any((public_folder / "screenshots").glob("*.webp"))
    assert not any((public_folder / "screenshots").glob("*.png"))
