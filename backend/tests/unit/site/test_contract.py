import json
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site import contract
from phishing_radar.site.contract_schema import contract_schema_json
from phishing_radar.site.defanged_text import defang_domain_name, defang_ip_text, defang_url
from tests.examples.demo_dataset import build_demo

NOW = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)


def test_timestamps_serialize_in_utc_with_z() -> None:
    bucket = contract.DayCount(date=NOW.date(), count=3)
    status = contract.StorageStatus(data_bytes=1, disk_free_bytes=2)
    file = contract.CandidatesFile(generated_at=NOW, candidates=[])

    assert json.loads(file.model_dump_json())["generated_at"] == "2026-12-09T05:00:00Z"
    assert json.loads(bucket.model_dump_json()) == {"date": "2026-12-09", "count": 3}
    assert status.data_bytes == 1


def test_timestamps_must_be_utc() -> None:
    with pytest.raises(ValidationError):
        contract.CandidatesFile(generated_at=NOW.astimezone(timezone(timedelta(hours=-5))), candidates=[])


def test_models_refuse_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        contract.DayCount.model_validate_json('{"date": "2026-12-09", "count": 1, "extra": true}')


def test_scores_and_counts_are_range_checked() -> None:
    with pytest.raises(ValidationError):
        contract.ScoreBucket(bucket_start=0.0, bucket_end=1.5, candidates=1)
    with pytest.raises(ValidationError):
        contract.DayCount(date=NOW.date(), count=-1)


def test_candidate_ids_must_be_twelve_hex_characters() -> None:
    with pytest.raises(ValidationError):
        contract.CampaignRecord(
            campaign_id="cmp-x",
            label="x",
            candidate_ids=["not-an-id"],
            candidate_count=1,
            brand_ids=[],
            max_risk_score=0.5,
            risk_level=RiskLevel.LOW,
            first_seen_at=NOW,
            last_seen_at=NOW,
            shared_signals=[],
        )


def test_schema_has_every_file_model_under_its_contract_name() -> None:
    schema = json.loads(contract_schema_json())

    for model in contract.FILE_MODEL_BY_NAME.values():
        assert model.__name__ in schema["$defs"]
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert contract_schema_json() == contract_schema_json()


def test_fields_added_after_version_one_shipped_are_optional_in_the_schema() -> None:
    definitions = json.loads(contract_schema_json())["$defs"]

    assert "combined_score" not in definitions["CandidateRecord"]["required"]
    assert "registrable_domain_name" not in definitions["CandidateRecord"]["required"]
    assert "by_registrable_domain_name" not in definitions["OverviewTotals"]["required"]
    assert "device" not in definitions["PipelineHealthFile"]["required"]
    assert "regulator_warning_ids" in definitions["CandidateRecord"]["required"]


def test_a_candidates_file_from_before_the_combined_score_still_validates() -> None:
    demo_candidates = build_demo().model_by_file_name["candidates.json"]
    older = json.loads(demo_candidates.model_dump_json())
    for record in older["candidates"]:
        del record["combined_score"]
        del record["registrable_domain_name"]

    file = contract.CandidatesFile.model_validate_json(json.dumps(older))

    assert file.candidates
    assert all(record.combined_score is None for record in file.candidates)
    assert all(record.registrable_domain_name is None for record in file.candidates)


def test_data_file_names_exclude_the_manifest() -> None:
    assert "manifest.json" not in contract.DATA_FILE_NAMES
    assert len(contract.DATA_FILE_NAMES) == len(contract.FILE_MODEL_BY_NAME) - 1


def test_defanged_text_has_no_clickable_dots() -> None:
    assert defang_domain_name(DomainName.parse("login.bücher-bank.test")) == "login[.]bücher-bank[.]test"
    assert (
        defang_url(Url.parse("https://login.example.test/a.php")) == "hxxps://login[.]example[.]test/a[.]php"
    )
    assert defang_ip_text("192.0.2.7") == "192[.]0[.]2[.]7"
