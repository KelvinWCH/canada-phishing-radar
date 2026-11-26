import json
import math
from pathlib import Path
from typing import Final

import pytest

from phishing_radar.assessments.models.assessment import AssessmentOutcome, AssessmentReasonKind
from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.certificates.models.certificate_stream_minute import minute_start_of
from phishing_radar.certificates.models.live_activity import LIVE_MINUTE_COUNT
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.scoring.models.combined_score import ScoreSignalKind
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskThresholds
from phishing_radar.site import contract
from phishing_radar.site.candidate_details_files import candidate_details_file_name
from phishing_radar.site.contract_schema import contract_schema_json
from phishing_radar.site.demo_site_data import DEMO_GENERATED_AT, DEMO_LIVE_DELAY, DEMO_THRESHOLDS
from tests.examples.demo_dataset import build_demo
from tests.examples.model_file_arithmetic import assert_model_file_adds_up

CONTRACT_FOLDER: Final = Path(__file__).resolve().parents[4] / "docs" / "contract"
RESERVED_SUFFIXES: Final = ("test", "example", "invalid", "example.com", "example.net", "example.org")
SHOWN_NEWEST_HIGH_COUNT: Final = 6


def _candidates() -> list[contract.CandidateRecord]:
    model = build_demo().model_by_file_name["candidates.json"]
    assert isinstance(model, contract.CandidatesFile)
    return model.candidates


def test_demo_is_deterministic() -> None:
    first = build_demo()
    second = build_demo()

    assert first.model_by_file_name == second.model_by_file_name
    assert first.png_bytes_by_file_name == second.png_bytes_by_file_name


def test_demo_files_round_trip_through_their_models() -> None:
    demo = build_demo()

    for file_name, model in demo.model_by_file_name.items():
        model_type = contract.FILE_MODEL_BY_NAME[file_name]
        assert model_type.model_validate_json(model.model_dump_json()) == model


def test_demo_uses_only_reserved_names_and_defanged_text() -> None:
    for record in _candidates():
        assert "." not in record.display_domain_name.replace("[.]", "")
        domain_name = DomainName.parse(record.display_domain_name.replace("[.]", "."))
        assert domain_name.value.endswith(tuple(f".{suffix}" for suffix in RESERVED_SUFFIXES))
        assert all(url.startswith("hxxp") for url in record.example_urls)


def test_demo_says_it_is_synthetic() -> None:
    manifest = build_demo().model_by_file_name["manifest.json"]

    assert isinstance(manifest, contract.SiteManifest)
    assert manifest.dataset_kind == "synthetic-demo"


def test_demo_screenshots_referenced_by_candidates_exist() -> None:
    demo = build_demo()
    referenced = {
        record.page.screenshot.removeprefix("screenshots/")
        for record in _candidates()
        if record.page is not None and record.page.screenshot is not None
    }

    assert referenced
    assert referenced <= set(demo.png_bytes_by_file_name)


def test_demo_shows_every_outcome_with_probably_legitimate_high_risk_candidates_among_them() -> None:
    records = _candidates()
    outcome_by_level = {(record.risk_level, record.assessment.outcome) for record in records}
    kinds = {reason.kind for record in records for reason in record.assessment.reasons}

    assert {outcome for _, outcome in outcome_by_level} == set(AssessmentOutcome)
    assert (RiskLevel.HIGH, AssessmentOutcome.PROBABLY_LEGITIMATE) in outcome_by_level
    assert kinds >= {
        AssessmentReasonKind.REPORTED_BY_FEED,
        AssessmentReasonKind.NAMED_IN_REGULATOR_WARNING,
        AssessmentReasonKind.NEWLY_REGISTERED,
        AssessmentReasonKind.BRAND_NAMED_FREE_SITE,
        AssessmentReasonKind.EMBEDS_OFFICIAL_DOMAIN_NAME,
        AssessmentReasonKind.PHISHING_WARNING_PAGE,
        AssessmentReasonKind.BRAND_ONLY_IN_SUBDOMAIN,
        AssessmentReasonKind.LONG_REGISTERED,
        AssessmentReasonKind.LURE_WORD_BESIDE_BRAND,
    }


def test_demo_shows_every_score_signal_but_the_registrys_own_page() -> None:
    combined_score_file = build_demo().model_by_file_name["combined-score.json"]
    assert isinstance(combined_score_file, contract.CombinedScoreFile)
    shown_kinds = {
        signal.kind
        for record in _candidates()
        if record.combined_score is not None
        for signal in record.combined_score.signals
    }

    assert shown_kinds == set(ScoreSignalKind) - {ScoreSignalKind.NOT_REGISTERED}
    assert {signal.kind for signal in combined_score_file.signals if signal.candidates} == shown_kinds
    assert combined_score_file.thresholds.high > combined_score_file.thresholds.medium


def test_demo_scores_add_up_from_the_name_score_and_the_signals() -> None:
    combined_score_file = build_demo().model_by_file_name["combined-score.json"]
    assert isinstance(combined_score_file, contract.CombinedScoreFile)
    thresholds = RiskThresholds(
        high=combined_score_file.thresholds.high, medium=combined_score_file.thresholds.medium
    )

    for record in _candidates():
        combined_score = record.combined_score
        assert combined_score is not None
        log_odds = combined_score.start_log_odds + sum(signal.push for signal in combined_score.signals)
        assert record.risk_score == pytest.approx(1 / (1 + math.exp(-log_odds)), abs=1e-4)
        assert record.risk_level is thresholds.level_for(record.risk_score)
        assert combined_score.name_level is DEMO_THRESHOLDS.level_for(combined_score.name_score)
        assert abs(combined_score.start_log_odds) <= combined_score_file.name_log_odds_limit
        for signal in combined_score.signals:
            assert "." not in signal.detail.replace("[.]", ""), signal.detail


def test_demo_names_a_fact_clears_are_low_whatever_their_name_score() -> None:
    clearing_kinds = {
        ScoreSignalKind.BRAND_PROTECTION_REGISTRAR,
        ScoreSignalKind.HOST_ON_PARKED_SITE,
        ScoreSignalKind.LEADS_TO_BRAND_SITE_AND_OLD,
    }
    cleared = [
        record
        for record in _candidates()
        if record.combined_score is not None
        and clearing_kinds & {signal.kind for signal in record.combined_score.signals}
    ]

    assert len(cleared) == len(clearing_kinds)
    for record in cleared:
        assert record.combined_score is not None
        assert record.risk_level is RiskLevel.LOW
        assert record.combined_score.name_level is RiskLevel.HIGH


def test_demo_shows_one_site_under_several_host_names_and_the_overview_counts_it_once() -> None:
    records = _candidates()
    overview = build_demo().model_by_file_name["overview.json"]
    assert isinstance(overview, contract.OverviewFile)
    counts = overview.totals.by_registrable_domain_name
    hosts = [
        record for record in records if record.registrable_domain_name == "cedarwallet-recovery[.]example"
    ]

    assert sorted(record.display_domain_name for record in hosts) == [
        "cedarwallet-recovery[.]example",
        "login[.]cedarwallet-recovery[.]example",
        "www[.]cedarwallet-recovery[.]example",
    ]
    assert all(record.registrable_domain_name is not None for record in records)
    assert counts is not None
    assert counts.registrable_domain_names == len({record.registrable_domain_name for record in records})
    assert counts.registrable_domain_names < len(records)
    assert counts.high + counts.medium + counts.low == counts.registrable_domain_names
    assert counts.high <= overview.totals.high


def test_demo_candidates_named_in_a_warning_carry_it_and_the_assessment_says_so() -> None:
    demo = build_demo()
    warnings = demo.model_by_file_name["regulator-warnings.json"]
    candidates = demo.model_by_file_name["candidates.json"]
    assert isinstance(warnings, contract.RegulatorWarningsFile)
    assert isinstance(candidates, contract.CandidatesFile)
    record_by_id = {record.candidate_id: record for record in candidates.candidates}
    named_pairs = [
        (warning.warning_id, candidate_id)
        for warning in warnings.warnings
        for candidate_id in warning.candidate_ids
    ]

    assert named_pairs
    for warning_id, candidate_id in named_pairs:
        assert warning_id in record_by_id[candidate_id].regulator_warning_ids
    for record in candidates.candidates:
        reason_kinds = {reason.kind for reason in record.assessment.reasons}
        assert (AssessmentReasonKind.NAMED_IN_REGULATOR_WARNING in reason_kinds) == bool(
            record.regulator_warning_ids
        )


def test_demo_has_an_unclear_candidate_with_no_reasons() -> None:
    assert any(
        record.assessment.outcome is AssessmentOutcome.UNCLEAR and not record.assessment.reasons
        for record in _candidates()
    )


def test_demo_assessment_details_are_defanged() -> None:
    for record in _candidates():
        for reason in record.assessment.reasons:
            assert "." not in reason.detail.replace("[.]", ""), reason.detail


def test_demo_overview_counts_outcomes_and_leaves_probably_legitimate_out_of_newest_high() -> None:
    demo = build_demo()
    overview = demo.model_by_file_name["overview.json"]
    assert isinstance(overview, contract.OverviewFile)
    records = _candidates()

    assert (
        overview.totals.phishing_signs + overview.totals.probably_legitimate + overview.totals.unclear
        == len(records)
    )
    assert overview.totals.probably_legitimate == sum(
        1 for record in records if record.assessment.outcome is AssessmentOutcome.PROBABLY_LEGITIMATE
    )
    assert overview.newest_high
    assert all(
        summary.assessment_outcome is not AssessmentOutcome.PROBABLY_LEGITIMATE
        for summary in overview.newest_high
    )


def test_demo_overview_shows_a_campaign_member_among_its_newest_high_risk_names() -> None:
    overview = build_demo().model_by_file_name["overview.json"]
    assert isinstance(overview, contract.OverviewFile)
    campaign_id_by_candidate_id = {record.candidate_id: record.campaign_id for record in _candidates()}

    assert any(
        campaign_id_by_candidate_id[summary.candidate_id] is not None
        for summary in overview.newest_high[:SHOWN_NEWEST_HIGH_COUNT]
    )


def test_demo_campaign_members_point_back_to_their_campaign() -> None:
    demo = build_demo()
    campaigns = demo.model_by_file_name["campaigns.json"]
    candidates = demo.model_by_file_name["candidates.json"]
    assert isinstance(campaigns, contract.CampaignsFile)
    assert isinstance(candidates, contract.CandidatesFile)
    campaign_id_by_candidate_id = {
        record.candidate_id: record.campaign_id for record in candidates.candidates
    }

    for campaign in campaigns.campaigns:
        for candidate_id in campaign.candidate_ids:
            assert campaign_id_by_candidate_id[candidate_id] == campaign.campaign_id


def test_demo_model_numbers_agree_with_each_other() -> None:
    model = build_demo().model_by_file_name["model.json"]

    assert isinstance(model, contract.ModelFile)
    assert_model_file_adds_up(model)
    assert model.tree_count == model.training_parameters.boosting_rounds
    assert [source.rows for source in model.data_sources] == [
        counts.phishing_rows_kept + counts.legitimate_rows_kept for counts in model.source_row_counts
    ]


def _live() -> contract.LiveActivityFile:
    model = build_demo().model_by_file_name["live.json"]
    assert isinstance(model, contract.LiveActivityFile)
    return model


def test_demo_live_view_covers_the_hour_before_it_was_written_with_the_last_minute_so_far() -> None:
    live = _live()
    minutes = [*live.finished_minutes, live.current_minute]

    assert live.generated_at == DEMO_GENERATED_AT + DEMO_LIVE_DELAY
    assert len(minutes) == LIVE_MINUTE_COUNT
    assert live.current_minute.minute_start == minute_start_of(live.generated_at)
    assert live.current_minute.certificates < min(minute.certificates for minute in live.finished_minutes)
    assert sum(minute.candidate_certificates for minute in minutes) >= len(live.newest_sightings)


def test_demo_live_view_names_published_and_not_yet_published_lookalikes_defanged() -> None:
    live = _live()
    published_ids = {record.candidate_id for record in _candidates()}
    sighting_ids = [sighting.candidate_id for sighting in live.newest_sightings]

    assert len(sighting_ids) == len(set(sighting_ids)) == 10
    assert 0 < len(set(sighting_ids) - published_ids) < len(sighting_ids)
    for sighting in live.newest_sightings:
        assert "." not in sighting.display_domain_name.replace("[.]", "")
        domain_name = DomainName.parse(sighting.display_domain_name.replace("[.]", "."))
        assert domain_name.value.endswith(tuple(f".{suffix}" for suffix in RESERVED_SUFFIXES))
        assert sighting.candidate_id == candidate_id_for(domain_name)


def test_demo_live_sightings_of_published_candidates_agree_with_their_records() -> None:
    record_by_id = {record.candidate_id: record for record in _candidates()}

    for sighting in _live().newest_sightings:
        record = record_by_id.get(sighting.candidate_id)
        if record is None:
            assert sighting.seen_at > DEMO_GENERATED_AT
            continue
        assert SightingSource.CERTIFICATE_STREAM in record.sources
        assert (record.brand_id, record.match_kind) == (sighting.brand_id, sighting.match_kind)
        assert sighting.seen_at > DEMO_GENERATED_AT or (
            record.first_seen_at <= sighting.seen_at <= record.last_seen_at
        )


@pytest.mark.skipif(
    not CONTRACT_FOLDER.is_dir(), reason="docs/contract is not in this checkout (container build)"
)
def test_committed_schema_matches_the_models() -> None:
    assert (CONTRACT_FOLDER / "site-data.schema.json").read_text(encoding="utf-8") == contract_schema_json()


@pytest.mark.skipif(
    not CONTRACT_FOLDER.is_dir(), reason="docs/contract is not in this checkout (container build)"
)
def test_committed_demo_dataset_matches_the_builder() -> None:
    demo = build_demo()
    folder = CONTRACT_FOLDER / "demo-site-data"

    for file_name, model in demo.model_by_file_name.items():
        assert json.loads((folder / file_name).read_text(encoding="utf-8")) == json.loads(
            model.model_dump_json()
        )
    for file_name, png_bytes in demo.png_bytes_by_file_name.items():
        assert (folder / "screenshots" / file_name).read_bytes() == png_bytes


def _demo_details_files() -> tuple[contract.CandidatesFile, dict[str, contract.CandidateDetailsFile]]:
    files = build_demo().model_by_file_name
    candidates_file = files["candidates.json"]
    assert isinstance(candidates_file, contract.CandidatesFile)
    details_file_by_name: dict[str, contract.CandidateDetailsFile] = {}
    for file_name in contract.CANDIDATE_DETAILS_FILE_NAMES:
        details_file = files[file_name]
        assert isinstance(details_file, contract.CandidateDetailsFile)
        details_file_by_name[file_name] = details_file
    return candidates_file, details_file_by_name


def _demo_details() -> tuple[contract.CandidatesFile, contract.CandidateDetailsFile]:
    candidates_file, details_file_by_name = _demo_details_files()
    detail_by_id = {
        detail.candidate_id: detail for file in details_file_by_name.values() for detail in file.candidates
    }
    details = [
        detail_by_id[record.candidate_id]
        for record in candidates_file.candidates
        if record.candidate_id in detail_by_id
    ]
    assert len(details) == len(detail_by_id)
    return candidates_file, contract.CandidateDetailsFile(
        generated_at=candidates_file.generated_at, candidates=details
    )


def test_demo_details_files_each_follow_the_candidates_of_their_digit() -> None:
    candidates_file, details_file_by_name = _demo_details_files()

    for file_name, details_file in details_file_by_name.items():
        detail_ids = [detail.candidate_id for detail in details_file.candidates]
        assert detail_ids == [
            record.candidate_id
            for record in candidates_file.candidates
            if record.candidate_id in set(detail_ids)
        ]
        assert all(candidate_details_file_name(detail_id) == file_name for detail_id in detail_ids)


def test_a_candidate_page_fetches_a_small_share_of_the_demo_details() -> None:
    _, details_file_by_name = _demo_details_files()
    byte_counts = [len(file.model_dump_json()) for file in details_file_by_name.values()]
    detail_counts = [len(file.candidates) for file in details_file_by_name.values()]

    assert max(byte_counts) <= sum(byte_counts) / 8
    assert max(detail_counts) <= sum(detail_counts) / 8


def test_demo_details_follow_the_candidates_with_a_few_left_out_or_unexplained() -> None:
    candidates_file, details_file = _demo_details()
    candidate_ids = [record.candidate_id for record in candidates_file.candidates]
    detail_ids = [detail.candidate_id for detail in details_file.candidates]

    assert detail_ids == [candidate_id for candidate_id in candidate_ids if candidate_id in set(detail_ids)]
    assert 0 < len(candidate_ids) - len(detail_ids) < len(candidate_ids) // 5
    unexplained = [detail for detail in details_file.candidates if detail.score_breakdown is None]
    assert 0 < len(unexplained) < len(detail_ids) // 5
    assert all(detail.name_variants is None for detail in unexplained)
    assert all(detail.timeline for detail in details_file.candidates)


def test_demo_name_variants_are_reserved_names_defanged() -> None:
    _, details_file = _demo_details()
    variants = [variant for detail in details_file.candidates for variant in detail.name_variants or []]

    assert variants
    for variant in variants:
        assert "." not in variant.display_domain_name.replace("[.]", "")
        domain_name = DomainName.parse(variant.display_domain_name.replace("[.]", "."))
        assert domain_name.value in RESERVED_SUFFIXES or domain_name.value.endswith(
            tuple(f".{suffix}" for suffix in RESERVED_SUFFIXES)
        )


def test_demo_breakdowns_add_up_to_each_score_and_their_spans_sit_in_the_name() -> None:
    candidates_file, details_file = _demo_details()
    record_by_id = {record.candidate_id: record for record in candidates_file.candidates}

    for detail in details_file.candidates:
        breakdown = detail.score_breakdown
        if breakdown is None:
            continue
        record = record_by_id[detail.candidate_id]
        readable = record.display_domain_name.replace("[.]", ".")
        total = breakdown.base_value + sum(item.contribution for item in breakdown.contributions)
        assert record.combined_score is not None
        assert breakdown.score == record.combined_score.name_score
        assert total == pytest.approx(breakdown.raw_value, abs=1e-3)
        assert len(breakdown.contributions) == 19
        for contribution in breakdown.contributions:
            assert all(0 <= span.start < span.end <= len(readable) for span in contribution.spans)


def test_demo_timelines_run_newest_first_and_never_after_the_publish() -> None:
    _, details_file = _demo_details()

    for detail in details_file.candidates:
        days = [event.occurred_on for event in detail.timeline]
        assert days == sorted(days, reverse=True)
        assert all(
            event.occurred_at is None or event.occurred_at <= DEMO_GENERATED_AT for event in detail.timeline
        )


def _demo_insights() -> tuple[contract.ModelInsightsFile, contract.ModelFile]:
    files = build_demo().model_by_file_name
    insights_file = files["model-insights.json"]
    model_file = files["model.json"]
    assert isinstance(insights_file, contract.ModelInsightsFile)
    assert isinstance(model_file, contract.ModelFile)
    return insights_file, model_file


def test_demo_model_insights_agree_with_the_model_file_and_with_each_other() -> None:
    insights_file, model_file = _demo_insights()
    test_split = insights_file.test_split
    test_counts = next(counts for counts in model_file.split_row_counts if counts.split == "test")
    legitimate_rows = test_split.test_rows - test_split.test_phishing_rows

    assert test_split.model_version == model_file.model_version
    assert (test_split.test_rows, test_split.test_phishing_rows) == (
        test_counts.rows,
        test_counts.phishing_rows,
    )
    assert (test_split.high_threshold, test_split.medium_threshold) == (
        model_file.thresholds.high,
        model_file.thresholds.medium,
    )
    for counts in test_split.counts_by_threshold:
        assert counts.true_positives + counts.false_negatives == test_split.test_phishing_rows
        assert counts.false_positives + counts.true_negatives == legitimate_rows
    assert sum(band.rows for band in test_split.calibration_bands) == test_split.test_rows
    assert sum(test_split.phishing_histogram) == test_split.test_phishing_rows
    assert sum(test_split.legitimate_histogram) == legitimate_rows
    assert sum(insights_file.live.histogram) == insights_file.live.candidates
    assert len(test_split.threshold_sample) == contract.MAX_THRESHOLD_SAMPLE


def test_demo_model_insights_name_only_reserved_names_defanged() -> None:
    test_split = _demo_insights()[0].test_split
    names = [
        *(sampled.display_domain_name for sampled in test_split.threshold_sample),
        *(name for band in test_split.calibration_bands for name in band.example_names),
    ]

    assert names
    for name in names:
        assert "." not in name.replace("[.]", "")
        domain_name = DomainName.parse(name.replace("[.]", "."))
        assert domain_name.value.endswith(tuple(f".{suffix}" for suffix in RESERVED_SUFFIXES))
