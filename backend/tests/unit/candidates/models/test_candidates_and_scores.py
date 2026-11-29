import hashlib
from datetime import UTC, date, datetime, timedelta

import pytest

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.campaigns.models.campaign import Campaign, CampaignId, SharedSignal, SignalKind
from phishing_radar.candidates.models.candidate import (
    Candidate,
    CandidateId,
    candidate_id_for,
    parse_candidate_id,
)
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.job_run import JobRun, JobState, SourceFetch, SourceState
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import (
    Evidence,
    HostingRecord,
    PageCodeRecord,
    PageRecord,
    RegistrationRecord,
    parse_capture_id,
)
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning, RegulatorWarningKind
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore, RiskThresholds, ScoreReason

NOW = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
LOOKALIKE = DomainName("examp1ebank-login.test")
MATCH = LookalikeMatch(
    domain_name=LOOKALIKE,
    brand_id=BrandId("example-bank"),
    match_kind=MatchKind.COMBO,
    matched_text="examp1ebank",
    similarity_ratio=0.91,
)


def _candidate(**changes: datetime) -> Candidate:
    return Candidate(
        domain_name=LOOKALIKE,
        lookalike_match=MATCH,
        first_seen_at=changes.get("first_seen_at", NOW),
        last_seen_at=changes.get("last_seen_at", NOW),
        sources=frozenset({SightingSource.CERTIFICATE_STREAM}),
        sighting_count=1,
    )


def test_candidate_id_is_twelve_hex_characters_of_the_sha256() -> None:
    candidate_id = candidate_id_for(DomainName("example.test"))

    assert candidate_id == hashlib.sha256(b"example.test").hexdigest()[:12]
    assert candidate_id == parse_candidate_id(candidate_id)
    assert _candidate().candidate_id == candidate_id_for(LOOKALIKE)


def test_candidate_id_is_stable_for_the_same_name() -> None:
    assert candidate_id_for(LOOKALIKE) == candidate_id_for(DomainName.parse("EXAMP1EBANK-login.test."))


@pytest.mark.parametrize("raw", ["ABCDEF123456", "abc", "g" * 12, "a" * 13])
def test_parse_candidate_id_rejects_malformed_ids(raw: str) -> None:
    with pytest.raises(InvalidValueError):
        parse_candidate_id(raw)


def test_candidate_last_seen_cannot_precede_first_seen() -> None:
    with pytest.raises(InvalidValueError):
        _candidate(first_seen_at=NOW, last_seen_at=NOW - timedelta(seconds=1))


def test_candidate_match_must_be_for_its_own_name() -> None:
    with pytest.raises(InvalidValueError):
        Candidate(
            domain_name=DomainName("other.test"),
            lookalike_match=MATCH,
            first_seen_at=NOW,
            last_seen_at=NOW,
            sources=frozenset({SightingSource.PHISHUNT}),
            sighting_count=1,
        )


@pytest.mark.parametrize("ratio", [-0.01, 1.01, float("nan")])
def test_lookalike_match_similarity_must_be_a_ratio(ratio: float) -> None:
    with pytest.raises(InvalidValueError):
        LookalikeMatch(
            domain_name=LOOKALIKE,
            brand_id=BrandId("example-bank"),
            match_kind=MatchKind.TYPO,
            matched_text="examp1ebank",
            similarity_ratio=ratio,
        )


@pytest.mark.parametrize(
    ("score", "level"),
    [(0.95, RiskLevel.HIGH), (0.9, RiskLevel.HIGH), (0.75, RiskLevel.MEDIUM), (0.69, RiskLevel.LOW)],
)
def test_thresholds_map_scores_to_levels(score: float, level: RiskLevel) -> None:
    assert RiskThresholds(high=0.9, medium=0.7).level_for(score) is level


def test_thresholds_must_be_ordered() -> None:
    with pytest.raises(InvalidValueError):
        RiskThresholds(high=0.5, medium=0.7)


def test_risk_score_rejects_values_outside_zero_to_one() -> None:
    with pytest.raises(InvalidValueError):
        RiskScore(
            candidate_id=CandidateId("a" * 12),
            value=1.2,
            level=RiskLevel.HIGH,
            reasons=(),
            model_version="risk-model-v1",
            scored_at=NOW,
        )


@pytest.mark.parametrize(
    ("feature", "label"), [("Brand Word", "ok"), ("brand_word", ""), ("brand_word", "x" * 61)]
)
def test_score_reason_validates_its_key_and_label(feature: str, label: str) -> None:
    with pytest.raises(InvalidValueError):
        ScoreReason(feature=feature, label=label, contribution=0.2)


def test_score_reason_rejects_infinite_contributions() -> None:
    with pytest.raises(InvalidValueError):
        ScoreReason(feature="brand_word", label="Brand word", contribution=float("inf"))


def test_registration_age_in_days() -> None:
    record = RegistrationRecord(
        domain_name=LOOKALIKE,
        registered_on=date(2026, 12, 7),
        registrar_name="Example Registrar",
        checked_at=NOW,
    )

    assert record.age_days(date(2026, 12, 9)) == 2
    assert record.age_days(date(2026, 12, 1)) == 0


def test_registration_age_is_unknown_without_a_date() -> None:
    record = RegistrationRecord(
        domain_name=LOOKALIKE, registered_on=None, registrar_name=None, checked_at=NOW
    )

    assert record.age_days(date(2026, 12, 9)) is None


def test_hosting_record_validates_asn_and_country() -> None:
    with pytest.raises(InvalidValueError):
        HostingRecord(
            candidate_id=CandidateId("a" * 12),
            ip=None,
            asn=0,
            asn_name=None,
            country_code=None,
            checked_at=NOW,
        )
    with pytest.raises(InvalidValueError):
        HostingRecord(
            candidate_id=CandidateId("a" * 12),
            ip=None,
            asn=64500,
            asn_name=None,
            country_code="ca",
            checked_at=NOW,
        )


def test_page_record_only_links_to_urlscan() -> None:
    with pytest.raises(InvalidValueError):
        PageRecord(
            candidate_id=CandidateId("a" * 12),
            captured_at=NOW,
            title="Sign in",
            final_url=None,
            has_login_form=True,
            urlscan_result_url=Url.parse("https://example.test/result/1"),
        )


def test_page_record_accepts_a_urlscan_result_link_and_hashes() -> None:
    record = PageRecord(
        candidate_id=CandidateId("a" * 12),
        captured_at=NOW,
        title="Sign in",
        final_url=None,
        has_login_form=True,
        html_sha256="0" * 64,
        perceptual_hash="f" * 16,
        capture_id=parse_capture_id("1" * 16),
        urlscan_result_url=Url.parse("https://urlscan.io/result/00000000-0000-0000-0000-000000000000/"),
    )

    assert record.has_login_form


def test_evidence_parts_must_share_the_candidate_id() -> None:
    hosting = HostingRecord(
        candidate_id=CandidateId("b" * 12),
        ip=None,
        asn=None,
        asn_name=None,
        country_code=None,
        checked_at=NOW,
    )

    with pytest.raises(InvalidValueError):
        Evidence(candidate_id=CandidateId("a" * 12), hosting=hosting)


def _page_code(candidate_id: CandidateId, captured_at: datetime) -> PageCodeRecord:
    return PageCodeRecord(
        candidate_id=candidate_id,
        capture_id=parse_capture_id("0123456789abcdef"),
        captured_at=captured_at,
        signs=frozenset({PageCodeSign.HIDES_FROM_SEARCH_ENGINES}),
        loaded_from_domain_names=frozenset({DomainName("cdn.example.com")}),
    )


def test_page_code_record_validates_its_capture_time_and_size() -> None:
    candidate_id = CandidateId("a" * 12)
    with pytest.raises(InvalidValueError):
        PageCodeRecord(
            candidate_id=candidate_id,
            capture_id=parse_capture_id("0123456789abcdef"),
            captured_at=datetime(2026, 12, 9),  # noqa: DTZ001
            signs=None,
            loaded_from_domain_names=frozenset(),
        )
    with pytest.raises(InvalidValueError):
        PageCodeRecord(
            candidate_id=candidate_id,
            capture_id=parse_capture_id("0123456789abcdef"),
            captured_at=NOW,
            signs=None,
            loaded_from_domain_names=frozenset(DomainName(f"cdn{index}.example.com") for index in range(51)),
        )


def test_evidence_page_code_must_come_from_the_same_capture_as_its_page() -> None:
    candidate_id = CandidateId("a" * 12)
    page = PageRecord(
        candidate_id=candidate_id, captured_at=NOW, title=None, final_url=None, has_login_form=None
    )

    evidence = Evidence(candidate_id=candidate_id, page=page, page_code=_page_code(candidate_id, NOW))

    assert evidence.page_code is not None
    with pytest.raises(InvalidValueError):
        Evidence(candidate_id=candidate_id, page_code=_page_code(candidate_id, NOW))
    with pytest.raises(InvalidValueError):
        Evidence(
            candidate_id=candidate_id,
            page=page,
            page_code=_page_code(candidate_id, NOW - timedelta(hours=1)),
        )
    with pytest.raises(InvalidValueError):
        Evidence(candidate_id=candidate_id, page=page, page_code=_page_code(CandidateId("b" * 12), NOW))


def test_campaign_needs_two_candidates_and_signals_within_it() -> None:
    first, second, outsider = CandidateId("a" * 12), CandidateId("b" * 12), CandidateId("c" * 12)
    signal = SharedSignal(kind=SignalKind.IP, value="192.0.2.10", candidate_ids=frozenset({first, second}))

    campaign = Campaign(
        campaign_id=CampaignId("cmp-aaaaaaaaaaaa"),
        candidate_ids=frozenset({first, second}),
        shared_signals=(signal,),
    )

    assert campaign.candidate_ids == {first, second}
    with pytest.raises(InvalidValueError):
        Campaign(campaign_id=CampaignId("cmp-x"), candidate_ids=frozenset({first}), shared_signals=(signal,))
    with pytest.raises(InvalidValueError):
        Campaign(
            campaign_id=CampaignId("cmp-x"),
            candidate_ids=frozenset({first, outsider}),
            shared_signals=(signal,),
        )


def test_shared_signal_links_at_least_two_candidates() -> None:
    with pytest.raises(InvalidValueError):
        SharedSignal(kind=SignalKind.IP, value="192.0.2.10", candidate_ids=frozenset({CandidateId("a" * 12)}))


def test_regulator_warning_id_is_stable() -> None:
    warning = RegulatorWarning(
        regulator="OSC",
        kind=RegulatorWarningKind.INVESTOR_WARNING,
        title="Example Capital Ltd.",
        published_on=date(2026, 12, 3),
        url=Url.parse("https://www.example.test/warnings/example-capital"),
        named_domain_names=frozenset({DomainName("example-capital.test")}),
    )

    assert len(warning.warning_id) == 12
    assert (
        warning.warning_id
        == RegulatorWarning(
            regulator="OSC",
            kind=RegulatorWarningKind.INVESTOR_WARNING,
            title="Changed title",
            published_on=date(2026, 12, 4),
            url=Url.parse("https://www.example.test/warnings/example-capital"),
        ).warning_id
    )


def test_job_run_duration_and_validation() -> None:
    run = JobRun(
        job_name="collect-feeds",
        state=JobState.OK,
        started_at=NOW,
        finished_at=NOW + timedelta(seconds=12),
        item_count=40,
        message=None,
    )

    assert run.duration_seconds == 12.0
    with pytest.raises(InvalidValueError):
        JobRun(
            job_name="collect-feeds",
            state=JobState.OK,
            started_at=NOW,
            finished_at=NOW - timedelta(seconds=1),
            item_count=None,
            message=None,
        )


def test_running_job_has_no_duration() -> None:
    run = JobRun(
        job_name="publish",
        state=JobState.RUNNING,
        started_at=NOW,
        finished_at=None,
        item_count=None,
        message=None,
    )

    assert run.duration_seconds is None


def test_source_fetch_rejects_negative_counts() -> None:
    with pytest.raises(InvalidValueError):
        SourceFetch(
            source_id="phishunt",
            state=SourceState.OK,
            fetched_at=NOW,
            item_count=-1,
            skipped_line_count=0,
            message=None,
        )
