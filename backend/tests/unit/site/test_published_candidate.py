import math
from dataclasses import replace
from datetime import timedelta

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.scoring.models.combined_score import ScoreSignalKind
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskThresholds
from phishing_radar.site.contract import MAX_REASONS
from phishing_radar.site.published_candidate import (
    PublishedCandidateSelector,
    count_at_level,
    find_highest_per_registrable_domain_name,
)
from tests.examples.site_snapshot_examples import (
    COMBO,
    COMBO_ASSESSMENT,
    COMBO_ID,
    COMBO_NAME,
    COMBO_REASONS,
    FEED_ID,
    FEED_NAME,
    HOMOGLYPH_ID,
    MAPLE,
    MAPLE_CAMPAIGN,
    POLAR_CAMPAIGN,
    SUBDOMAIN_ID,
    SUBDOMAIN_NAME,
    THRESHOLDS,
    TYPO_ID,
    build_candidate_assessor,
    build_site_snapshot,
    make_risk_score,
)
from tests.fakes.fake_candidate_assessor import DEFAULT_FAKE_ASSESSMENT, FakeCandidateAssessor
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder
from tests.fakes.fake_score_combiner import (
    FAKE_COMBINED_THRESHOLDS,
    FAKE_PUSH_BY_KIND,
    FakeScoreCombiner,
    make_fake_signal,
)

SELECTOR = PublishedCandidateSelector(THRESHOLDS, FakeCandidateAssessor())
PLATEAU_THRESHOLDS = RiskThresholds(high=0.49382716049382713, medium=0.24600638977635783)


def test_scored_candidates_of_catalog_brands_are_published_highest_score_first() -> None:
    published = SELECTOR.select(build_site_snapshot())

    assert [candidate.candidate_id for candidate in published] == [
        COMBO_ID,
        HOMOGLYPH_ID,
        FEED_ID,
        TYPO_ID,
        SUBDOMAIN_ID,
    ]
    assert count_at_level(published, RiskLevel.HIGH) == 2
    assert published[0].brand == MAPLE


def test_reasons_keep_the_largest_pushes_first() -> None:
    combo = SELECTOR.select(build_site_snapshot())[0]

    assert len(combo.reasons) == MAX_REASONS
    assert [reason.feature for reason in combo.reasons][:2] == ["brand_with_phishing_word", "name_entropy"]
    assert "digit_count" not in {reason.feature for reason in combo.reasons}
    assert len(COMBO_REASONS) == MAX_REASONS + 1


def test_the_name_level_comes_from_the_full_precision_score_and_only_the_score_is_rounded() -> None:
    snapshot = build_site_snapshot()
    nearly_high = replace(
        snapshot,
        risk_score_by_candidate_id={
            **snapshot.risk_score_by_candidate_id,
            TYPO_ID: make_risk_score(TYPO_ID, 0.849996),
        },
    )

    typo = next(candidate for candidate in SELECTOR.select(nearly_high) if candidate.candidate_id == TYPO_ID)

    assert (typo.name_score, typo.name_level) == (0.85, RiskLevel.MEDIUM)
    assert (typo.risk_score, typo.risk_level) == (0.85, RiskLevel.MEDIUM)


def test_a_name_scored_exactly_on_a_calibrated_cut_off_keeps_the_models_level() -> None:
    snapshot = build_site_snapshot()
    on_cut_offs = replace(
        snapshot,
        risk_score_by_candidate_id={
            **snapshot.risk_score_by_candidate_id,
            TYPO_ID: make_risk_score(TYPO_ID, PLATEAU_THRESHOLDS.high),
            SUBDOMAIN_ID: make_risk_score(SUBDOMAIN_ID, PLATEAU_THRESHOLDS.medium),
        },
    )

    published = PublishedCandidateSelector(PLATEAU_THRESHOLDS, FakeCandidateAssessor()).select(on_cut_offs)

    by_id = {candidate.candidate_id: candidate for candidate in published}
    assert (by_id[TYPO_ID].name_score, by_id[TYPO_ID].name_level) == (0.4938, RiskLevel.HIGH)
    assert (by_id[SUBDOMAIN_ID].name_score, by_id[SUBDOMAIN_ID].name_level) == (0.246, RiskLevel.MEDIUM)


def test_a_candidate_listed_twice_is_published_once_as_last_seen() -> None:
    snapshot = build_site_snapshot()
    older_copy = replace(COMBO, last_seen_at=COMBO.first_seen_at, sighting_count=1)
    newer_copy = replace(COMBO, last_seen_at=COMBO.last_seen_at + timedelta(minutes=30), sighting_count=9)

    published = SELECTOR.select(replace(snapshot, candidates=(older_copy, *snapshot.candidates, newer_copy)))

    combos = [candidate for candidate in published if candidate.candidate_id == COMBO_ID]
    assert len(combos) == 1
    assert combos[0].candidate.sighting_count == 9


def test_equal_scores_keep_candidate_id_order() -> None:
    snapshot = build_site_snapshot()
    tied = replace(
        snapshot,
        risk_score_by_candidate_id={
            candidate_id: make_risk_score(candidate_id, 0.5)
            for candidate_id in snapshot.risk_score_by_candidate_id
        },
    )

    published_ids = [candidate.candidate_id for candidate in SELECTOR.select(tied)]

    assert published_ids == sorted(published_ids)


def test_each_candidate_carries_its_assessment_and_the_assessor_hears_of_regulator_warnings() -> None:
    assessor = build_candidate_assessor()

    published = PublishedCandidateSelector(THRESHOLDS, assessor).select(build_site_snapshot())

    assessment_by_id = {candidate.candidate_id: candidate.assessment for candidate in published}
    assert assessment_by_id[COMBO_ID] == COMBO_ASSESSMENT
    assert assessment_by_id[TYPO_ID] == DEFAULT_FAKE_ASSESSMENT
    assert len(assessor.calls) == len(published)
    assert {call.domain_name for call in assessor.calls if call.is_named_in_regulator_warning} == {
        COMBO_NAME,
        FEED_NAME,
    }


def test_without_a_score_combiner_the_name_score_is_the_published_score() -> None:
    combo = SELECTOR.select(build_site_snapshot())[0]

    assert combo.combined_score is None
    assert (combo.risk_score, combo.risk_level) == (0.93, RiskLevel.HIGH)
    assert (combo.name_score, combo.name_level) == (0.93, RiskLevel.HIGH)


def test_with_a_score_combiner_the_combined_score_ranks_and_the_name_score_is_kept() -> None:
    raising = make_fake_signal(ScoreSignalKind.REPORTED_BY_FEED)
    lowering = make_fake_signal(ScoreSignalKind.BRAND_PROTECTION_REGISTRAR)
    combiner = FakeScoreCombiner({SUBDOMAIN_NAME: [raising], COMBO_NAME: [lowering]})
    selector = PublishedCandidateSelector(THRESHOLDS, FakeCandidateAssessor(), combiner)

    published = selector.select(build_site_snapshot())

    assert [candidate.candidate_id for candidate in published] == [
        HOMOGLYPH_ID,
        FEED_ID,
        TYPO_ID,
        SUBDOMAIN_ID,
        COMBO_ID,
    ]
    subdomain, combo = published[3], published[4]
    subdomain_log_odds = math.log(0.31 / 0.69) + FAKE_PUSH_BY_KIND[ScoreSignalKind.REPORTED_BY_FEED]
    combo_log_odds = 2.0 + FAKE_PUSH_BY_KIND[ScoreSignalKind.BRAND_PROTECTION_REGISTRAR]
    assert subdomain.risk_score == round(1 / (1 + math.exp(-subdomain_log_odds)), 4)
    assert combo.risk_score == round(1 / (1 + math.exp(-combo_log_odds)), 4)
    assert (subdomain.risk_level, subdomain.name_score, subdomain.name_level) == (
        FAKE_COMBINED_THRESHOLDS.level_for(subdomain.risk_score),
        0.31,
        RiskLevel.LOW,
    )
    assert (combo.risk_level, combo.name_score, combo.name_level) == (RiskLevel.MEDIUM, 0.93, RiskLevel.HIGH)
    assert combo.combined_score is not None
    assert combo.combined_score.signals == (lowering,)
    assert combo.reasons == SELECTOR.select(build_site_snapshot())[0].reasons


def test_the_score_combiner_reads_the_rounded_name_scores_the_assessments_and_the_shared_signals() -> None:
    snapshot = build_site_snapshot()
    nearly_high = replace(
        snapshot,
        risk_score_by_candidate_id={
            **snapshot.risk_score_by_candidate_id,
            TYPO_ID: make_risk_score(TYPO_ID, 0.849996),
        },
    )
    combiner = FakeScoreCombiner()

    PublishedCandidateSelector(THRESHOLDS, build_candidate_assessor(), combiner).select(nearly_high)

    assessed_by_id = {assessed.candidate_id: assessed for assessed in combiner.assessed_candidates}
    assert set(assessed_by_id) == {COMBO_ID, HOMOGLYPH_ID, FEED_ID, SUBDOMAIN_ID, TYPO_ID}
    assert assessed_by_id[TYPO_ID].name_score == 0.85
    assert assessed_by_id[COMBO_ID].assessment == COMBO_ASSESSMENT
    assert assessed_by_id[COMBO_ID].evidence == snapshot.evidence_by_candidate_id[COMBO_ID]
    assert combiner.shared_signals == [*MAPLE_CAMPAIGN.shared_signals, *POLAR_CAMPAIGN.shared_signals]


def test_with_a_registrable_name_finder_each_candidate_carries_its_registrable_domain_name() -> None:
    selector = PublishedCandidateSelector(
        THRESHOLDS, FakeCandidateAssessor(), registrable_name_finder=FakeRegistrableDomainNameFinder()
    )

    published = selector.select(build_site_snapshot())

    registrable_by_id = {candidate.candidate_id: candidate.registrable_domain_name for candidate in published}
    assert registrable_by_id[SUBDOMAIN_ID] == DomainName("secure-portal.test")
    assert registrable_by_id[COMBO_ID] == COMBO_NAME
    assert all(
        candidate.registrable_domain_name is None for candidate in SELECTOR.select(build_site_snapshot())
    )


def test_the_highest_candidate_stands_for_its_registrable_domain_name() -> None:
    snapshot = build_site_snapshot()
    host_name = DomainName("www.mapleridgebank-login.test")
    host = replace(
        COMBO, domain_name=host_name, lookalike_match=replace(COMBO.lookalike_match, domain_name=host_name)
    )
    with_host = replace(
        snapshot,
        candidates=(host, *snapshot.candidates),
        risk_score_by_candidate_id={
            **snapshot.risk_score_by_candidate_id,
            host.candidate_id: make_risk_score(host.candidate_id, 0.4),
        },
    )
    selector = PublishedCandidateSelector(
        THRESHOLDS, FakeCandidateAssessor(), registrable_name_finder=FakeRegistrableDomainNameFinder()
    )

    highest = find_highest_per_registrable_domain_name(selector.select(with_host))

    assert highest is not None
    assert [candidate.candidate_id for candidate in highest] == [
        COMBO_ID,
        HOMOGLYPH_ID,
        FEED_ID,
        TYPO_ID,
        SUBDOMAIN_ID,
    ]
    assert find_highest_per_registrable_domain_name(SELECTOR.select(snapshot)) is None
