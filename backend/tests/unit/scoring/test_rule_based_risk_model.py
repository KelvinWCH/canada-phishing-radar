import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.scoring.models.score_breakdown import ContributionScale
from phishing_radar.scoring.risk_features import RiskFeature, RiskFeatures
from phishing_radar.scoring.rule_based_risk_model import (
    BASE_SCORE,
    RULE_THRESHOLDS,
    RULES_MODEL_VERSION,
    RuleBasedRiskModel,
)
from tests.examples.risk_model_examples import make_candidate
from tests.fakes.fake_clock import DEFAULT_START, FakeClock


@pytest.fixture
def rules(fictional_risk_features: RiskFeatures) -> RuleBasedRiskModel:
    return RuleBasedRiskModel(fictional_risk_features, FakeClock())


def _evidence_for(texts: list[str]) -> list[Evidence]:
    return [Evidence(candidate_id=make_candidate(text).candidate_id) for text in texts]


def test_brand_word_with_a_lure_scores_medium_and_says_why(rules: RuleBasedRiskModel) -> None:
    texts = ["examplebank-login.test"]

    [score] = rules.score([make_candidate(text) for text in texts], _evidence_for(texts))

    assert score.value == pytest.approx(BASE_SCORE + 0.35 + 0.1 + 0.1)
    assert score.level is RiskLevel.MEDIUM
    assert score.model_version == RULES_MODEL_VERSION
    assert score.scored_at == DEFAULT_START
    assert score.candidate_id == make_candidate(texts[0]).candidate_id
    assert score.reasons[0].label == "Brand word + 'login'"
    assert score.reasons[0].contribution == 0.35
    assert [reason.contribution for reason in score.reasons] == sorted(
        (reason.contribution for reason in score.reasons), reverse=True
    )


def test_more_warning_signs_make_it_high_and_the_score_stops_at_one(rules: RuleBasedRiskModel) -> None:
    texts = ["secure-login-verify-update.examp1ebank.freehost.test"]

    [score] = rules.score([make_candidate(text) for text in texts], _evidence_for(texts))

    assert score.value == 1.0
    assert score.level is RiskLevel.HIGH
    assert len(score.reasons) == 5


def test_a_plain_name_keeps_the_base_score_and_gives_no_reasons(rules: RuleBasedRiskModel) -> None:
    texts = ["bakery.test"]

    [score] = rules.score([make_candidate(text) for text in texts], _evidence_for(texts))

    assert score.value == BASE_SCORE
    assert score.level is RiskLevel.LOW
    assert score.reasons == ()


def test_thresholds_are_set_by_hand_with_medium_below_high() -> None:
    assert RULE_THRESHOLDS.medium < RULE_THRESHOLDS.high


def test_score_needs_one_evidence_entry_per_candidate(rules: RuleBasedRiskModel) -> None:
    with pytest.raises(InvalidValueError):
        rules.score([make_candidate("examplebank-login.test")], [])


def test_no_candidates_means_no_scores(rules: RuleBasedRiskModel) -> None:
    assert rules.score([], []) == []
    assert rules.model_version == RULES_MODEL_VERSION


@pytest.mark.parametrize(
    "text", ["examplebank-login.test", "examp1ebank-secure-verify.freehost.test", "bakery.test"]
)
def test_explain_gives_each_features_points_from_the_base_score(rules: RuleBasedRiskModel, text: str) -> None:
    candidate = make_candidate(text)
    [risk_score] = rules.score([candidate], [Evidence(candidate_id=candidate.candidate_id)])

    breakdown = rules.explain(candidate.domain_name)

    assert breakdown.scale is ContributionScale.SCORE_POINTS
    assert breakdown.base_value == BASE_SCORE
    assert breakdown.score == breakdown.uncalibrated_score == risk_score.value
    assert [reason.feature for reason in breakdown.reasons] == [feature.value for feature in RiskFeature]
    assert breakdown.raw_value == pytest.approx(
        BASE_SCORE + sum(reason.contribution for reason in breakdown.reasons)
    )
    assert min(1.0, breakdown.raw_value) == pytest.approx(breakdown.score)


def test_scoring_names_in_a_batch_gives_exactly_the_score_each_explanation_gives(
    rules: RuleBasedRiskModel,
) -> None:
    domain_names = [
        DomainName.parse(text)
        for text in ("examplebank-login.test", "examp1ebank-secure-verify.freehost.test", "bakery.test")
    ]

    scores = rules.score_domain_names(domain_names)

    assert scores == [rules.explain(domain_name).score for domain_name in domain_names]
    assert rules.score_domain_names([]) == []


def test_features_no_rule_reads_add_nothing(rules: RuleBasedRiskModel) -> None:
    breakdown = rules.explain(DomainName.parse("examplebank-login.test"))
    contribution_by_feature = {reason.feature: reason.contribution for reason in breakdown.reasons}

    assert contribution_by_feature[RiskFeature.NAME_ENTROPY] == 0.0
    assert contribution_by_feature[RiskFeature.BRAND_WITH_PHISHING_WORD] > 0
