from dataclasses import replace
from datetime import timedelta
from typing import override

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.interfaces.score_combiner import ScoreCombiner
from phishing_radar.scoring.models.combined_score import ScoreSignalKind
from phishing_radar.scoring.models.name_variant import NameEditKind, NameVariant
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskThresholds
from phishing_radar.site import contract
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.site.model_insights_file_builder import ModelInsightsFileBuilder
from phishing_radar.site.published_candidate import PublishedCandidateSelector
from tests.examples.site_snapshot_examples import (
    COMBO_NAME,
    FEED_NAME,
    HOMOGLYPH_NAME,
    MAPLE,
    NOW,
    THRESHOLDS,
    TYPO_NAME,
    UNSCORED_NAME,
    build_site_snapshot,
    build_test_split_insights,
    make_candidate,
)
from tests.fakes.fake_candidate_assessor import FakeCandidateAssessor
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_name_variant_maker import FakeNameVariantMaker
from tests.fakes.fake_risk_model import FakeRiskModel
from tests.fakes.fake_score_combiner import FakeScoreCombiner, make_fake_signal

PORTAL_NAME = DomainName("mapleridgebank.secure-portal.test")
PORTAL_REGISTRABLE_NAME = DomainName("secure-portal.test")
OLDER_NAME = DomainName("mapleridgebank-verify.test")
OWNED_NAME = DomainName("verify.mapleridge.example")
OWNED_REGISTRABLE_NAME = DomainName("mapleridge.example")
STREAM_ONLY = frozenset({SightingSource.CERTIFICATE_STREAM})
PORTAL = make_candidate(
    PORTAL_NAME,
    MAPLE,
    MatchKind.BRAND_IN_SUBDOMAIN,
    first_seen_at=NOW - timedelta(days=1),
    last_seen_at=NOW - timedelta(hours=1),
    sources=STREAM_ONLY,
)
OLDER = make_candidate(
    OLDER_NAME,
    MAPLE,
    MatchKind.COMBO,
    first_seen_at=NOW - timedelta(days=8),
    last_seen_at=NOW - timedelta(days=8),
    sources=STREAM_ONLY,
)
OWNED = make_candidate(
    OWNED_NAME,
    MAPLE,
    MatchKind.BRAND_IN_SUBDOMAIN,
    first_seen_at=NOW - timedelta(days=2),
    last_seen_at=NOW - timedelta(days=2),
    sources=STREAM_ONLY,
)
SCORE_BY_DOMAIN_NAME = {
    str(COMBO_NAME): 0.93,
    str(HOMOGLYPH_NAME): 0.88,
    str(TYPO_NAME): 0.61,
    str(FEED_NAME): 0.72,
    str(PORTAL_NAME): 0.9,
    str(PORTAL_REGISTRABLE_NAME): 0.3,
    str(OLDER_NAME): 0.7,
    str(OWNED_NAME): 0.9,
}
PLATEAU_THRESHOLDS = RiskThresholds(high=0.49382716049382713, medium=0.24600638977635783)
VARIANT_MAKER = FakeNameVariantMaker(
    {
        PORTAL_NAME: [
            NameVariant(edit_kind=NameEditKind.WITHOUT_BRAND_WORD, domain_name=DomainName("portal.test")),
            NameVariant(edit_kind=NameEditKind.REGISTRABLE_DOMAIN_NAME, domain_name=PORTAL_REGISTRABLE_NAME),
        ],
        OWNED_NAME: [
            NameVariant(edit_kind=NameEditKind.REGISTRABLE_DOMAIN_NAME, domain_name=OWNED_REGISTRABLE_NAME)
        ],
    }
)


class UnreadableRiskModel(FakeRiskModel):
    """A model whose folder can't be read."""

    @property
    @override
    def model_version(self) -> str:
        raise ConfigurationError("no trained model")


def _fake_model() -> FakeRiskModel:
    return FakeRiskModel(FakeClock(NOW), score_by_domain_name=SCORE_BY_DOMAIN_NAME)


def _snapshot_scored_by(model: RiskModel) -> SiteSnapshot:
    snapshot = build_site_snapshot()
    candidates = (*snapshot.candidates, PORTAL, OLDER, OWNED)
    scored = [candidate for candidate in candidates if candidate.domain_name != UNSCORED_NAME]
    risk_scores = model.score(scored, [Evidence(candidate_id=candidate.candidate_id) for candidate in scored])
    return replace(
        snapshot,
        candidates=candidates,
        risk_score_by_candidate_id={risk_score.candidate_id: risk_score for risk_score in risk_scores},
    )


def _build(
    snapshot: SiteSnapshot,
    model: RiskModel,
    test_split: contract.TestSplitInsights | None = None,
    score_combiner: ScoreCombiner | None = None,
    thresholds: RiskThresholds = THRESHOLDS,
) -> contract.ModelInsightsFile | None:
    selector = PublishedCandidateSelector(thresholds, FakeCandidateAssessor(), score_combiner)
    return ModelInsightsFileBuilder(
        generated_at=NOW,
        test_split=test_split or build_test_split_insights(),
        thresholds=thresholds,
        stored_score_by_candidate_id=snapshot.risk_score_by_candidate_id,
        risk_model=model,
        name_variant_maker=VARIANT_MAKER,
        brands=snapshot.brands,
    ).build(selector.select(snapshot))


def test_the_live_histogram_counts_certificate_stream_candidates_first_seen_in_the_last_seven_days() -> None:
    model = _fake_model()

    insights_file = _build(_snapshot_scored_by(model), model)

    assert insights_file is not None
    live = insights_file.live
    assert live.window_days == 7
    assert live.candidates == 5
    nonzero_bins = {index: count for index, count in enumerate(live.histogram) if count}
    assert nonzero_bins == {30: 1, 44: 1, 45: 2, 46: 1}


def test_the_live_comparison_reads_name_scores_and_name_levels_whatever_the_combined_score() -> None:
    model = _fake_model()
    snapshot = _snapshot_scored_by(model)
    lowering = FakeScoreCombiner(
        default_signals=[make_fake_signal(ScoreSignalKind.BRAND_PROTECTION_REGISTRAR)]
    )

    insights_file = _build(snapshot, model, score_combiner=lowering)

    assert insights_file is not None
    assert insights_file == _build(snapshot, model)


def test_each_level_is_counted_against_the_level_of_the_registrable_domain_name_alone() -> None:
    model = _fake_model()

    insights_file = _build(_snapshot_scored_by(model), model)

    assert insights_file is not None
    count_by_change = {
        (cell.risk_level, cell.level_without_subdomains): cell.candidates
        for cell in insights_file.live.without_subdomains
    }
    assert len(insights_file.live.without_subdomains) == 9
    assert {change: count for change, count in count_by_change.items() if count} == {
        (RiskLevel.HIGH, RiskLevel.HIGH): 2,
        (RiskLevel.HIGH, RiskLevel.LOW): 1,
        (RiskLevel.MEDIUM, RiskLevel.MEDIUM): 2,
    }
    assert model.scored_domain_name_batches == [[PORTAL_REGISTRABLE_NAME]]
    assert model.explained_domain_names == []


def test_names_scored_exactly_on_calibrated_cut_offs_keep_the_models_levels_in_the_level_table() -> None:
    model = FakeRiskModel(
        FakeClock(NOW),
        score_by_domain_name={
            **SCORE_BY_DOMAIN_NAME,
            str(PORTAL_NAME): PLATEAU_THRESHOLDS.high,
            str(PORTAL_REGISTRABLE_NAME): PLATEAU_THRESHOLDS.medium,
        },
    )

    insights_file = _build(_snapshot_scored_by(model), model, thresholds=PLATEAU_THRESHOLDS)

    assert insights_file is not None
    count_by_change = {
        (cell.risk_level, cell.level_without_subdomains): cell.candidates
        for cell in insights_file.live.without_subdomains
    }
    assert count_by_change[(RiskLevel.HIGH, RiskLevel.MEDIUM)] == 1
    assert count_by_change[(RiskLevel.MEDIUM, RiskLevel.LOW)] == 0


def test_scores_saved_from_another_model_version_are_left_out_of_the_histogram_and_the_level_table() -> None:
    model = _fake_model()
    snapshot = _snapshot_scored_by(model)
    other_version = {
        candidate_id: replace(risk_score, model_version="risk-model-v0")
        for candidate_id, risk_score in snapshot.risk_score_by_candidate_id.items()
    }

    insights_file = _build(replace(snapshot, risk_score_by_candidate_id=other_version), model)

    assert insights_file is not None
    assert insights_file.live.candidates == 0
    assert sum(insights_file.live.histogram) == 0
    assert all(cell.candidates == 0 for cell in insights_file.live.without_subdomains)
    assert model.scored_domain_name_batches == []


def test_the_test_split_is_published_with_every_reason_label_defanged() -> None:
    test_split = build_test_split_insights()
    first = test_split.threshold_sample[0]
    labelled = first.model_copy(
        update={
            "reasons": [
                contract.ScoreReasonRecord(
                    feature="brand_similarity", label="Close to mapleridgebank.test", contribution=1.2
                )
            ]
        }
    )
    with_label = test_split.model_copy(
        update={"threshold_sample": [labelled, *test_split.threshold_sample[1:]]}
    )
    model = _fake_model()

    insights_file = _build(_snapshot_scored_by(model), model, with_label)

    assert insights_file is not None
    published = insights_file.test_split
    assert published.threshold_sample[0].reasons[0].label == "Close to mapleridgebank[.]test"
    assert published.threshold_sample[1:] == test_split.threshold_sample[1:]
    assert published.counts_by_threshold == test_split.counts_by_threshold
    assert insights_file.generated_at == NOW


def test_test_split_names_are_published_defanged_even_when_insights_hold_them_plain() -> None:
    test_split = build_test_split_insights()
    first_name = test_split.threshold_sample[0].model_copy(
        update={"display_domain_name": "login.example.test"}
    )
    first_band = test_split.calibration_bands[0].model_copy(
        update={"example_names": ["secure.example.test", "already[.]example[.]test"]}
    )
    plain = test_split.model_copy(
        update={
            "threshold_sample": [first_name, *test_split.threshold_sample[1:]],
            "calibration_bands": [first_band, *test_split.calibration_bands[1:]],
        }
    )
    model = _fake_model()

    insights_file = _build(_snapshot_scored_by(model), model, plain)

    assert insights_file is not None
    published = insights_file.test_split
    assert published.threshold_sample[0].display_domain_name == "login[.]example[.]test"
    assert published.calibration_bands[0].example_names == [
        "secure[.]example[.]test",
        "already[.]example[.]test",
    ]
    assert published.threshold_sample[1:] == test_split.threshold_sample[1:]
    assert published.calibration_bands[1:] == test_split.calibration_bands[1:]


def test_nothing_is_built_while_another_model_scores_or_the_model_cannot_be_read() -> None:
    model = _fake_model()
    snapshot = _snapshot_scored_by(model)
    older_split = build_test_split_insights().model_copy(update={"model_version": "risk-model-v0"})

    assert _build(snapshot, model, older_split) is None
    assert _build(snapshot, UnreadableRiskModel(FakeClock(NOW))) is None
