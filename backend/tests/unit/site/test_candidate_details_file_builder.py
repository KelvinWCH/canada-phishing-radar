from dataclasses import replace
from datetime import timedelta
from typing import override

import pytest

from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from phishing_radar.scoring.interfaces.name_variant_maker import NameVariantMaker
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.interfaces.score_combiner import ScoreCombiner
from phishing_radar.scoring.models.combined_score import ScoreSignalKind
from phishing_radar.scoring.models.name_variant import NameEditKind, NameVariant
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskThresholds
from phishing_radar.site import contract
from phishing_radar.site.candidate_details_file_builder import CandidateDetailsFileBuilder
from phishing_radar.site.candidate_timeline_builder import CandidateTimelineBuilder
from phishing_radar.site.defanged_text import defang_domain_name
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.site.newest_certificate_finder import NewestCertificateFinder
from phishing_radar.site.published_candidate import PublishedCandidateSelector
from phishing_radar.site.regulator_warning_links import RegulatorWarningLinks
from phishing_radar.site.visual_check_record_builder import VisualCheckRecordBuilder
from tests.examples.site_snapshot_examples import (
    COMBO_CAPTURE_ID,
    COMBO_ID,
    COMBO_NAME,
    HOMOGLYPH_ID,
    MAPLE,
    NOW,
    THRESHOLDS,
    build_site_snapshot,
    make_candidate,
)
from tests.fakes.fake_candidate_assessor import FakeCandidateAssessor
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_name_variant_maker import FakeNameVariantMaker
from tests.fakes.fake_risk_model import FakeRiskModel
from tests.fakes.fake_score_combiner import FakeScoreCombiner, make_fake_signal
from tests.fakes.visual_closeness_examples import OWN_PAGE_REFERENCE, closeness_at

LOOKALIKE_VARIANT = NameVariant(
    edit_kind=NameEditKind.WITHOUT_BRAND_WORD, domain_name=DomainName("login.test")
)
OFFICIAL_VARIANT = NameVariant(
    edit_kind=NameEditKind.WITHOUT_PHISHING_WORDS, domain_name=DomainName("mapleridgebank.test")
)
VARIANT_MAKER = FakeNameVariantMaker({COMBO_NAME: [OFFICIAL_VARIANT, LOOKALIKE_VARIANT]})
PLATEAU_THRESHOLDS = RiskThresholds(high=0.49382716049382713, medium=0.24600638977635783)


class UnreadableRiskModel(FakeRiskModel):
    """A model whose folder can't be read."""

    @property
    @override
    def model_version(self) -> str:
        raise ConfigurationError("no trained model")


def _fake_model() -> FakeRiskModel:
    return FakeRiskModel(FakeClock(NOW), score_by_domain_name={str(COMBO_NAME): 0.93, "login.test": 0.12})


def _scored_by(snapshot: SiteSnapshot, model: RiskModel) -> SiteSnapshot:
    scored = [
        candidate
        for candidate in snapshot.candidates
        if candidate.candidate_id in snapshot.risk_score_by_candidate_id
    ]
    risk_scores = model.score(scored, [Evidence(candidate_id=candidate.candidate_id) for candidate in scored])
    return replace(snapshot, risk_score_by_candidate_id={score.candidate_id: score for score in risk_scores})


def _build(
    snapshot: SiteSnapshot,
    risk_model: RiskModel | None,
    variant_maker: NameVariantMaker | None = VARIANT_MAKER,
    score_combiner: ScoreCombiner | None = None,
    thresholds: RiskThresholds = THRESHOLDS,
) -> dict[str, contract.CandidateDetailRecord]:
    selector = PublishedCandidateSelector(thresholds, FakeCandidateAssessor(), score_combiner)
    candidates = selector.select(snapshot)
    builder = CandidateDetailsFileBuilder(
        generated_at=snapshot.generated_at,
        brands=snapshot.brands,
        thresholds=thresholds,
        stored_score_by_candidate_id=snapshot.risk_score_by_candidate_id,
        risk_model=risk_model,
        name_variant_maker=variant_maker,
        timeline_builder=CandidateTimelineBuilder(
            snapshot=snapshot,
            warning_links=RegulatorWarningLinks(
                snapshot.regulator_warnings, [published.candidate for published in candidates]
            ),
            certificates=NewestCertificateFinder(snapshot.certificates),
        ),
        visual_check_builder=VisualCheckRecordBuilder(
            check_by_capture_id=snapshot.visual_brand_check_by_capture_id,
            brand_references=snapshot.brand_references,
        ),
    )
    details_file = builder.build(candidates)
    assert [detail.candidate_id for detail in details_file.candidates] == [
        candidate.candidate_id for candidate in candidates
    ]
    return {detail.candidate_id: detail for detail in details_file.candidates}


def test_a_score_from_the_current_model_is_explained_largest_push_first() -> None:
    model = _fake_model()

    detail = _build(_scored_by(build_site_snapshot(), model), model)[COMBO_ID]

    breakdown = detail.score_breakdown
    assert breakdown is not None
    assert breakdown.score == 0.93
    assert [contribution.feature for contribution in breakdown.contributions] == [
        "brand_similarity",
        "name_length",
    ]
    assert breakdown.contributions[0].spans == [contract.NameSpanRecord(start=0, end=20)]
    total = breakdown.base_value + sum(item.contribution for item in breakdown.contributions)
    assert total == pytest.approx(breakdown.raw_value)


def test_the_breakdown_and_variants_explain_the_name_score_whatever_the_combined_score() -> None:
    model = _fake_model()
    snapshot = _scored_by(build_site_snapshot(), model)
    lowering = FakeScoreCombiner(
        default_signals=[make_fake_signal(ScoreSignalKind.BRAND_PROTECTION_REGISTRAR)]
    )

    detail = _build(snapshot, model, score_combiner=lowering)[COMBO_ID]

    assert detail == _build(snapshot, model)[COMBO_ID]
    assert detail.score_breakdown is not None
    assert detail.score_breakdown.score == 0.93


def test_variants_are_scored_by_the_same_model_and_a_brands_own_name_is_left_out() -> None:
    model = _fake_model()

    detail = _build(_scored_by(build_site_snapshot(), model), model)[COMBO_ID]

    assert detail.name_variants == [
        contract.NameVariantRecord(
            edit_kind=NameEditKind.WITHOUT_BRAND_WORD,
            display_domain_name="login[.]test",
            risk_score=0.12,
            risk_level=RiskLevel.LOW,
        )
    ]


def test_a_variant_scored_exactly_on_a_calibrated_cut_off_keeps_the_models_level() -> None:
    model = FakeRiskModel(
        FakeClock(NOW), score_by_domain_name={str(COMBO_NAME): 0.93, "login.test": PLATEAU_THRESHOLDS.high}
    )

    detail = _build(_scored_by(build_site_snapshot(), model), model, thresholds=PLATEAU_THRESHOLDS)[COMBO_ID]

    assert detail.name_variants is not None
    assert [(variant.risk_score, variant.risk_level) for variant in detail.name_variants] == [
        (0.4938, RiskLevel.HIGH)
    ]


def test_fifty_candidates_variants_are_scored_in_one_call_as_each_alone_would_be() -> None:
    names = [DomainName(f"mapleridgebank-login{index}.test") for index in range(50)]
    shared_variant = NameVariant(
        edit_kind=NameEditKind.WITHOUT_BRAND_WORD, domain_name=DomainName("login.test")
    )
    variant_maker = FakeNameVariantMaker(
        {
            name: [
                shared_variant,
                NameVariant(
                    edit_kind=NameEditKind.WITHOUT_PHISHING_WORDS, domain_name=DomainName(f"bank{index}.test")
                ),
            ]
            for index, name in enumerate(names)
        }
    )
    model = FakeRiskModel(
        FakeClock(NOW),
        score_by_domain_name={
            "login.test": 0.12,
            **{f"bank{index}.test": round(0.01 * index, 2) for index in range(50)},
            **{str(name): 0.9 for name in names},
        },
    )
    candidates = tuple(
        make_candidate(
            name,
            MAPLE,
            MatchKind.COMBO,
            first_seen_at=NOW - timedelta(hours=2),
            last_seen_at=NOW - timedelta(hours=1),
            sources=frozenset({SightingSource.CERTIFICATE_STREAM}),
        )
        for name in names
    )
    risk_scores = model.score(
        candidates, [Evidence(candidate_id=candidate.candidate_id) for candidate in candidates]
    )
    snapshot = replace(
        build_site_snapshot(),
        candidates=candidates,
        risk_score_by_candidate_id={risk_score.candidate_id: risk_score for risk_score in risk_scores},
    )

    details = _build(snapshot, model, variant_maker=variant_maker)

    assert len(model.scored_domain_name_batches) == 1
    assert len(model.scored_domain_name_batches[0]) == 51
    assert sorted(map(str, model.explained_domain_names)) == sorted(map(str, names))
    alone = FakeRiskModel(FakeClock(NOW), score_by_domain_name=model.score_by_domain_name)
    for candidate in candidates:
        variants = details[candidate.candidate_id].name_variants
        assert variants is not None
        expected = [
            (
                defang_domain_name(variant.domain_name),
                round(alone.explain(variant.domain_name).score, 4),
                THRESHOLDS.level_for(alone.explain(variant.domain_name).score),
            )
            for variant in variant_maker.make_variants(candidate.domain_name)
        ]
        assert [
            (record.display_domain_name, record.risk_score, record.risk_level) for record in variants
        ] == expected


def test_a_score_from_another_model_version_gets_no_breakdown_or_variants() -> None:
    details = _build(build_site_snapshot(), _fake_model())

    assert all(detail.score_breakdown is None and detail.name_variants is None for detail in details.values())
    assert all(detail.timeline for detail in details.values())


def test_a_breakdown_that_would_not_add_up_to_the_stored_score_is_left_out() -> None:
    model = _fake_model()
    snapshot = _scored_by(build_site_snapshot(), model)
    model.score_by_domain_name[str(COMBO_NAME)] = 0.5

    assert _build(snapshot, model)[COMBO_ID].score_breakdown is None


def test_without_a_model_or_with_an_unreadable_one_only_timelines_are_published() -> None:
    snapshot = build_site_snapshot()

    for risk_model in (None, UnreadableRiskModel(FakeClock(NOW))):
        details = _build(snapshot, risk_model)
        assert all(detail.score_breakdown is None for detail in details.values())
        assert all(detail.timeline for detail in details.values())


def test_without_a_variant_maker_a_breakdown_comes_with_no_variants() -> None:
    model = _fake_model()

    detail = _build(_scored_by(build_site_snapshot(), model), model, variant_maker=None)[COMBO_ID]

    assert detail.score_breakdown is not None
    assert detail.name_variants == []


def test_the_visual_check_of_the_screenshot_the_page_shows_is_published_with_the_detail() -> None:
    snapshot = build_site_snapshot()
    check = VisualBrandCheck(
        capture_id=COMBO_CAPTURE_ID,
        candidate_id=COMBO_ID,
        checked_at=NOW,
        matcher_version="clip-b32-000000000001",
        closeness=closeness_at(0.912345, brand_id=MAPLE.id),
    )
    snapshot = replace(
        snapshot,
        visual_brand_check_by_capture_id={COMBO_CAPTURE_ID: check},
        brand_references=(OWN_PAGE_REFERENCE,),
    )

    details = _build(snapshot, None)

    visual_check = details[COMBO_ID].visual_check
    assert visual_check is not None
    assert visual_check.is_match
    assert visual_check.brands[0].brand_id == MAPLE.id
    assert details[HOMOGLYPH_ID].visual_check is None
