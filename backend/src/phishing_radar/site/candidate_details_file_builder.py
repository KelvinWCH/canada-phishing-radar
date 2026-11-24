import logging
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime
from typing import Final

from phishing_radar.brands.models.brand import Brand
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.candidates.models.candidate_timeline import TimelineEvent
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.scoring.interfaces.name_variant_maker import NameVariantMaker
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.models.name_variant import NameVariant
from phishing_radar.scoring.models.risk_score import RiskScore, RiskThresholds
from phishing_radar.scoring.models.score_breakdown import NameSpan, ScoreBreakdown
from phishing_radar.site import contract
from phishing_radar.site.candidate_timeline_builder import CandidateTimelineBuilder
from phishing_radar.site.defanged_free_text import defang_free_text
from phishing_radar.site.defanged_text import defang_domain_name
from phishing_radar.site.published_candidate import SCORE_DECIMALS, PublishedCandidate
from phishing_radar.site.visual_check_record_builder import VisualCheckRecordBuilder

logger = logging.getLogger(__name__)

CONTRIBUTION_DECIMALS: Final = 4
SCORE_TOLERANCE: Final = 1e-6


class CandidateDetailsFileBuilder:
    """Explains each published candidate's name score with the current model, and lists what happened to it.

    A breakdown is published only when the stored score came from the current model version and the model
    gives the name the same score again, so the breakdown always adds up to the name score on the page.
    ``thresholds`` are the model's own, for the name variants' levels, which come from their full-precision
    scores as the candidates' name levels do (the scores are rounded for display only). Name variants are
    scored by the same model, all in one call, and published with the breakdown, except a variant that is
    one of ``brands``' own domain names (or under one): the lexical model would score a bank's real site
    like a lookalike, and the site must never seem to call it suspected. Without a model (``None``), or when
    the model can't be read, candidates get their timeline and visual check only.
    """

    def __init__(  # noqa: PLR0913
        self,
        *,
        generated_at: datetime,
        brands: Sequence[Brand],
        thresholds: RiskThresholds,
        stored_score_by_candidate_id: Mapping[CandidateId, RiskScore],
        risk_model: RiskModel | None,
        name_variant_maker: NameVariantMaker | None,
        timeline_builder: CandidateTimelineBuilder,
        visual_check_builder: VisualCheckRecordBuilder,
    ) -> None:
        self._generated_at = generated_at
        self._brands = tuple(brands)
        self._thresholds = thresholds
        self._stored_score_by_candidate_id = stored_score_by_candidate_id
        self._risk_model = risk_model
        self._name_variant_maker = name_variant_maker
        self._timeline_builder = timeline_builder
        self._visual_check_builder = visual_check_builder

    def build(self, candidates: Sequence[PublishedCandidate]) -> contract.CandidateDetailsFile:
        model_version = self._current_model_version()
        breakdowns = [self._explain(candidate, model_version) for candidate in candidates]
        variant_records_by_candidate_id = self._variant_records(
            [
                candidate
                for candidate, breakdown in zip(candidates, breakdowns, strict=True)
                if breakdown is not None
            ]
        )
        return contract.CandidateDetailsFile(
            generated_at=self._generated_at,
            candidates=[
                self._record(
                    candidate, breakdown, variant_records_by_candidate_id.get(candidate.candidate_id)
                )
                for candidate, breakdown in zip(candidates, breakdowns, strict=True)
            ],
        )

    def _current_model_version(self) -> str | None:
        if self._risk_model is None:
            return None
        try:
            return self._risk_model.model_version
        except ConfigurationError:
            logger.warning("the risk model can't be read; publishing candidate details without breakdowns")
            return None

    def _record(
        self,
        published: PublishedCandidate,
        breakdown: ScoreBreakdown | None,
        variant_records: list[contract.NameVariantRecord] | None,
    ) -> contract.CandidateDetailRecord:
        return contract.CandidateDetailRecord(
            candidate_id=published.candidate_id,
            score_breakdown=_breakdown_record(breakdown, published.name_score)
            if breakdown is not None
            else None,
            name_variants=variant_records,
            timeline=[_timeline_record(event) for event in self._timeline_builder.build(published)],
            visual_check=self._visual_check_builder.build(
                None if published.evidence is None else published.evidence.page
            ),
        )

    def _explain(self, published: PublishedCandidate, model_version: str | None) -> ScoreBreakdown | None:
        stored = self._stored_score_by_candidate_id.get(published.candidate_id)
        if self._risk_model is None or stored is None or stored.model_version != model_version:
            return None
        breakdown = self._risk_model.explain(published.candidate.domain_name)
        if breakdown.model_version != model_version or abs(breakdown.score - stored.value) > SCORE_TOLERANCE:
            return None
        return breakdown

    def _variant_records(
        self, explained: Sequence[PublishedCandidate]
    ) -> dict[CandidateId, list[contract.NameVariantRecord]]:
        if self._risk_model is None or self._name_variant_maker is None:
            return {published.candidate_id: [] for published in explained}
        variants_by_candidate_id = {
            published.candidate_id: [
                variant
                for variant in self._name_variant_maker.make_variants(published.candidate.domain_name)
                if not any(brand.owns(variant.domain_name) for brand in self._brands)
            ]
            for published in explained
        }
        domain_names = list(
            dict.fromkeys(
                variant.domain_name for variants in variants_by_candidate_id.values() for variant in variants
            )
        )
        scores = self._risk_model.score_domain_names(domain_names) if domain_names else []
        score_by_domain_name = dict(zip(domain_names, scores, strict=True))
        return {
            candidate_id: [
                self._variant_record(variant, score_by_domain_name[variant.domain_name])
                for variant in variants
            ]
            for candidate_id, variants in variants_by_candidate_id.items()
        }

    def _variant_record(self, variant: NameVariant, score: float) -> contract.NameVariantRecord:
        return contract.NameVariantRecord(
            edit_kind=variant.edit_kind,
            display_domain_name=defang_domain_name(variant.domain_name),
            risk_score=round(score, SCORE_DECIMALS),
            risk_level=self._thresholds.level_for(score),
        )


def _breakdown_record(breakdown: ScoreBreakdown, published_score: float) -> contract.ScoreBreakdownRecord:
    spans_by_feature: dict[str, list[NameSpan]] = {}
    for span in breakdown.spans:
        spans_by_feature.setdefault(span.feature, []).append(span)
    reasons = sorted(breakdown.reasons, key=lambda reason: (-abs(reason.contribution), reason.feature))
    return contract.ScoreBreakdownRecord(
        model_version=breakdown.model_version,
        scale=breakdown.scale,
        base_value=round(breakdown.base_value, CONTRIBUTION_DECIMALS),
        raw_value=round(breakdown.raw_value, CONTRIBUTION_DECIMALS),
        uncalibrated_score=round(breakdown.uncalibrated_score, SCORE_DECIMALS),
        score=published_score,
        contributions=[
            contract.FeatureContributionRecord(
                feature=reason.feature,
                label=defang_free_text(reason.label),
                contribution=round(reason.contribution, CONTRIBUTION_DECIMALS),
                spans=_span_records(spans_by_feature.get(reason.feature, ())),
            )
            for reason in reasons
        ],
    )


def _span_records(spans: Iterable[NameSpan]) -> list[contract.NameSpanRecord]:
    return [contract.NameSpanRecord(start=span.start, end=span.end) for span in spans]


def _timeline_record(event: TimelineEvent) -> contract.TimelineEventRecord:
    return contract.TimelineEventRecord(
        kind=event.kind,
        occurred_on=event.occurred_on,
        occurred_at=event.occurred_at,
        source=event.source,
        risk_level=event.risk_level,
        model_version=event.model_version,
        regulator_warning_id=event.regulator_warning_id,
    )
