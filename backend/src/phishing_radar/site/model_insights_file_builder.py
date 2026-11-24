import logging
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Final

from phishing_radar.brands.models.brand import Brand
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.candidates.models.sighting import CERTIFICATE_LOG_SOURCES
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.scoring.interfaces.name_variant_maker import NameVariantMaker
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.models.name_variant import NameEditKind
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore, RiskThresholds
from phishing_radar.site import contract
from phishing_radar.site.defanged_free_text import defang_free_text
from phishing_radar.site.published_candidate import PublishedCandidate

LIVE_WINDOW_DAYS: Final = 7
_LEVEL_ORDER: Final = (RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW)
_LOGGER: Final = logging.getLogger(__name__)


class ModelInsightsFileBuilder:
    """Adds the live comparison to the described test split of the model that scores now."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        generated_at: datetime,
        test_split: contract.TestSplitInsights,
        thresholds: RiskThresholds,
        stored_score_by_candidate_id: Mapping[CandidateId, RiskScore],
        risk_model: RiskModel,
        name_variant_maker: NameVariantMaker,
        brands: Sequence[Brand],
    ) -> None:
        self._generated_at = generated_at
        self._test_split = test_split
        self._thresholds = thresholds
        self._stored_score_by_candidate_id = stored_score_by_candidate_id
        self._risk_model = risk_model
        self._name_variant_maker = name_variant_maker
        self._brands = brands

    def build(self, candidates: Sequence[PublishedCandidate]) -> contract.ModelInsightsFile | None:
        if self._current_model_version() != self._test_split.model_version:
            return None
        stream_candidates = [
            published
            for published in candidates
            if published.candidate.sources & CERTIFICATE_LOG_SOURCES
            and self._is_scored_by_described_model(published)
        ]
        window_start = self._generated_at - timedelta(days=LIVE_WINDOW_DAYS)
        recent_scores = [
            published.name_score
            for published in stream_candidates
            if published.candidate.first_seen_at >= window_start
        ]
        return contract.ModelInsightsFile(
            generated_at=self._generated_at,
            test_split=_with_defanged_text(self._test_split),
            live=contract.LiveComparison(
                window_days=LIVE_WINDOW_DAYS,
                candidates=len(recent_scores),
                histogram=_histogram(recent_scores),
                without_subdomains=self._count_level_changes(stream_candidates),
            ),
        )

    def _is_scored_by_described_model(self, published: PublishedCandidate) -> bool:
        stored = self._stored_score_by_candidate_id.get(published.candidate_id)
        return stored is not None and stored.model_version == self._test_split.model_version

    def _current_model_version(self) -> str | None:
        try:
            return self._risk_model.model_version
        except ConfigurationError:
            _LOGGER.warning("the risk model can't be read; model-insights.json is left out")
            return None

    def _count_level_changes(
        self, stream_candidates: Sequence[PublishedCandidate]
    ) -> list[contract.LevelChangeRecord]:
        registrable_names = [self._find_registrable_domain_name(published) for published in stream_candidates]
        score_by_domain_name = self._score_names_no_brand_owns(
            name for name in registrable_names if name is not None
        )
        counts: Counter[tuple[RiskLevel, RiskLevel]] = Counter()
        for published, registrable_name in zip(stream_candidates, registrable_names, strict=True):
            level_alone = self._level_without_subdomains(published, registrable_name, score_by_domain_name)
            if level_alone is not None:
                counts[(published.name_level, level_alone)] += 1
        return [
            contract.LevelChangeRecord(
                risk_level=level,
                level_without_subdomains=level_alone,
                candidates=counts[(level, level_alone)],
            )
            for level in _LEVEL_ORDER
            for level_alone in _LEVEL_ORDER
        ]

    def _find_registrable_domain_name(self, published: PublishedCandidate) -> DomainName | None:
        variants = self._name_variant_maker.make_variants(published.candidate.domain_name)
        return next(
            (
                variant.domain_name
                for variant in variants
                if variant.edit_kind is NameEditKind.REGISTRABLE_DOMAIN_NAME
            ),
            None,
        )

    def _score_names_no_brand_owns(self, domain_names: Iterable[DomainName]) -> dict[DomainName, float]:
        unowned = list(
            dict.fromkeys(
                name for name in domain_names if not any(brand.owns(name) for brand in self._brands)
            )
        )
        if not unowned:
            return {}
        return dict(zip(unowned, self._risk_model.score_domain_names(unowned), strict=True))

    def _level_without_subdomains(
        self,
        published: PublishedCandidate,
        registrable_name: DomainName | None,
        score_by_domain_name: Mapping[DomainName, float],
    ) -> RiskLevel | None:
        if registrable_name is None:
            return published.name_level
        score = score_by_domain_name.get(registrable_name)
        return None if score is None else self._thresholds.level_for(score)


def _with_defanged_text(test_split: contract.TestSplitInsights) -> contract.TestSplitInsights:
    return test_split.model_copy(
        update={
            "threshold_sample": [
                name.model_copy(
                    update={
                        "display_domain_name": defang_free_text(name.display_domain_name),
                        "reasons": [
                            reason.model_copy(update={"label": defang_free_text(reason.label)})
                            for reason in name.reasons
                        ],
                    }
                )
                for name in test_split.threshold_sample
            ],
            "calibration_bands": [
                band.model_copy(
                    update={"example_names": [defang_free_text(example) for example in band.example_names]}
                )
                for band in test_split.calibration_bands
            ],
        }
    )


def _histogram(scores: Sequence[float]) -> list[int]:
    bin_count = contract.HISTOGRAM_BIN_COUNT
    counts = [0] * bin_count
    for score in scores:
        counts[min(int(score * bin_count), bin_count - 1)] += 1
    return counts
