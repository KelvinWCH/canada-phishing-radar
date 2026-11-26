import random
from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskThresholds
from phishing_radar.site import contract
from phishing_radar.training.models.segment_kind import SegmentKind

DEMO_INSIGHTS_SEED: Final = 23
DEMO_TEST_ROWS: Final = 61_800
DEMO_TEST_PHISHING_ROWS: Final = 17_700
LIVE_WINDOW_DAYS: Final = 7
_DECIMALS: Final = 4
_MIN_LEGITIMATE_ROWS: Final = 30
_SOURCES: Final = ("demo_phishing_names", "demo_legitimate_names")
_WORDS: Final = (
    "harbour",
    "maple",
    "aurora",
    "polar",
    "cedar",
    "summit",
    "lumen",
    "prairie",
    "granite",
    "willow",
)
_LURES: Final = ("login", "secure", "verify", "account", "update", "online")
_SUFFIXES: Final = ("test", "example", "invalid")
_REASON_LABELS: Final = (
    ("brand_with_phishing_word", "Brand word + 'login'"),
    ("brand_similarity", "Close to brand name"),
    ("phishing_word_count", "1 phishing word"),
    ("hyphen_count", "2 hyphens"),
    ("digit_count", "3 digits"),
    ("name_entropy", "Character entropy 3.9 bits"),
    ("label_count", "3 labels in the name"),
    ("top_level_domain", "Ends in .test"),
    ("main_label_length", "Main label is 14 characters"),
)
_LEVEL_ORDER: Final = (RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW)
_MIN_LABELS_FOR_WWW: Final = 3
_MIDPOINT_SCORE: Final = 0.5
_SUPPORTING_REASON_COUNT: Final = 2


@dataclass(frozen=True, slots=True, kw_only=True)
class _DemoRow:
    is_phishing: bool
    score: float
    label_count: int
    top_level_domain_group: str
    is_free_hosting: bool
    is_punycode: bool
    source: str


def build_demo_model_insights(
    records: Sequence[contract.CandidateRecord],
    *,
    thresholds: RiskThresholds,
    model_version: str,
    generated_at: datetime,
) -> contract.ModelInsightsFile:
    """The demo's insights: a synthetic test split, and the demo candidates as the live names."""
    generator = random.Random(DEMO_INSIGHTS_SEED)  # noqa: S311
    rows = [
        _draw_row(generator, is_phishing=index < DEMO_TEST_PHISHING_ROWS) for index in range(DEMO_TEST_ROWS)
    ]
    test_split = contract.TestSplitInsights(
        model_version=model_version,
        test_rows=len(rows),
        test_phishing_rows=sum(row.is_phishing for row in rows),
        high_threshold=thresholds.high,
        medium_threshold=thresholds.medium,
        threshold_sample=_threshold_sample(generator, rows),
        counts_by_threshold=_counts_by_threshold(rows),
        calibration_bands=_calibration_bands(generator, rows),
        segments=_segments(rows, thresholds.high),
        legitimate_label_count_limit=3,
        legitimate_histogram=_histogram([row.score for row in rows if not row.is_phishing]),
        phishing_histogram=_histogram([row.score for row in rows if row.is_phishing]),
    )
    return contract.ModelInsightsFile(
        generated_at=generated_at,
        test_split=test_split,
        live=_live_comparison(records, thresholds, generated_at),
    )


def _draw_row(generator: random.Random, *, is_phishing: bool) -> _DemoRow:
    score = generator.betavariate(6.0, 1.4) if is_phishing else generator.betavariate(1.0, 14.0)
    label_count = generator.choices((2, 3, 4), weights=(55, 30, 15) if is_phishing else (80, 19, 1))[0]
    return _DemoRow(
        is_phishing=is_phishing,
        score=round(score, _DECIMALS),
        label_count=label_count,
        top_level_domain_group=generator.choices(
            ("com", "ca", "other_country_code", "other_generic"),
            weights=(45, 4, 21, 30) if is_phishing else (60, 6, 22, 12),
        )[0],
        is_free_hosting=generator.random() < (0.18 if is_phishing else 0.0004),
        is_punycode=generator.random() < (0.012 if is_phishing else 0.0008),
        source=_SOURCES[0] if is_phishing else _SOURCES[1],
    )


def _demo_name(generator: random.Random, row: _DemoRow) -> str:
    word = generator.choice(_WORDS)
    suffix = generator.choice(_SUFFIXES)
    if row.is_phishing:
        main = f"{word}-{generator.choice(_LURES)}{generator.randint(1, 99)}"
    else:
        main = f"{word}{generator.choice(('shop', 'garden', 'museum', 'bakery', 'library'))}"
    labels = [
        *(["www"] if row.label_count >= _MIN_LABELS_FOR_WWW and not row.is_phishing else []),
        main,
        suffix,
    ]
    while len(labels) < row.label_count:
        labels.insert(0, generator.choice(_LURES))
    return "[.]".join(labels[-row.label_count :] if row.label_count < len(labels) else labels)


def _threshold_sample(generator: random.Random, rows: Sequence[_DemoRow]) -> list[contract.SampledNameRecord]:
    phishing = [row for row in rows if row.is_phishing]
    legitimate = [row for row in rows if not row.is_phishing]
    chosen = [*generator.sample(phishing, 200), *generator.sample(legitimate, 200)]
    return [
        contract.SampledNameRecord(
            display_domain_name=_demo_name(generator, row),
            is_phishing=row.is_phishing,
            source=row.source,
            score=row.score,
            reasons=_reasons(generator, row.score),
        )
        for row in sorted(chosen, key=lambda row: row.score)
    ]


def _reasons(generator: random.Random, score: float) -> list[contract.ScoreReasonRecord]:
    chosen = generator.sample(_REASON_LABELS, k=3)
    direction = 1.0 if score >= _MIDPOINT_SCORE else -1.0
    contributions = sorted((generator.uniform(0.1, 1.6) for _ in chosen), reverse=True)
    return [
        contract.ScoreReasonRecord(
            feature=feature,
            label=label,
            contribution=round(
                direction * contribution if index < _SUPPORTING_REASON_COUNT else -direction * contribution,
                _DECIMALS,
            ),
        )
        for index, ((feature, label), contribution) in enumerate(zip(chosen, contributions, strict=True))
    ]


def _counts_by_threshold(rows: Sequence[_DemoRow]) -> list[contract.ThresholdCountsRecord]:
    phishing_scores = sorted(row.score for row in rows if row.is_phishing)
    legitimate_scores = sorted(row.score for row in rows if not row.is_phishing)
    records: list[contract.ThresholdCountsRecord] = []
    for step in range(contract.THRESHOLD_STEP_COUNT + 1):
        threshold = round(step / contract.THRESHOLD_STEP_COUNT, 2)
        true_positives = len(phishing_scores) - bisect_left(phishing_scores, threshold)
        false_positives = len(legitimate_scores) - bisect_left(legitimate_scores, threshold)
        records.append(
            contract.ThresholdCountsRecord(
                threshold=threshold,
                true_positives=true_positives,
                false_positives=false_positives,
                false_negatives=len(phishing_scores) - true_positives,
                true_negatives=len(legitimate_scores) - false_positives,
            )
        )
    return records


def _calibration_bands(
    generator: random.Random, rows: Sequence[_DemoRow]
) -> list[contract.CalibrationBandRecord]:
    band_count = contract.CALIBRATION_BAND_COUNT
    members_by_band: dict[int, list[_DemoRow]] = {band: [] for band in range(band_count)}
    for row in rows:
        members_by_band[min(int(row.score * band_count), band_count - 1)].append(row)
    bands: list[contract.CalibrationBandRecord] = []
    for band, members in members_by_band.items():
        phishing = [row for row in members if row.is_phishing]
        legitimate = [row for row in members if not row.is_phishing]
        examples = [group[0] for group in (phishing, legitimate) if group]
        bands.append(
            contract.CalibrationBandRecord(
                score_from=band / band_count,
                score_to=(band + 1) / band_count,
                rows=len(members),
                phishing_share=round(len(phishing) / len(members), _DECIMALS) if members else None,
                mean_score=round(sum(row.score for row in members) / len(members), _DECIMALS)
                if members
                else None,
                example_names=[_demo_name(generator, row) for row in examples],
            )
        )
    return bands


def _segments(rows: Sequence[_DemoRow], high: float) -> list[contract.SegmentRecord]:
    segment_values = (
        (
            SegmentKind.LABEL_COUNT,
            ("2", "3", "4+"),
            lambda row: str(min(row.label_count, 4)).replace("4", "4+"),
        ),
        (
            SegmentKind.TOP_LEVEL_DOMAIN_GROUP,
            ("com", "ca", "other_country_code", "other_generic"),
            lambda row: row.top_level_domain_group,
        ),
        (
            SegmentKind.FREE_HOSTING,
            ("no", "yes"),
            lambda row: "yes" if row.is_free_hosting else "no",
        ),
        (SegmentKind.PUNYCODE, ("no", "yes"), lambda row: "yes" if row.is_punycode else "no"),
        (SegmentKind.SOURCE, _SOURCES, lambda row: row.source),
    )
    records: list[contract.SegmentRecord] = []
    for kind, segments, read_segment in segment_values:
        members_by_segment: defaultdict[str, list[_DemoRow]] = defaultdict(list)
        for row in rows:
            members_by_segment[read_segment(row)].append(row)
        for segment in segments:
            members = members_by_segment[segment]
            if members:
                records.append(_measure_segment(kind, segment, members, high))
    return records


def _measure_segment(
    kind: SegmentKind, segment: str, members: Sequence[_DemoRow], high: float
) -> contract.SegmentRecord:
    phishing_rows = sum(row.is_phishing for row in members)
    legitimate_rows = len(members) - phishing_rows
    flagged = [row for row in members if row.score >= high]
    true_positives = sum(row.is_phishing for row in flagged)
    is_measurable = legitimate_rows >= _MIN_LEGITIMATE_ROWS

    def measured(numerator: int, denominator: int) -> float | None:
        if not is_measurable or denominator == 0:
            return None
        return round(numerator / denominator, _DECIMALS)

    return contract.SegmentRecord(
        kind=kind,
        segment=segment,
        rows=len(members),
        phishing_rows=phishing_rows,
        is_measurable=is_measurable,
        precision_at_high=measured(true_positives, len(flagged)),
        recall_at_high=measured(true_positives, phishing_rows),
        false_positive_rate_at_high=measured(len(flagged) - true_positives, legitimate_rows),
    )


def _live_comparison(
    records: Sequence[contract.CandidateRecord], thresholds: RiskThresholds, generated_at: datetime
) -> contract.LiveComparison:
    stream_records = [record for record in records if SightingSource.CERTIFICATE_STREAM in record.sources]
    window_start = generated_at - timedelta(days=LIVE_WINDOW_DAYS)
    recent_scores = [record.risk_score for record in stream_records if record.first_seen_at >= window_start]
    counts: Counter[tuple[RiskLevel, RiskLevel]] = Counter()
    for record in stream_records:
        has_subdomains = record.display_domain_name.count("[.]") >= 2  # noqa: PLR2004
        level_alone = (
            thresholds.level_for(round(record.risk_score * 0.55, _DECIMALS))
            if has_subdomains
            else record.risk_level
        )
        counts[(record.risk_level, level_alone)] += 1
    return contract.LiveComparison(
        window_days=LIVE_WINDOW_DAYS,
        candidates=len(recent_scores),
        histogram=_histogram(recent_scores),
        without_subdomains=[
            contract.LevelChangeRecord(
                risk_level=level,
                level_without_subdomains=level_alone,
                candidates=counts[(level, level_alone)],
            )
            for level in _LEVEL_ORDER
            for level_alone in _LEVEL_ORDER
        ],
    )


def _histogram(scores: Sequence[float]) -> list[int]:
    bin_count = contract.HISTOGRAM_BIN_COUNT
    counts = [0] * bin_count
    for score in scores:
        counts[min(int(score * bin_count), bin_count - 1)] += 1
    return counts
