import random
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Sequence
from datetime import date, datetime, timedelta
from typing import Final

from phishing_radar.candidates.models.candidate_review import ReviewFinding, ReviewVerdict
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site import contract
from phishing_radar.site.reviews_file_builder import REVIEWER_LABEL

DEMO_REVIEWS_SEED: Final = 29
DEMO_REVIEWED_ON: Final = date(2026, 12, 8)
DEMO_REVIEWED_SHARE: Final = 0.8
DEMO_UNDETERMINED_SHARE: Final = 0.08
DEMO_BASE_MODEL_VERSION: Final = "risk-model-demo-base"
_BASE_REAL_SHARE: Final = 0.1
_REAL_SHARE_PER_SCORE: Final = 0.5
_LEVELS_HIGHEST_FIRST: Final = (RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW)
_REAL_FINDINGS: Final = ((ReviewFinding.IMPERSONATION, 3), (ReviewFinding.SQUAT, 2))
_FALSE_ALARM_FINDINGS: Final = (
    (ReviewFinding.UNRELATED_OWNER, 5),
    (ReviewFinding.BRAND_OWN, 4),
    (ReviewFinding.CATCH_ALL, 2),
    (ReviewFinding.SUPPLIER, 1),
    (ReviewFinding.OTHER_ABUSE, 1),
)
_LEFT_OUT_FINDINGS: Final = frozenset(
    {ReviewFinding.BRAND_OWN, ReviewFinding.CATCH_ALL, ReviewFinding.SUPPLIER}
)
_FINE_TUNED_FLAG_SHARE: Final = {
    (True, "high"): 0.7,
    (True, "medium"): 0.85,
    (False, "high"): 0.06,
    (False, "medium"): 0.15,
}


def build_demo_reviews(
    records: Sequence[contract.CandidateRecord], *, model_version: str, generated_at: datetime
) -> contract.ReviewsFile:
    """The demo's review file: most demo candidates reviewed, and a made-up fine-tuning of the demo model."""
    generator = random.Random(DEMO_REVIEWS_SEED)  # noqa: S311
    verdict_by_id: dict[str, ReviewVerdict] = {}
    finding_by_id: dict[str, ReviewFinding] = {}
    for record in sorted(records, key=lambda record: record.candidate_id):
        if generator.random() >= DEMO_REVIEWED_SHARE:
            continue
        if generator.random() < DEMO_UNDETERMINED_SHARE:
            verdict_by_id[record.candidate_id] = ReviewVerdict.UNDETERMINED
            continue
        is_real = generator.random() < _BASE_REAL_SHARE + _REAL_SHARE_PER_SCORE * record.risk_score
        findings = _REAL_FINDINGS if is_real else _FALSE_ALARM_FINDINGS
        finding = generator.choices(
            [kind for kind, _ in findings], weights=[weight for _, weight in findings]
        )[0]
        verdict_by_id[record.candidate_id] = finding.verdict
        finding_by_id[record.candidate_id] = finding
    reviewed = [record for record in records if record.candidate_id in verdict_by_id]
    return contract.ReviewsFile(
        generated_at=generated_at,
        model_version=model_version,
        reviewers=[REVIEWER_LABEL],
        first_reviewed_on=DEMO_REVIEWED_ON,
        last_reviewed_on=DEMO_REVIEWED_ON + timedelta(days=2),
        names=_count(verdict_by_id.values()),
        registrable_domain_names=_count(verdict_by_id.values()),
        published_names=len(reviewed),
        findings=_findings(finding_by_id),
        is_score_combined=any(record.combined_score is not None for record in records),
        published_levels=_levels(reviewed, verdict_by_id, lambda record: record.risk_level),
        name_levels=_levels(reviewed, verdict_by_id, _name_level),
        days=_days(records, verdict_by_id, generated_at),
        fine_tuning=_fine_tuning(reviewed, finding_by_id, model_version, generator),
    )


def _count(verdicts: Iterable[ReviewVerdict]) -> contract.ReviewVerdictCounts:
    counts = Counter(verdicts)
    return contract.ReviewVerdictCounts(
        real_lookalike=counts[ReviewVerdict.REAL_LOOKALIKE],
        false_alarm=counts[ReviewVerdict.FALSE_ALARM],
        undetermined=counts[ReviewVerdict.UNDETERMINED],
    )


def _findings(finding_by_id: dict[str, ReviewFinding]) -> list[contract.ReviewFindingCount]:
    counts = Counter(finding_by_id.values())
    findings = [
        contract.ReviewFindingCount(
            finding=finding,
            verdict="real_lookalike" if finding.verdict is ReviewVerdict.REAL_LOOKALIKE else "false_alarm",
            names=count,
            registrable_domain_names=count,
        )
        for finding, count in counts.items()
    ]
    return sorted(
        findings, key=lambda count: (count.verdict != "real_lookalike", -count.names, count.finding)
    )


def _levels(
    reviewed: Sequence[contract.CandidateRecord],
    verdict_by_id: dict[str, ReviewVerdict],
    level_of: Callable[[contract.CandidateRecord], RiskLevel],
) -> list[contract.ReviewLevelCount]:
    verdicts_by_level: dict[RiskLevel, list[ReviewVerdict]] = defaultdict(list)
    for record in reviewed:
        verdicts_by_level[level_of(record)].append(verdict_by_id[record.candidate_id])
    return [
        contract.ReviewLevelCount(risk_level=level, verdicts=_count(verdicts_by_level[level]))
        for level in _LEVELS_HIGHEST_FIRST
        if level in verdicts_by_level
    ]


def _name_level(record: contract.CandidateRecord) -> RiskLevel:
    return record.risk_level if record.combined_score is None else record.combined_score.name_level


def _days(
    records: Sequence[contract.CandidateRecord],
    verdict_by_id: dict[str, ReviewVerdict],
    generated_at: datetime,
) -> list[contract.ReviewDay]:
    records_by_day: dict[date, list[contract.CandidateRecord]] = defaultdict(list)
    for record in records:
        records_by_day[record.first_seen_at.date()].append(record)
    end = generated_at.date()
    days: list[contract.ReviewDay] = []
    for offset in range(contract.WINDOW_DAYS - 1, -1, -1):
        day = end - timedelta(days=offset)
        day_records = records_by_day.get(day, [])
        days.append(
            contract.ReviewDay(
                date=day,
                candidates=len(day_records),
                certificate_backfill_candidates=sum(
                    record.sources == [SightingSource.CERTIFICATE_BACKFILL] for record in day_records
                ),
                verdicts=_count(
                    [
                        verdict_by_id[record.candidate_id]
                        for record in day_records
                        if record.candidate_id in verdict_by_id
                    ]
                ),
            )
        )
    return days


def _fine_tuning(
    reviewed: Sequence[contract.CandidateRecord],
    finding_by_id: dict[str, ReviewFinding],
    model_version: str,
    generator: random.Random,
) -> contract.ReviewsFineTuning:
    judged = [record for record in reviewed if record.candidate_id in finding_by_id]
    labels = [finding_by_id[record.candidate_id].verdict is ReviewVerdict.REAL_LOOKALIKE for record in judged]
    left_out_count = sum(finding_by_id[record.candidate_id] in _LEFT_OUT_FINDINGS for record in judged)
    base_high = [record.risk_level is RiskLevel.HIGH for record in judged]
    base_medium = [record.risk_level is not RiskLevel.LOW for record in judged]
    tuned_high = [generator.random() < _FINE_TUNED_FLAG_SHARE[(label, "high")] for label in labels]
    tuned_medium = [
        high or generator.random() < _FINE_TUNED_FLAG_SHARE[(label, "medium")]
        for high, label in zip(tuned_high, labels, strict=True)
    ]
    split = len(judged) * 2 // 3
    return contract.ReviewsFineTuning(
        base_model_version=DEMO_BASE_MODEL_VERSION,
        model_version=model_version,
        reviewed_names=len(judged),
        left_out_names=left_out_count,
        left_out_findings=sorted(_LEFT_OUT_FINDINGS),
        real_lookalike_names=sum(labels),
        ordinary_names=4_000,
        replay_rows=12_000,
        boosting_rounds=200,
        fold_count=5,
        out_of_fold=contract.LiveModelComparison(
            held_out="Every reviewed demo name, judged by a model fine-tuned without it (made up)",
            base=_check(DEMO_BASE_MODEL_VERSION, labels, base_high, base_medium, aucs=(0.58, 0.31)),
            fine_tuned=_check(model_version, labels, tuned_high, tuned_medium, aucs=(0.9, 0.74)),
        ),
        holdout=contract.LiveModelComparison(
            held_out="A third of the demo reviews, judged by a model fine-tuned on the rest (made up)",
            base=_check(
                DEMO_BASE_MODEL_VERSION,
                labels[split:],
                base_high[split:],
                base_medium[split:],
                aucs=(0.55, 0.29),
            ),
            fine_tuned=_check(
                model_version, labels[split:], tuned_high[split:], tuned_medium[split:], aucs=(0.87, 0.69)
            ),
        ),
    )


def _check(
    model_version: str,
    labels: Sequence[bool],
    is_high: Sequence[bool],
    is_high_or_medium: Sequence[bool],
    *,
    aucs: tuple[float, float],
) -> contract.LiveModelCheck:
    roc_auc, pr_auc = aucs
    high = _confusion(labels, is_high)
    high_or_medium = _confusion(labels, is_high_or_medium)
    return contract.LiveModelCheck(
        model_version=model_version,
        names=len(labels),
        real_lookalike_names=sum(labels),
        pr_auc=pr_auc,
        roc_auc=roc_auc,
        high=high,
        high_or_medium=high_or_medium,
        registrable_domain_names=len(labels),
        real_lookalike_registrable_domain_names=sum(labels),
        high_by_registrable_domain=high,
        high_or_medium_by_registrable_domain=high_or_medium,
    )


def _confusion(labels: Sequence[bool], flagged: Sequence[bool]) -> contract.ConfusionCounts:
    pairs = list(zip(labels, flagged, strict=True))
    return contract.ConfusionCounts(
        true_positives=pairs.count((True, True)),
        false_positives=pairs.count((False, True)),
        false_negatives=pairs.count((True, False)),
        true_negatives=pairs.count((False, False)),
    )
