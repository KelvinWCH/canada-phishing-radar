import hashlib
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Final

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.risk_model_metadata import SourceRowCounts
from phishing_radar.training.training_example import SourceReading, TrainingExample, TrainingSource

_HASH_BUCKETS: Final = 1_000_000


class TrainingSplit(StrEnum):
    """Which part of the training set an example belongs to."""

    TRAIN = "train"
    VALIDATION = "validation"
    TEST = "test"


@dataclass(frozen=True, slots=True, kw_only=True)
class TrainingSet:
    """The cleaned examples of each split, and what happened to every source's rows."""

    examples_by_split: dict[TrainingSplit, tuple[TrainingExample, ...]]
    source_row_counts: tuple[SourceRowCounts, ...]
    conflicting_group_count: int
    host_mismatch_count: int


@dataclass(slots=True)
class _Group:
    examples: list[TrainingExample] = field(default_factory=list)
    registrable_label: str = ""


class TrainingSetBuilder:
    """Cleans, deduplicates and splits training examples, the same way for the same seed."""

    def __init__(
        self,
        public_suffix_list: PublicSuffixList,
        official_domain_names: frozenset[DomainName],
        *,
        seed: int,
        validation_share: float,
        test_share: float,
    ) -> None:
        if not (0 < validation_share < 1 and 0 < test_share < 1 and validation_share + test_share < 1):
            raise ConfigurationError(
                "the validation and test shares must be between 0 and 1, with room to train"
            )
        self._public_suffix_list = public_suffix_list
        self._official_texts = frozenset(official.value for official in official_domain_names)
        self._seed = seed
        self._validation_share = validation_share
        self._test_share = test_share

    def build(self, readings: Sequence[SourceReading], popular_names: frozenset[DomainName]) -> TrainingSet:
        tally_by_source = {reading.source: Counter[str]() for reading in readings}
        group_by_registrable_name: dict[DomainName, _Group] = {}
        for reading in readings:
            for example in reading.examples:
                tally = tally_by_source[reading.source]
                parts = self._public_suffix_list.split(example.domain_name)
                if parts.registrable_domain_name is None or parts.registrable_label is None:
                    tally["public_suffix_names_skipped"] += 1
                elif self._is_official(example.domain_name):
                    tally["official_domain_names_dropped"] += 1
                else:
                    group = group_by_registrable_name.setdefault(parts.registrable_domain_name, _Group())
                    group.registrable_label = parts.registrable_label
                    group.examples.append(example)
        examples_by_split: dict[TrainingSplit, list[TrainingExample]] = {split: [] for split in TrainingSplit}
        conflicting_group_count = 0
        for registrable_name, group in group_by_registrable_name.items():
            if self._is_conflicting(registrable_name, group, popular_names):
                conflicting_group_count += 1
                for example in group.examples:
                    tally_by_source[example.source]["conflicting_rows_dropped"] += 1
                continue
            kept, *duplicates = group.examples
            for duplicate in duplicates:
                tally_by_source[duplicate.source]["duplicate_rows_dropped"] += 1
            tally_by_source[kept.source][
                "phishing_rows_kept" if kept.is_phishing else "legitimate_rows_kept"
            ] += 1
            examples_by_split[self._choose_split(group.registrable_label)].append(kept)
        return TrainingSet(
            examples_by_split={split: tuple(examples) for split, examples in examples_by_split.items()},
            source_row_counts=tuple(
                _to_row_counts(reading, tally_by_source[reading.source]) for reading in readings
            ),
            conflicting_group_count=conflicting_group_count,
            host_mismatch_count=sum(reading.host_mismatch_count for reading in readings),
        )

    def _is_official(self, domain_name: DomainName) -> bool:
        labels = domain_name.labels
        return any(".".join(labels[index:]) in self._official_texts for index in range(len(labels) - 1))

    def _is_conflicting(
        self, registrable_name: DomainName, group: _Group, popular_names: frozenset[DomainName]
    ) -> bool:
        labels = {example.is_phishing for example in group.examples}
        return len(labels) > 1 or (True in labels and registrable_name in popular_names)

    def _choose_split(self, registrable_label: str) -> TrainingSplit:
        digest = hashlib.sha256(f"{self._seed}:{registrable_label}".encode()).digest()
        position = int.from_bytes(digest[:8], "big") % _HASH_BUCKETS / _HASH_BUCKETS
        if position < self._test_share:
            return TrainingSplit.TEST
        if position < self._test_share + self._validation_share:
            return TrainingSplit.VALIDATION
        return TrainingSplit.TRAIN


def _to_row_counts(reading: SourceReading, tally: Counter[str]) -> SourceRowCounts:
    source: TrainingSource = reading.source
    return SourceRowCounts(
        source=source.value,
        license=source.license,
        rows_read=reading.rows_read,
        ip_hosts_skipped=reading.ip_hosts_skipped,
        unparseable_rows_skipped=reading.unparseable_rows_skipped,
        public_suffix_names_skipped=tally["public_suffix_names_skipped"],
        official_domain_names_dropped=tally["official_domain_names_dropped"],
        conflicting_rows_dropped=tally["conflicting_rows_dropped"],
        duplicate_rows_dropped=tally["duplicate_rows_dropped"],
        phishing_rows_kept=tally["phishing_rows_kept"],
        legitimate_rows_kept=tally["legitimate_rows_kept"],
    )
