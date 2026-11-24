import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.training.training_example import SourceReading, TrainingExample, TrainingSource
from phishing_radar.training.training_set_builder import TrainingSet, TrainingSetBuilder, TrainingSplit
from tests.examples.fictional_brands import EXAMPLE_BANK


def _reading(source: TrainingSource, *names: tuple[str, bool]) -> SourceReading:
    return SourceReading(
        source=source,
        examples=tuple(
            TrainingExample(domain_name=DomainName.parse(text), is_phishing=is_phishing, source=source)
            for text, is_phishing in names
        ),
        rows_read=len(names),
    )


def _builder(public_suffix_list: PublicSuffixList, *, seed: int = 7) -> TrainingSetBuilder:
    return TrainingSetBuilder(
        public_suffix_list,
        EXAMPLE_BANK.official_domain_names,
        seed=seed,
        validation_share=0.15,
        test_share=0.15,
    )


def _all_names(training_set: TrainingSet) -> list[str]:
    return sorted(
        example.domain_name.value
        for examples in training_set.examples_by_split.values()
        for example in examples
    )


def test_official_names_public_suffixes_conflicts_and_duplicates_are_dropped(
    fictional_public_suffix_list: PublicSuffixList,
) -> None:
    phiusiil = _reading(
        TrainingSource.PHIUSIIL,
        ("login.examplebank.test", True),
        ("freehost.test", True),
        ("secure-login.test", True),
        ("www.secure-login.test", True),
        ("bakery.test", False),
        ("mixed.test", True),
        ("www.mixed.test", False),
        ("popular-login.test", True),
    )
    tranco = _reading(TrainingSource.TRANCO, ("examplebank.test", False), ("bakery.test", False))

    training_set = _builder(fictional_public_suffix_list).build(
        [phiusiil, tranco], frozenset({DomainName("popular-login.test")})
    )

    assert _all_names(training_set) == ["bakery.test", "secure-login.test"]
    phiusiil_counts, tranco_counts = training_set.source_row_counts
    assert phiusiil_counts.official_domain_names_dropped == 1
    assert phiusiil_counts.public_suffix_names_skipped == 1
    assert phiusiil_counts.conflicting_rows_dropped == 3
    assert phiusiil_counts.duplicate_rows_dropped == 1
    assert (phiusiil_counts.phishing_rows_kept, phiusiil_counts.legitimate_rows_kept) == (1, 1)
    assert tranco_counts.official_domain_names_dropped == 1
    assert tranco_counts.duplicate_rows_dropped == 1
    assert training_set.conflicting_group_count == 2


def test_names_sharing_a_registrable_label_land_in_the_same_split(
    fictional_public_suffix_list: PublicSuffixList,
) -> None:
    names = [(f"shop{index}.test", False) for index in range(200)]
    names += [(f"shop{index}.co.test", False) for index in range(200)]

    training_set = _builder(fictional_public_suffix_list).build(
        [_reading(TrainingSource.TRANCO, *names)], frozenset()
    )

    split_by_label: dict[str, set[TrainingSplit]] = {}
    for split, examples in training_set.examples_by_split.items():
        for example in examples:
            split_by_label.setdefault(example.domain_name.labels[0], set()).add(split)
    assert all(len(splits) == 1 for splits in split_by_label.values())
    assert all(training_set.examples_by_split[split] for split in TrainingSplit)
    assert len(_all_names(training_set)) == 400


def test_the_same_seed_gives_the_same_splits_and_another_seed_changes_them(
    fictional_public_suffix_list: PublicSuffixList,
) -> None:
    reading = _reading(TrainingSource.TRANCO, *[(f"shop{index}.test", False) for index in range(300)])

    first = _builder(fictional_public_suffix_list, seed=7).build([reading], frozenset())
    again = _builder(fictional_public_suffix_list, seed=7).build([reading], frozenset())
    other = _builder(fictional_public_suffix_list, seed=8).build([reading], frozenset())

    assert first.examples_by_split == again.examples_by_split
    assert first.examples_by_split != other.examples_by_split


@pytest.mark.parametrize(("validation_share", "test_share"), [(0.0, 0.15), (0.5, 0.5), (0.15, 1.0)])
def test_shares_must_leave_room_to_train(
    fictional_public_suffix_list: PublicSuffixList, validation_share: float, test_share: float
) -> None:
    with pytest.raises(ConfigurationError):
        TrainingSetBuilder(
            fictional_public_suffix_list,
            frozenset(),
            seed=7,
            validation_share=validation_share,
            test_share=test_share,
        )
