from typing import Final

from phishing_radar.site import contract

METRIC_DECIMALS: Final = 4
SPLIT_NAMES: Final = ["train", "validation", "test"]


def assert_model_file_adds_up(model_file: contract.ModelFile) -> None:
    """Fail unless the splits, every source's rows and every threshold's test counts agree with the totals."""
    _assert_splits_add_up(model_file)
    _assert_source_rows_add_up(model_file)
    _assert_test_counts_add_up(model_file)


def _assert_splits_add_up(model_file: contract.ModelFile) -> None:
    splits = model_file.split_row_counts
    assert [split.split for split in splits] == SPLIT_NAMES
    assert sum(split.rows for split in splits) == model_file.training_rows
    assert sum(split.phishing_rows for split in splits) == model_file.positive_rows


def _assert_source_rows_add_up(model_file: contract.ModelFile) -> None:
    for counts in model_file.source_row_counts:
        dropped_count = (
            counts.ip_hosts_skipped
            + counts.unparseable_rows_skipped
            + counts.public_suffix_names_skipped
            + counts.official_domain_names_dropped
            + counts.conflicting_rows_dropped
            + counts.duplicate_rows_dropped
        )
        assert counts.rows_read - dropped_count == counts.phishing_rows_kept + counts.legitimate_rows_kept
    sources = model_file.source_row_counts
    assert sum(counts.phishing_rows_kept for counts in sources) == model_file.positive_rows
    assert sum(counts.legitimate_rows_kept for counts in sources) == (
        model_file.training_rows - model_file.positive_rows
    )


def _assert_test_counts_add_up(model_file: contract.ModelFile) -> None:
    test_split = model_file.split_row_counts[-1]
    threshold_by_level = {"high": model_file.thresholds.high, "medium": model_file.thresholds.medium}
    assert [check.level for check in model_file.threshold_checks] == ["high", "medium"]
    for check in model_file.threshold_checks:
        counts = check.test_confusion_counts
        flagged_count = counts.true_positives + counts.false_positives
        assert check.threshold == threshold_by_level[check.level]
        assert counts.true_positives + counts.false_negatives == test_split.phishing_rows
        assert flagged_count + counts.false_negatives + counts.true_negatives == test_split.rows
        assert check.test_recall == round(counts.true_positives / test_split.phishing_rows, METRIC_DECIMALS)
        assert check.test_precision == (
            round(counts.true_positives / flagged_count, METRIC_DECIMALS) if flagged_count else 1.0
        )
