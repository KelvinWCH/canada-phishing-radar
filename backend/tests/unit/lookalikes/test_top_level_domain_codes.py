import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.top_level_domain_codes import OTHER_CODE, TopLevelDomainCodes


def test_codes_start_at_one_and_unknown_top_level_domains_share_zero() -> None:
    codes = TopLevelDomainCodes(["test", "example"])

    assert codes.code_for("test") == 1
    assert codes.code_for("example") == 2
    assert codes.code_for("invalid") == OTHER_CODE
    assert codes.top_level_domains == ("test", "example")


def test_from_examples_keeps_the_commonest_seen_often_enough_with_ties_alphabetical() -> None:
    examples = ["test"] * 5 + ["example"] * 3 + ["localhost"] * 3 + ["invalid"]

    codes = TopLevelDomainCodes.from_examples(examples, min_count=2, max_size=2)

    assert codes.top_level_domains == ("test", "example")


def test_from_examples_drops_rare_top_level_domains() -> None:
    codes = TopLevelDomainCodes.from_examples(["test", "test", "example"], min_count=2, max_size=10)

    assert codes.top_level_domains == ("test",)


@pytest.mark.parametrize("bad", [["TEST"], ["te st"], [""], ["test", "test"]])
def test_rejects_malformed_or_repeated_top_level_domains(bad: list[str]) -> None:
    with pytest.raises(InvalidValueError):
        TopLevelDomainCodes(bad)
