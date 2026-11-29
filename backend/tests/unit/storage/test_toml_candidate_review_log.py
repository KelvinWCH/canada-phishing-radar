from datetime import date
from pathlib import Path
from typing import Final

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.candidates.models.candidate_review import ReviewFinding, ReviewVerdict
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.storage.toml_candidate_review_log import TomlCandidateReviewLog

REVIEWS_TOML_PATH: Final = Path(__file__).parents[3] / "config" / "candidate_reviews.toml"
HEADER: Final = 'schema_version = 1\nreviewer = "A. Reviewer"\n'
LABELS: Final = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?", fullmatch=True)
RESERVED_DOMAIN_TEXTS: Final = st.builds(
    lambda labels: ".".join([*labels, "test"]), st.lists(LABELS, min_size=1, max_size=3)
)


def review_toml(
    domain_name: str = "examplebank-login[.]test",
    verdict: str = "real_lookalike",
    note: str = "Registered the day we saw it",
    extra: str = "",
) -> str:
    return (
        "\n[[reviews]]\n"
        f'domain_name = "{domain_name}"\n'
        f'verdict = "{verdict}"\n'
        f'note = "{note}"\n'
        "reviewed_on = 2026-12-09\n"
        f"{extra}"
    )


def test_parse_reads_each_review_with_the_files_reviewer() -> None:
    log = TomlCandidateReviewLog.parse(
        HEADER
        + review_toml()
        + review_toml("polarpay[.]supplier[.]test", "false_alarm", "A supplier's tenant")
    )

    first, second = log.find_all()
    assert first.domain_name == DomainName("examplebank-login.test")
    assert first.verdict is ReviewVerdict.REAL_LOOKALIKE
    assert first.note == "Registered the day we saw it"
    assert first.reviewer == "A. Reviewer"
    assert first.reviewed_on == date(2026, 12, 9)
    assert second.domain_name == DomainName("polarpay.supplier.test")
    assert second.verdict is ReviewVerdict.FALSE_ALARM


def test_parse_reads_a_finding_when_the_review_records_one() -> None:
    log = TomlCandidateReviewLog.parse(
        HEADER
        + review_toml(extra='finding = "impersonation"\n')
        + review_toml("polarpay[.]supplier[.]test", "false_alarm", "A supplier's tenant")
    )

    first, second = log.find_all()
    assert first.finding is ReviewFinding.IMPERSONATION
    assert second.finding is None


def test_a_finding_of_another_verdict_is_refused() -> None:
    with pytest.raises(ConfigurationError):
        TomlCandidateReviewLog.parse(HEADER + review_toml(extra='finding = "brand_own"\n'))


def test_a_log_with_no_reviews_yet_is_valid() -> None:
    assert TomlCandidateReviewLog.parse(HEADER).find_all() == []


def test_find_all_returns_a_copy_the_caller_can_change() -> None:
    log = TomlCandidateReviewLog.parse(HEADER + review_toml())

    log.find_all().clear()

    assert len(log.find_all()) == 1


@given(RESERVED_DOMAIN_TEXTS)
def test_a_defanged_name_reads_back_as_the_domain_name(text: str) -> None:
    log = TomlCandidateReviewLog.parse(HEADER + review_toml(text.replace(".", "[.]")))

    assert [review.domain_name for review in log.find_all()] == [DomainName.parse(text)]


@given(RESERVED_DOMAIN_TEXTS)
def test_a_name_with_a_bare_dot_is_refused(text: str) -> None:
    with pytest.raises(ConfigurationError, match="write every dot"):
        TomlCandidateReviewLog.parse(HEADER + review_toml(text))


def test_a_refused_name_is_shown_defanged() -> None:
    with pytest.raises(ConfigurationError) as raised:
        TomlCandidateReviewLog.parse(HEADER + review_toml("login.examplebank[.]test"))

    assert "login[.]examplebank[.]test" in str(raised.value)
    assert "login.examplebank" not in str(raised.value)


def test_a_name_reviewed_twice_is_refused_and_shown_defanged() -> None:
    with pytest.raises(ConfigurationError, match="more than once") as raised:
        TomlCandidateReviewLog.parse(HEADER + review_toml() + review_toml(verdict="false_alarm"))

    assert "examplebank-login[.]test" in str(raised.value)


@pytest.mark.parametrize(
    "text",
    [
        "schema_version = 1\n",
        'schema_version = 2\nreviewer = "A. Reviewer"\n',
        'schema_version = "1"\nreviewer = "A. Reviewer"\n',
        HEADER + 'colour = "blue"\n',
        HEADER + review_toml(verdict="confirmed"),
        HEADER + review_toml(extra='score = "high"\n'),
        HEADER + review_toml(note=""),
        HEADER + review_toml(domain_name="not a name"),
        HEADER + review_toml().replace("reviewed_on = 2026-12-09", 'reviewed_on = "yesterday"'),
        HEADER + "[[reviews]\n",
    ],
    ids=[
        "no reviewer",
        "unknown schema version",
        "schema version as text",
        "unknown top-level key",
        "verdict outside the closed set",
        "unknown review key",
        "empty note",
        "invalid domain name",
        "date as text",
        "broken toml",
    ],
)
def test_an_invalid_log_is_refused(text: str) -> None:
    with pytest.raises(ConfigurationError):
        TomlCandidateReviewLog.parse(text)


def test_load_reads_a_file(tmp_path: Path) -> None:
    path = tmp_path / "candidate_reviews.toml"
    path.write_text(HEADER + review_toml(), encoding="utf-8")

    assert len(TomlCandidateReviewLog.load(path).find_all()) == 1


def test_load_reports_a_missing_file_as_a_configuration_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="cannot read"):
        TomlCandidateReviewLog.load(tmp_path / "missing.toml")


def test_the_committed_review_log_loads() -> None:
    reviews = TomlCandidateReviewLog.load(REVIEWS_TOML_PATH).find_all()

    assert reviews
    assert {review.verdict for review in reviews} == set(ReviewVerdict)


def test_the_committed_review_log_never_writes_a_name_with_a_bare_dot() -> None:
    name_lines = [
        line
        for line in REVIEWS_TOML_PATH.read_text(encoding="utf-8").splitlines()
        if line.startswith("domain_name")
    ]

    assert name_lines
    assert all("." not in line.replace("[.]", "") for line in name_lines)
