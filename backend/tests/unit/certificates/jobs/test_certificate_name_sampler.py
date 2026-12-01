import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Final, override

from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.certificates.jobs.certificate_name_sampler import (
    MAX_SAMPLES_PER_REGISTRABLE_DOMAIN_PER_DAY,
    SAMPLE_ONE_IN,
    CertificateNameSampler,
)
from phishing_radar.certificates.models.certificate_name_sample import CertificateNameSample
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder

SEEN_AT: Final = datetime(2026, 12, 10, 3, 0, tzinfo=UTC)
LAST_SECOND_OF_THE_DAY: Final = datetime(2026, 12, 10, 23, 59, 59, tzinfo=UTC)

_LABELS: Final = st.from_regex(r"[a-z][a-z0-9]{0,8}(-[a-z0-9]{1,5})?", fullmatch=True)
DOMAIN_NAMES: Final = st.builds(
    lambda labels, suffix: DomainName.parse(".".join([*labels, suffix])),
    st.lists(_LABELS | st.text(alphabet="abcéüñ", min_size=1, max_size=8), min_size=1, max_size=4),
    st.sampled_from(["test", "example.com"]),
)


class _CountingFinder(FakeRegistrableDomainNameFinder):
    """Counts the names it is asked about."""

    def __init__(self) -> None:
        self.lookup_count = 0

    @override
    def find_registrable_domain_name(self, domain_name: DomainName) -> DomainName | None:
        self.lookup_count += 1
        return super().find_registrable_domain_name(domain_name)


class _PublicSuffixFinder(RegistrableDomainNameFinder):
    """Treats every name as a public suffix, as the list does for names such as ``github.io``."""

    @override
    def find_registrable_domain_name(self, domain_name: DomainName) -> DomainName | None:
        return None


def _is_picked_by_the_documented_rule(domain_name: DomainName) -> bool:
    return int(hashlib.sha256(domain_name.value.encode()).hexdigest(), 16) % 100 == 0


def _picked_names(pattern: str, count: int) -> list[DomainName]:
    names: list[DomainName] = []
    index = 0
    while len(names) < count:
        domain_name = DomainName(pattern.format(index))
        if _is_picked_by_the_documented_rule(domain_name):
            names.append(domain_name)
        index += 1
    return names


def _kept_names(
    sampler: CertificateNameSampler, domain_names: Sequence[DomainName], *, seen_at: datetime
) -> list[str]:
    return [
        str(sample.domain_name)
        for domain_name in domain_names
        if (sample := sampler.sample(domain_name, seen_at=seen_at)) is not None
    ]


def test_the_sample_takes_one_name_in_100_and_at_most_5_per_registrable_domain_name_a_day() -> None:
    assert (SAMPLE_ONE_IN, MAX_SAMPLES_PER_REGISTRABLE_DOMAIN_PER_DAY) == (100, 5)


def test_keeps_a_name_exactly_when_the_sha256_of_its_text_is_a_multiple_of_100() -> None:
    domain_names = [DomainName(f"site{index}.test") for index in range(5_000)]
    sampler = CertificateNameSampler(FakeRegistrableDomainNameFinder())

    kept_names = _kept_names(sampler, domain_names, seen_at=SEEN_AT)

    assert kept_names == [str(name) for name in domain_names if _is_picked_by_the_documented_rule(name)]
    assert 0.5 / SAMPLE_ONE_IN < len(kept_names) / len(domain_names) < 1.5 / SAMPLE_ONE_IN


def test_picks_the_same_names_on_every_run() -> None:
    domain_names = [DomainName(f"site{index}.test") for index in range(1_100)]

    first_run = _kept_names(
        CertificateNameSampler(FakeRegistrableDomainNameFinder()), domain_names, seen_at=SEEN_AT
    )
    second_run = _kept_names(
        CertificateNameSampler(FakeRegistrableDomainNameFinder()), domain_names, seen_at=SEEN_AT
    )

    assert first_run == second_run
    assert first_run == [
        "site182.test",
        "site183.test",
        "site292.test",
        "site296.test",
        "site590.test",
        "site846.test",
        "site899.test",
        "site1076.test",
    ]


@given(domain_name=DOMAIN_NAMES)
def test_any_name_is_kept_only_when_picked_and_with_its_registrable_domain_name(
    domain_name: DomainName,
) -> None:
    finder = FakeRegistrableDomainNameFinder()

    sample = CertificateNameSampler(finder).sample(domain_name, seen_at=SEEN_AT)

    assert (sample is not None) == _is_picked_by_the_documented_rule(domain_name)
    if sample is not None:
        registrable_domain_name = finder.find_registrable_domain_name(domain_name)
        assert registrable_domain_name is not None
        assert sample == CertificateNameSample(
            domain_name=domain_name, registrable_domain_name=registrable_domain_name, seen_at=SEEN_AT
        )


def test_looks_up_the_registrable_domain_name_of_picked_names_only() -> None:
    domain_names = [DomainName(f"site{index}.test") for index in range(2_000)]
    finder = _CountingFinder()

    kept_names = _kept_names(CertificateNameSampler(finder), domain_names, seen_at=SEEN_AT)

    assert finder.lookup_count == len(kept_names)


def test_keeps_at_most_five_names_of_one_registrable_domain_name_a_day() -> None:
    domain_names = _picked_names("host{}.bigcloud.test", MAX_SAMPLES_PER_REGISTRABLE_DOMAIN_PER_DAY + 2)
    sampler = CertificateNameSampler(FakeRegistrableDomainNameFinder())

    kept_names = _kept_names(sampler, domain_names, seen_at=SEEN_AT)

    assert kept_names == [str(name) for name in domain_names[:MAX_SAMPLES_PER_REGISTRABLE_DOMAIN_PER_DAY]]


def test_a_full_registrable_domain_name_leaves_the_others_open() -> None:
    sampler = CertificateNameSampler(FakeRegistrableDomainNameFinder())
    _kept_names(sampler, _picked_names("host{}.bigcloud.test", 7), seen_at=SEEN_AT)

    kept_names = _kept_names(sampler, _picked_names("www{}.example.com", 2), seen_at=SEEN_AT)

    assert kept_names == ["www12.example.com", "www87.example.com"]


def test_a_name_seen_again_the_same_day_is_kept_again_and_counts_again() -> None:
    domain_name = _picked_names("host{}.bigcloud.test", 1)[0]
    sampler = CertificateNameSampler(FakeRegistrableDomainNameFinder())

    kept_names = _kept_names(sampler, [domain_name] * 7, seen_at=SEEN_AT)

    assert kept_names == [str(domain_name)] * MAX_SAMPLES_PER_REGISTRABLE_DOMAIN_PER_DAY


def test_the_counts_start_again_at_midnight_utc() -> None:
    domain_names = _picked_names("host{}.bigcloud.test", 7)
    sampler = CertificateNameSampler(FakeRegistrableDomainNameFinder())

    before_midnight = _kept_names(sampler, domain_names, seen_at=LAST_SECOND_OF_THE_DAY)
    after_midnight = _kept_names(sampler, domain_names, seen_at=LAST_SECOND_OF_THE_DAY + timedelta(seconds=1))

    expected_names = [str(name) for name in domain_names[:MAX_SAMPLES_PER_REGISTRABLE_DOMAIN_PER_DAY]]
    assert before_midnight == after_midnight == expected_names


def test_the_counts_cover_only_the_latest_day_so_they_never_pile_up() -> None:
    domain_names = _picked_names("host{}.bigcloud.test", 7)
    sampler = CertificateNameSampler(FakeRegistrableDomainNameFinder())
    _kept_names(sampler, domain_names, seen_at=SEEN_AT)
    _kept_names(sampler, _picked_names("www{}.example.com", 1), seen_at=SEEN_AT + timedelta(days=1))

    back_on_the_first_day = _kept_names(sampler, domain_names, seen_at=SEEN_AT)

    assert back_on_the_first_day == [
        str(name) for name in domain_names[:MAX_SAMPLES_PER_REGISTRABLE_DOMAIN_PER_DAY]
    ]


def test_a_name_from_a_far_off_day_never_stops_the_sample() -> None:
    first, far_off, after = _picked_names("site{}.test", 3)
    sampler = CertificateNameSampler(FakeRegistrableDomainNameFinder())

    kept_names = [
        *_kept_names(sampler, [first], seen_at=SEEN_AT),
        *_kept_names(sampler, [far_off], seen_at=SEEN_AT + timedelta(days=400)),
        *_kept_names(sampler, [after], seen_at=SEEN_AT + timedelta(seconds=1)),
    ]

    assert kept_names == [str(first), str(far_off), str(after)]


def test_a_name_that_is_a_public_suffix_is_never_kept() -> None:
    domain_names = _picked_names("site{}.test", 3)

    assert _kept_names(CertificateNameSampler(_PublicSuffixFinder()), domain_names, seen_at=SEEN_AT) == []
