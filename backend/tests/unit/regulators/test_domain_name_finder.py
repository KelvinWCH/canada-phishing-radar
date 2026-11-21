import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.regulators.domain_name_finder import DomainNameFinder

FINDER = DomainNameFinder(frozenset({DomainName("regulator.test"), DomainName("feeds.example.com")}))

_LABELS = st.from_regex(r"[a-z]([a-z0-9-]{0,12}[a-z0-9])?", fullmatch=True).filter(
    lambda label: not label.startswith("xn--")
)


def _found(text: str) -> set[str]:
    return {str(domain_name) for domain_name in FINDER.find_domain_names(text)}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Operates www.maplecrest-capital.test.", {"www.maplecrest-capital.test"}),
        ("Visit https://northern-yield.test/login today", {"northern-yield.test"}),
        ("Email info@nyp-global.test for details", {"nyp-global.test"}),
        (
            "Sites: a-invest.test, b-invest.test; and c-invest.test!",
            {"a-invest.test", "b-invest.test", "c-invest.test"},
        ),
        ("Shouting SCAM-SITE.TEST in capitals", {"scam-site.test"}),
        ("Defanged scam-site[.]test still counts", {"scam-site.test"}),
        ("Punycode xn--exmplebank-r5a.test counts", {"xn--exmplebank-r5a.test"}),
        ("e.g. i.e. U.S.A. Ont. 3.14 v1.2.3", set()),
        ("Partners Ltd.The firm is not registered", set()),
        ("Read notice.pdf or index.HTML or report.docx", set()),
        ("See regulator.test and www.regulator.test and help.feeds.example.com", set()),
        ("Unicode words like naïve.test or my_site.test are not split", set()),
        ("Trailing hyphen bad-.test is not a name", set()),
        ("", set()),
    ],
)
def test_find_domain_names(text: str, expected: set[str]) -> None:
    assert _found(text) == expected


def test_the_same_name_in_different_cases_is_found_once() -> None:
    assert FINDER.find_domain_names("harbourridge-fx.test and HARBOURRIDGE-FX.TEST") == frozenset(
        {DomainName("harbourridge-fx.test")}
    )


@given(text=st.text(max_size=300))
def test_any_text_yields_only_valid_domain_names(text: str) -> None:
    domain_names = FINDER.find_domain_names(text)

    for domain_name in domain_names:
        assert DomainName.parse(str(domain_name)) == domain_name
        assert not domain_name.is_within(DomainName("regulator.test"))


@given(labels=st.lists(_LABELS, min_size=1, max_size=3), before=st.sampled_from([" ", "(", "@", "//", "\n"]))
def test_a_name_written_between_words_is_found(labels: list[str], before: str) -> None:
    name = ".".join([*labels, "test"])
    assume(not DomainName(name).is_within(DomainName("regulator.test")))

    assert name in _found(f"The firm{before}{name}, is not registered.")
