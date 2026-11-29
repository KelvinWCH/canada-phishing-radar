import contextlib

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError

LABELS = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?", fullmatch=True)
TOP_LEVEL_LABELS = st.from_regex(r"[a-z][a-z0-9]{1,10}", fullmatch=True)
DOMAIN_TEXTS = st.builds(
    lambda labels, top_level: ".".join([*labels, top_level]),
    st.lists(LABELS, min_size=1, max_size=3),
    TOP_LEVEL_LABELS,
)


def test_parse_lowercases_trims_and_drops_trailing_dot() -> None:
    assert DomainName.parse("  Login.Example.CA. ") == DomainName("login.example.ca")


def test_parse_encodes_unicode_letters_as_punycode() -> None:
    domain_name = DomainName.parse("bücher.test")

    assert domain_name.value == "xn--bcher-kva.test"
    assert domain_name.is_internationalized
    assert domain_name.unicode_form == "bücher.test"


def test_plain_ascii_name_is_not_internationalized() -> None:
    assert not DomainName.parse("example.test").is_internationalized


def test_labels_are_listed_left_to_right() -> None:
    assert DomainName.parse("login.example.test").labels == ("login", "example", "test")


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "localhost",
        "exa mple.test",
        "-example.test",
        "example-.test",
        "under_score.test",
        "a..test",
        f"{'a' * 64}.test",
        "xn--zz.test",
    ],
)
def test_parse_rejects_invalid_names(raw: str) -> None:
    with pytest.raises(InvalidValueError):
        DomainName.parse(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "".join(chr(0x4E00 + index) for index in range(4000)) + ".test",
        ".".join(["ab"] * 200),
        "login\u3002" + "\u00fc" * 64 + "\uff0etest",
    ],
    ids=["a 4000-letter Unicode label", "599 characters", "a long label between Unicode dots"],
)
def test_parse_refuses_overlong_text_before_encoding_it(raw: str) -> None:
    with pytest.raises(InvalidValueError, match="too long for a domain name"):
        DomainName.parse(raw)


def test_parse_accepts_the_longest_labels_and_names() -> None:
    longest_label_text = f"{'a' * 63}.test"
    longest_name_text = ".".join(["a" * 62, "a" * 61, "a" * 61, "a" * 61, "test"])

    assert len(longest_name_text) == 253
    assert DomainName.parse(longest_label_text).value == longest_label_text
    assert DomainName.parse(longest_name_text).value == longest_name_text


@given(st.text(max_size=300))
def test_parse_raises_only_invalid_value_for_any_text(raw: str) -> None:
    with contextlib.suppress(InvalidValueError):
        DomainName.parse(raw)


def test_constructor_rejects_unnormalized_text() -> None:
    with pytest.raises(InvalidValueError):
        DomainName("Example.test")


@pytest.mark.parametrize(
    ("child", "parent", "expected"),
    [
        ("example.test", "example.test", True),
        ("login.example.test", "example.test", True),
        ("example.test.evil.test", "example.test", False),
        ("notexample.test", "example.test", False),
    ],
)
def test_is_within_matches_only_the_parent_and_its_subdomains(
    child: str, parent: str, expected: bool
) -> None:
    assert DomainName.parse(child).is_within(DomainName.parse(parent)) is expected


@given(DOMAIN_TEXTS)
def test_parsing_a_valid_name_twice_gives_the_same_result(text: str) -> None:
    domain_name = DomainName.parse(text)

    assert DomainName.parse(str(domain_name)) == domain_name


def test_all_digit_top_level_domain_is_rejected_as_an_ip_address() -> None:
    with pytest.raises(InvalidValueError):
        DomainName.parse("192.0.2.1")


@pytest.mark.parametrize("raw", ["192.0.2.0x3", "0x7f.0.0.0x1", "example.0x", "example.0xff", "10.0.0.010"])
def test_a_top_level_domain_a_browser_reads_as_a_number_is_rejected(raw: str) -> None:
    with pytest.raises(InvalidValueError):
        DomainName.parse(raw)


@pytest.mark.parametrize("raw", ["0x7f.test", "examplebank.x0", "examplebank.xyz", "login.0xbank.test"])
def test_hex_looking_labels_are_fine_anywhere_but_the_top_level_domain(raw: str) -> None:
    assert str(DomainName.parse(raw)) == raw
