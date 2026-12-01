import re
from pathlib import Path
from typing import Final

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.public_suffix_list import PublicSuffix, PublicSuffixList

OFFICIAL_VECTORS_PATH: Final = Path(__file__).parent / "fixtures" / "test_psl.txt"
_VECTOR_PATTERN: Final = re.compile(r"checkPublicSuffix\((null|'[^']*'), (null|'[^']*')\);")

UNREPRESENTABLE_INPUTS: Final = frozenset(
    {
        "null",
        "'COM'",
        "'.com'",
        "'.example'",
        "'.example.com'",
        "'.example.example'",
        "'example'",
        "'biz'",
        "'com'",
        "'mm'",
        "'jp'",
        "'ck'",
        "'us'",
        "'\u4e2d\u56fd'",
        "'xn--fiqs8s'",
    }
)


def _read_official_vectors() -> list[tuple[str, str]]:
    vectors: list[tuple[str, str]] = []
    for line in OFFICIAL_VECTORS_PATH.read_text(encoding="utf-8").splitlines():
        match = _VECTOR_PATTERN.fullmatch(line.strip())
        if match is not None:
            vectors.append((match.group(1), match.group(2)))
    return vectors


OFFICIAL_VECTORS: Final = _read_official_vectors()


def _unquote(literal: str) -> str | None:
    return None if literal == "null" else literal[1:-1]


def test_every_official_vector_was_read() -> None:
    assert len(OFFICIAL_VECTORS) == 78
    assert {raw for raw, _ in OFFICIAL_VECTORS} >= UNREPRESENTABLE_INPUTS


@pytest.mark.parametrize(
    ("raw", "expected"),
    [vector for vector in OFFICIAL_VECTORS if vector[0] not in UNREPRESENTABLE_INPUTS],
)
def test_official_vectors_give_the_expected_registrable_domain_name(
    raw: str, expected: str, packaged_public_suffix_list: PublicSuffixList
) -> None:
    text = _unquote(raw)
    assert text is not None
    expected_text = _unquote(expected)
    expected_name = None if expected_text is None else DomainName.parse(expected_text)

    found = packaged_public_suffix_list.find_registrable_domain_name(DomainName.parse(text))

    assert found == expected_name


@pytest.mark.parametrize("raw", sorted(UNREPRESENTABLE_INPUTS))
def test_skipped_official_inputs_expect_null_and_are_not_domain_names(raw: str) -> None:
    assert dict(OFFICIAL_VECTORS)[raw] == "null"
    text = _unquote(raw)
    if text is not None:
        with pytest.raises(InvalidValueError):
            DomainName.parse(text)


def test_packaged_list_splits_a_name_on_a_two_label_suffix(
    packaged_public_suffix_list: PublicSuffixList,
) -> None:
    parts = packaged_public_suffix_list.split(DomainName("login.secure.example.co.uk"))

    assert parts.subdomain_labels == ("login", "secure")
    assert parts.registrable_label == "example"
    assert parts.registrable_domain_name == DomainName("example.co.uk")
    assert parts.public_suffix == PublicSuffix("co.uk")
    assert not parts.is_private_suffix


def test_packaged_list_knows_private_suffixes(packaged_public_suffix_list: PublicSuffixList) -> None:
    domain_name = DomainName("login.example.github.io")

    assert packaged_public_suffix_list.find_public_suffix(domain_name) == PublicSuffix("github.io")
    assert packaged_public_suffix_list.find_registrable_domain_name(domain_name) == DomainName(
        "example.github.io"
    )
    assert packaged_public_suffix_list.is_private_suffix(domain_name)
    assert not packaged_public_suffix_list.is_private_suffix(DomainName("example.ca"))


def test_a_name_that_is_a_public_suffix_has_no_registrable_part(
    packaged_public_suffix_list: PublicSuffixList,
) -> None:
    parts = packaged_public_suffix_list.split(DomainName("github.io"))

    assert parts.registrable_label is None
    assert parts.registrable_domain_name is None
    assert parts.subdomain_labels == ()
    assert parts.public_suffix == PublicSuffix("github.io")
    assert parts.is_private_suffix


def test_unlisted_top_level_domain_falls_back_to_its_last_label(
    packaged_public_suffix_list: PublicSuffixList,
) -> None:
    domain_name = DomainName("login.example.test")

    assert packaged_public_suffix_list.find_public_suffix(domain_name) == PublicSuffix("test")
    assert packaged_public_suffix_list.find_registrable_domain_name(domain_name) == DomainName("example.test")


CUSTOM_LIST_TEXT: Final = """\
// ===BEGIN ICANN DOMAINS===
test
*.wild.test
!www.wild.test
b\u00fccher.test
// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===
freehost.test   anything after whitespace is ignored
*.cloud.test
!keep.cloud.test
// ===END PRIVATE DOMAINS===
"""


@pytest.mark.parametrize(
    ("text", "registrable", "suffix", "is_private"),
    [
        ("example.test", "example.test", "test", False),
        ("a.b.example.test", "example.test", "test", False),
        ("wild.test", "wild.test", "test", False),
        ("anything.wild.test", None, "anything.wild.test", False),
        ("example.anything.wild.test", "example.anything.wild.test", "anything.wild.test", False),
        ("www.wild.test", "www.wild.test", "wild.test", False),
        ("login.www.wild.test", "www.wild.test", "wild.test", False),
        ("example.freehost.test", "example.freehost.test", "freehost.test", True),
        ("freehost.test", None, "freehost.test", True),
        ("example.region.cloud.test", "example.region.cloud.test", "region.cloud.test", True),
        ("login.keep.cloud.test", "keep.cloud.test", "cloud.test", True),
        ("example.xn--bcher-kva.test", "example.xn--bcher-kva.test", "xn--bcher-kva.test", False),
        ("example.unlisted", "example.unlisted", "unlisted", False),
    ],
)
def test_custom_list_applies_wildcards_exceptions_and_sections(
    text: str, registrable: str | None, suffix: str, is_private: bool
) -> None:
    public_suffix_list = PublicSuffixList.parse(CUSTOM_LIST_TEXT)
    domain_name = DomainName(text)

    parts = public_suffix_list.split(domain_name)

    assert parts.registrable_domain_name == (None if registrable is None else DomainName(registrable))
    assert parts.public_suffix == PublicSuffix(suffix)
    assert parts.is_private_suffix is is_private


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("test\n", "outside a section"),
        ("// ===BEGIN ICANN DOMAINS===\na.*.test\n", "unsupported"),
        ("// ===BEGIN ICANN DOMAINS===\na..test\n", "unsupported"),
        ("// ===BEGIN ICANN DOMAINS===\n// only comments\n", "no rules"),
        ("// ===BEGIN ICANN DOMAINS===\ntest\n// ===END ICANN DOMAINS===\nexample\n", "outside a section"),
    ],
)
def test_parse_rejects_malformed_lists(text: str, message: str) -> None:
    with pytest.raises(InvalidValueError, match=message):
        PublicSuffixList.parse(text)


LABELS = st.from_regex(r"[a-z0-9]([a-z0-9-]{0,12}[a-z0-9])?", fullmatch=True).filter(
    lambda label: not label.startswith("xn--")
)
SUFFIXES = st.sampled_from(["com", "co.uk", "github.io", "ca", "test", "kawasaki.jp", "city.kawasaki.jp"])


@given(labels=st.lists(LABELS, min_size=1, max_size=4), suffix=SUFFIXES)
def test_split_parts_always_add_up_to_the_name(
    labels: list[str], suffix: str, packaged_public_suffix_list: PublicSuffixList
) -> None:
    domain_name = DomainName(".".join([*labels, suffix]))

    parts = packaged_public_suffix_list.split(domain_name)

    suffix_labels = tuple(parts.public_suffix.split("."))
    if parts.registrable_label is None:
        assert suffix_labels == domain_name.labels
    else:
        assert (*parts.subdomain_labels, parts.registrable_label, *suffix_labels) == domain_name.labels
        assert parts.registrable_domain_name is not None
        assert parts.registrable_domain_name.labels == (parts.registrable_label, *suffix_labels)
