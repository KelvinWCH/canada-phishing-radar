import pytest

from phishing_radar.brands.models.brand import Brand, BrandCategory, BrandId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError

EXAMPLE_BANK = Brand(
    id=BrandId("example-bank"),
    display_name="Example Bank",
    category=BrandCategory.BANK,
    official_domain_names=frozenset({DomainName("examplebank.test")}),
    keywords=frozenset({"examplebank"}),
    short_tokens=frozenset({"exb"}),
)


@pytest.mark.parametrize("text", ["examplebank.test", "online.examplebank.test"])
def test_brand_owns_its_official_domain_names_and_their_subdomains(text: str) -> None:
    assert EXAMPLE_BANK.owns(DomainName.parse(text))


@pytest.mark.parametrize("text", ["examplebank-login.test", "examplebank.test.evil.test", "examp1ebank.test"])
def test_brand_does_not_own_lookalikes(text: str) -> None:
    assert not EXAMPLE_BANK.owns(DomainName.parse(text))


def test_brand_needs_at_least_one_official_domain_name() -> None:
    with pytest.raises(InvalidValueError):
        Brand(
            id=BrandId("example-bank"),
            display_name="Example Bank",
            category=BrandCategory.BANK,
            official_domain_names=frozenset(),
            keywords=frozenset({"examplebank"}),
        )


def test_brand_needs_a_keyword_or_a_short_token() -> None:
    with pytest.raises(InvalidValueError):
        Brand(
            id=BrandId("example-bank"),
            display_name="Example Bank",
            category=BrandCategory.BANK,
            official_domain_names=frozenset({DomainName("examplebank.test")}),
            keywords=frozenset(),
        )


def test_brand_with_only_short_tokens_is_valid() -> None:
    brand = Brand(
        id=BrandId("exb"),
        display_name="EXB",
        category=BrandCategory.FINTECH,
        official_domain_names=frozenset({DomainName("exb.test")}),
        keywords=frozenset(),
        short_tokens=frozenset({"exb"}),
    )

    assert brand.short_tokens == frozenset({"exb"})


def test_product_words_are_some_of_the_brands_keywords() -> None:
    brand = Brand(
        id=BrandId("example-bank"),
        display_name="Example Bank",
        category=BrandCategory.BANK,
        official_domain_names=frozenset({DomainName("examplebank.test")}),
        keywords=frozenset({"examplebank", "quickweb"}),
        product_words=frozenset({"quickweb"}),
    )

    assert brand.product_words == frozenset({"quickweb"})
    assert EXAMPLE_BANK.product_words == frozenset()


def test_brand_rejects_a_product_word_that_is_not_a_keyword() -> None:
    with pytest.raises(InvalidValueError, match="product words"):
        Brand(
            id=BrandId("example-bank"),
            display_name="Example Bank",
            category=BrandCategory.BANK,
            official_domain_names=frozenset({DomainName("examplebank.test")}),
            keywords=frozenset({"examplebank"}),
            product_words=frozenset({"quickweb"}),
        )


@pytest.mark.parametrize("keyword", ["bank", "Example", "example-bank", ""])
def test_brand_rejects_short_or_unnormalized_keywords(keyword: str) -> None:
    with pytest.raises(InvalidValueError):
        Brand(
            id=BrandId("example-bank"),
            display_name="Example Bank",
            category=BrandCategory.BANK,
            official_domain_names=frozenset({DomainName("examplebank.test")}),
            keywords=frozenset({keyword}),
        )


@pytest.mark.parametrize("token", ["e", "EXB", "ex-b", "a" * 16])
def test_brand_rejects_invalid_short_tokens(token: str) -> None:
    with pytest.raises(InvalidValueError):
        Brand(
            id=BrandId("example-bank"),
            display_name="Example Bank",
            category=BrandCategory.BANK,
            official_domain_names=frozenset({DomainName("examplebank.test")}),
            keywords=frozenset({"examplebank"}),
            short_tokens=frozenset({token}),
        )


@pytest.mark.parametrize("brand_id", ["Example", "example_bank", "-example", ""])
def test_brand_rejects_invalid_ids(brand_id: str) -> None:
    with pytest.raises(InvalidValueError):
        Brand(
            id=BrandId(brand_id),
            display_name="Example Bank",
            category=BrandCategory.BANK,
            official_domain_names=frozenset({DomainName("examplebank.test")}),
            keywords=frozenset({"examplebank"}),
        )
