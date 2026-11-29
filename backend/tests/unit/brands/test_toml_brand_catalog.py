import hashlib
import time
import tomllib
from datetime import date
from pathlib import Path
from typing import Final

import pytest

from phishing_radar.brands.models.brand import Brand, BrandId
from phishing_radar.brands.toml_brand_catalog import TomlBrandCatalog, VerificationSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.lookalikes.brand_lookalike_detector import BrandLookalikeDetector
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.phishing_words import PHISHING_WORDS
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList

BRANDS_TOML_PATH: Final = Path(__file__).parents[3] / "config" / "brands.toml"
EXPECTED_BRAND_IDS: Final = [
    "wealthsimple",
    "rbc",
    "td",
    "scotiabank",
    "bmo",
    "cibc",
    "national-bank",
    "desjardins",
    "tangerine",
    "simplii",
    "eq-bank",
    "questrade",
    "interac",
    "koho",
    "neo-financial",
    "atb",
    "pc-financial",
    "cra",
]


@pytest.fixture(scope="module")
def real_brands() -> list[Brand]:
    return TomlBrandCatalog.load(BRANDS_TOML_PATH).find_all()


@pytest.fixture(scope="module")
def real_detector(
    real_brands: list[Brand],
    packaged_public_suffix_list: PublicSuffixList,
    confusable_skeleton: ConfusableSkeleton,
) -> BrandLookalikeDetector:
    return BrandLookalikeDetector(real_brands, packaged_public_suffix_list, confusable_skeleton)


def test_brands_toml_loads_every_brand_in_file_order(real_brands: list[Brand]) -> None:
    assert [brand.id for brand in real_brands] == EXPECTED_BRAND_IDS


def test_every_brand_in_brands_toml_passes_brand_validation(real_brands: list[Brand]) -> None:
    for brand in real_brands:
        rebuilt = Brand(
            id=brand.id,
            display_name=brand.display_name,
            category=brand.category,
            official_domain_names=brand.official_domain_names,
            keywords=brand.keywords,
            short_tokens=brand.short_tokens,
            product_words=brand.product_words,
        )
        assert rebuilt == brand


def test_every_official_domain_name_in_brands_toml_has_a_source_and_a_check_date() -> None:
    raw_catalog = tomllib.loads(BRANDS_TOML_PATH.read_text(encoding="utf-8"))
    sources = {source.value for source in VerificationSource}

    entries = [entry for brand in raw_catalog["brands"] for entry in brand["official_domain_names"]]

    assert entries
    for entry in entries:
        assert entry["source"] in sources, entry
        assert isinstance(entry["checked_on"], date), entry


def test_no_official_domain_name_matches_another_brands_rules(
    real_brands: list[Brand],
    packaged_public_suffix_list: PublicSuffixList,
    confusable_skeleton: ConfusableSkeleton,
) -> None:
    for brand in real_brands:
        other_brands = [other for other in real_brands if other.id != brand.id]
        detector = BrandLookalikeDetector(other_brands, packaged_public_suffix_list, confusable_skeleton)
        for official in sorted(brand.official_domain_names, key=str):
            assert detector.detect(official) is None, f"{official} matches another brand"
            assert detector.detect(DomainName(f"www.{official}")) is None, f"www.{official}"


def test_official_domain_names_never_match_with_the_whole_catalog(
    real_brands: list[Brand], real_detector: BrandLookalikeDetector
) -> None:
    for brand in real_brands:
        for official in brand.official_domain_names:
            assert real_detector.detect(official) is None
            assert real_detector.detect_feed_target(official, brand.display_name) is None


@pytest.mark.parametrize(
    "text",
    [
        "ltd-login.test",
        "equity-login.test",
        "neon-login.test",
        "interactive-login.test",
        "tangerines-login.test",
    ],
)
def test_short_tokens_never_match_inside_other_words(
    text: str, real_detector: BrandLookalikeDetector
) -> None:
    assert real_detector.detect(DomainName(text)) is None


@pytest.mark.parametrize(
    ("text", "brand_id"),
    [
        ("td-login.test", "td"),
        ("eq-login.test", "eq-bank"),
        ("interac-login.test", "interac"),
        ("tangerine-login.test", "tangerine"),
    ],
)
def test_the_same_short_tokens_match_as_whole_tokens(
    text: str, brand_id: str, real_detector: BrandLookalikeDetector
) -> None:
    match = real_detector.detect(DomainName(text))

    assert match is not None
    assert match.brand_id == brand_id


@pytest.mark.parametrize(
    "text", ["pc-support.test", "pc-info.test", "web-pc.test", "app.pc-help-online.test", "pc-login.test"]
)
def test_pc_alone_never_names_pc_financial(text: str, real_detector: BrandLookalikeDetector) -> None:
    assert real_detector.detect(DomainName(text)) is None


@pytest.mark.parametrize(
    "text", ["neo-login.test", "login.neo-garden.test", "neo-bakery-app.test", "maple-neo-portal.test"]
)
def test_neo_alone_never_names_neo_financial(text: str, real_detector: BrandLookalikeDetector) -> None:
    assert real_detector.detect(DomainName(text)) is None


@pytest.mark.parametrize(
    "text", ["neofinancial-login.test", "neo-financial-login.test", "secure.neo-financial.test"]
)
def test_neo_financial_still_matches_by_its_full_name(
    text: str, real_detector: BrandLookalikeDetector
) -> None:
    match = real_detector.detect(DomainName(text))

    assert match is not None
    assert match.brand_id == "neo-financial"


@pytest.mark.parametrize(
    "text",
    [
        "riverbendnationalbank-login.test",
        "kestrel-national-bank.login.test",
        "nationalbanknote-museum.test",
        "nationalbank.test",
        "nationalpark-login.test",
        "nationalbook-login.test",
        "simplio-login.test",
        "simplifi-login.test",
        "simplia-login.test",
        "lesjardins-login.test",
    ],
)
def test_other_names_with_a_brands_generic_phrase_or_near_word_never_match(
    text: str, real_detector: BrandLookalikeDetector
) -> None:
    assert real_detector.detect_certificate_name(DomainName(text)) is None


@pytest.mark.parametrize(
    ("text", "brand_id"),
    [
        ("nationalbank-login.test", "national-bank"),
        ("national-bank-of-canada-login.test", "national-bank"),
        ("secure.nationalbank.test", "national-bank"),
        ("natinalbank-login.test", "national-bank"),
        ("simpllii-login.test", "simplii"),
        ("canadarevenue.test", "cra"),
        ("canada-revenue-agency.refund-portal.test", "cra"),
    ],
)
def test_the_brands_own_phrases_and_typos_still_match(
    text: str, brand_id: str, real_detector: BrandLookalikeDetector
) -> None:
    match = real_detector.detect_certificate_name(DomainName(text))

    assert match is not None
    assert match.brand_id == brand_id


@pytest.mark.parametrize(
    "text", ["pcfinancial-login.test", "pc-financial-login.test", "secure.pc-financial.test"]
)
def test_pc_financial_still_matches_by_its_full_name(
    text: str, real_detector: BrandLookalikeDetector
) -> None:
    match = real_detector.detect(DomainName(text))

    assert match is not None
    assert match.brand_id == "pc-financial"


def test_detector_built_from_the_catalog_reads_at_least_1000_names_per_second(
    real_detector: BrandLookalikeDetector,
) -> None:
    phishing_words = sorted(PHISHING_WORDS)
    domain_names: list[DomainName] = []
    for index in range(5_000):
        label = hashlib.sha256(str(index).encode()).hexdigest()[: 6 + index % 9]
        if index % 4 == 0:
            label = f"{phishing_words[index % len(phishing_words)]}-{label}"
        suffix = ("test", "example", "invalid", "example.com")[index % 4]
        domain_names.append(DomainName(f"{label}.{suffix}"))

    started = time.perf_counter()
    for domain_name in domain_names:
        real_detector.detect(domain_name)
    elapsed_seconds = time.perf_counter() - started

    assert elapsed_seconds < len(domain_names) / 1_000


VALID_CATALOG: Final = """\
schema_version = 1

[[brands]]
id = "example-bank"
display_name = "Example Bank"
category = "bank"
keywords = ["examplebank"]
short_tokens = ["exb"]
official_domain_names = [
    { domain_name = "examplebank.test", source = "Wikipedia infobox", checked_on = 2026-12-09 },
]

[[brands]]
id = "maple-trust"
display_name = "Maple Trust"
category = "bank"
keywords = ["mapletrust"]
official_domain_names = [
    { domain_name = "mapletrust.test", source = "brand home page links", checked_on = 2026-12-09 },
]
"""


def test_parse_reads_a_valid_catalog() -> None:
    catalog = TomlBrandCatalog.parse(VALID_CATALOG)

    example_bank = catalog.find_by_id(BrandId("example-bank"))
    assert example_bank is not None
    assert example_bank.official_domain_names == frozenset({DomainName("examplebank.test")})
    assert example_bank.short_tokens == frozenset({"exb"})
    assert example_bank.product_words == frozenset()
    assert [brand.id for brand in catalog.find_all()] == ["example-bank", "maple-trust"]
    assert catalog.find_by_id(BrandId("unknown")) is None


def test_parse_reads_a_brands_product_words() -> None:
    text = VALID_CATALOG.replace(
        'keywords = ["mapletrust"]', 'keywords = ["mapletrust", "quickweb"]\nproduct_words = ["quickweb"]'
    )

    maple_trust = TomlBrandCatalog.parse(text).find_by_id(BrandId("maple-trust"))

    assert maple_trust is not None
    assert maple_trust.product_words == frozenset({"quickweb"})


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("schema_version = 1", "schema_version = 2"),
        ("schema_version = 1", "schema_version = "),
        (
            'category = "bank"\nkeywords = ["examplebank"]',
            'category = "bank"\nslogan = "x"\nkeywords = ["examplebank"]',
        ),
        ('source = "Wikipedia infobox", ', ""),
        ('source = "Wikipedia infobox"', 'source = "a blog post"'),
        (", checked_on = 2026-12-09 },\n]\n\n[[brands]]", " },\n]\n\n[[brands]]"),
        ('domain_name = "examplebank.test"', 'domain_name = "ExampleBank.test"'),
        ('domain_name = "examplebank.test"', 'domain_name = "not a domain"'),
        ('id = "example-bank"', 'id = "Example Bank"'),
        ('category = "bank"\nkeywords = ["examplebank"]', 'category = "bakery"\nkeywords = ["examplebank"]'),
        ('keywords = ["mapletrust"]', 'keywords = ["mapletrust", "examplebank"]'),
        ('keywords = ["mapletrust"]', 'keywords = ["mapletrust"]\nshort_tokens = ["exb"]'),
        ('keywords = ["mapletrust"]', 'keywords = ["mapletrust", "mapletrust"]'),
        ('keywords = ["mapletrust"]', 'keywords = ["mapletrust"]\nproduct_words = ["quickweb"]'),
        (
            'keywords = ["mapletrust"]',
            'keywords = ["mapletrust"]\nproduct_words = ["mapletrust", "mapletrust"]',
        ),
        ('id = "maple-trust"', 'id = "example-bank"'),
        ("mapletrust.test", "examplebank.test"),
        ('keywords = ["examplebank"]', 'keywords = ["exb"]'),
    ],
)
def test_parse_rejects_invalid_catalogs(old: str, new: str) -> None:
    assert VALID_CATALOG.count(old) >= 1
    text = VALID_CATALOG.replace(old, new, 1)

    with pytest.raises(ConfigurationError):
        TomlBrandCatalog.parse(text)


def test_parse_rejects_a_catalog_without_brands() -> None:
    with pytest.raises(ConfigurationError):
        TomlBrandCatalog.parse("schema_version = 1\nbrands = []\n")


def test_parse_rejects_a_brand_listing_one_domain_name_twice() -> None:
    entry = (
        '    { domain_name = "examplebank.test", source = "Wikipedia infobox", checked_on = 2026-12-09 },\n'
    )
    text = VALID_CATALOG.replace(entry, entry + entry, 1)

    with pytest.raises(ConfigurationError, match="twice"):
        TomlBrandCatalog.parse(text)


def test_load_reports_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        TomlBrandCatalog.load(tmp_path / "missing.toml")
