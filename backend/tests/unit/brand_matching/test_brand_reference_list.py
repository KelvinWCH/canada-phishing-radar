from datetime import date
from pathlib import Path

import pytest

from phishing_radar.brand_matching.brand_reference_list import BrandReferenceList
from phishing_radar.brand_matching.models.brand_reference import BrandReference
from phishing_radar.brand_matching.models.default_page_reference import DefaultPageReference
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind
from phishing_radar.evidence.models.evidence import parse_capture_id
from tests.examples.fictional_brands import EXAMPLE_BANK, MAPLE_TRUST

BRANDS = (EXAMPLE_BANK, MAPLE_TRUST)
SCAN_ID = "01a1e64b-0000-7000-8000-00000000000a"
OTHER_SCAN_ID = "01a1e64b-0000-7000-8000-00000000000b"

THRESHOLDS_TEXT = """\
schema_version = 1

[thresholds]
min_similarity = 0.75
min_margin_over_unbranded = 0.15
min_margin_over_next_brand = 0.08
min_default_page_similarity = 0.9
"""


def _reference_text(
    *,
    brand_id: str = "example-bank",
    scan_id: str = SCAN_ID,
    page_url: str = "https://online.examplebank.test/signin",
) -> str:
    return f"""
[[references]]
brand_id = "{brand_id}"
urlscan_scan_id = "{scan_id}"
page_url = "{page_url}"
shows = "Sign-in page"
checked_on = 2026-12-10
"""


def _default_page_text(
    *, capture_id: str = "00112233aabbccdd", kind: str = "parked", product_name: str | None = "ParkLogic"
) -> str:
    product_line = "" if product_name is None else f'product_name = "{product_name}"\n'
    return f"""
[[default_pages]]
capture_id = "{capture_id}"
kind = "{kind}"
{product_line}shows = "ParkLogic parking page"
checked_on = 2026-12-13
"""


def _load(tmp_path: Path, text: str) -> BrandReferenceList:
    path = tmp_path / "brand_references.toml"
    path.write_text(text, encoding="utf-8")
    return BrandReferenceList.load(path, BRANDS)


def test_a_valid_list_loads_its_thresholds_references_and_unbranded_captures(tmp_path: Path) -> None:
    text = (
        'unbranded_capture_ids = ["0123456789abcdef", "fedcba9876543210"]\n'
        + THRESHOLDS_TEXT
        + _reference_text()
        + _reference_text(brand_id="maple-trust", scan_id=OTHER_SCAN_ID, page_url="https://mapletrust.test/")
    )

    reference_list = _load(tmp_path, text)

    assert reference_list.thresholds.min_similarity == 0.75
    assert reference_list.references[0] == BrandReference(
        brand_id=EXAMPLE_BANK.id,
        urlscan_scan_id=SCAN_ID,
        page_url=Url.parse("https://online.examplebank.test/signin"),
        shows="Sign-in page",
        checked_on=date(2026, 12, 10),
    )
    assert reference_list.references[0].source == f"urlscan:{SCAN_ID}"
    assert reference_list.references[1].brand_id == MAPLE_TRUST.id
    assert reference_list.unbranded_capture_ids == (
        parse_capture_id("0123456789abcdef"),
        parse_capture_id("fedcba9876543210"),
    )
    assert reference_list.default_pages == ()


def test_default_pages_load_with_their_kind_whose_page_and_cut_off(tmp_path: Path) -> None:
    text = (
        THRESHOLDS_TEXT
        + _reference_text()
        + _default_page_text()
        + _default_page_text(capture_id="44556677eeff0011", kind="browser_check", product_name=None)
    )

    reference_list = _load(tmp_path, text)

    assert reference_list.thresholds.min_default_page_similarity == 0.9
    assert reference_list.default_pages == (
        DefaultPageReference(
            capture_id=parse_capture_id("00112233aabbccdd"),
            default_page=DefaultPage(kind=DefaultPageKind.PARKED, product_name="ParkLogic"),
            shows="ParkLogic parking page",
            checked_on=date(2026, 12, 13),
        ),
        DefaultPageReference(
            capture_id=parse_capture_id("44556677eeff0011"),
            default_page=DefaultPage(kind=DefaultPageKind.BROWSER_CHECK, product_name=None),
            shows="ParkLogic parking page",
            checked_on=date(2026, 12, 13),
        ),
    )
    assert reference_list.default_pages[0].source == "capture:00112233aabbccdd"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        pytest.param(THRESHOLDS_TEXT, "invalid", id="no-references"),
        pytest.param(THRESHOLDS_TEXT + _reference_text(brand_id="northwind"), "no brand", id="unknown-brand"),
        pytest.param(
            THRESHOLDS_TEXT + _reference_text(page_url="https://examplebank-login.test/"),
            "official domain names",
            id="page-off-the-brands-site",
        ),
        pytest.param(
            THRESHOLDS_TEXT + _reference_text(page_url="https://mapletrust.test/"),
            "official domain names",
            id="page-on-another-brands-site",
        ),
        pytest.param(THRESHOLDS_TEXT + _reference_text(scan_id="not-a-scan"), "scan id", id="scan-id"),
        pytest.param(
            THRESHOLDS_TEXT + _reference_text() + _reference_text(page_url="https://exb.test/"),
            "twice",
            id="same-scan-twice",
        ),
        pytest.param(
            'unbranded_capture_ids = ["0123456789abcdef", "0123456789abcdef"]\n'
            + THRESHOLDS_TEXT
            + _reference_text(),
            "twice",
            id="same-capture-twice",
        ),
        pytest.param(
            'unbranded_capture_ids = ["00112233aabbccdd"]\n'
            + THRESHOLDS_TEXT
            + _reference_text()
            + _default_page_text(),
            "twice",
            id="capture-in-both-lists",
        ),
        pytest.param(
            THRESHOLDS_TEXT + _reference_text() + _default_page_text() + _default_page_text(),
            "twice",
            id="same-default-page-twice",
        ),
        pytest.param(
            THRESHOLDS_TEXT + _reference_text() + _default_page_text(kind="for_sale"),
            "no default page kind",
            id="unknown-default-page-kind",
        ),
        pytest.param(
            THRESHOLDS_TEXT + _reference_text() + _default_page_text(kind="shared_sign_in"),
            "not compared by their look",
            id="shared-sign-in",
        ),
        pytest.param(
            THRESHOLDS_TEXT + _reference_text() + _default_page_text(capture_id="not-hex"),
            "invalid",
            id="default-page-capture-id",
        ),
        pytest.param(
            THRESHOLDS_TEXT.replace("min_default_page_similarity = 0.9\n", "") + _reference_text(),
            "min_default_page_similarity",
            id="no-default-page-cut-off",
        ),
        pytest.param(
            'unbranded_capture_ids = ["not-hex"]\n' + THRESHOLDS_TEXT + _reference_text(),
            "invalid",
            id="capture-id",
        ),
        pytest.param(
            THRESHOLDS_TEXT.replace("0.75", "1.5") + _reference_text(), "min_similarity", id="threshold-range"
        ),
        pytest.param(THRESHOLDS_TEXT + _reference_text() + "colour = 'red'\n", "invalid", id="unknown-key"),
        pytest.param("schema_version = [", "not valid TOML", id="not-toml"),
    ],
)
def test_a_list_that_breaks_a_rule_is_refused(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(ConfigurationError, match=message):
        _load(tmp_path, text)


def test_a_missing_list_is_a_configuration_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="cannot read"):
        BrandReferenceList.load(tmp_path / "missing.toml", BRANDS)
