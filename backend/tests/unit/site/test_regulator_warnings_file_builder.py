from datetime import UTC, date, datetime
from typing import Final

import pytest

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning, RegulatorWarningKind
from phishing_radar.site.regulator_warning_links import RegulatorWarningLinks
from phishing_radar.site.regulator_warnings_file_builder import RegulatorWarningsFileBuilder

GENERATED_AT: Final = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
NAMED_DOMAIN_NAME: Final = DomainName("polarpay-invest.test")


def build_link(url_text: str) -> str | None:
    warning = RegulatorWarning(
        regulator="OSC",
        kind=RegulatorWarningKind.INVESTOR_WARNING,
        title="Polar Pay Invest",
        published_on=date(2026, 12, 8),
        url=Url.parse(url_text),
        named_domain_names=frozenset({NAMED_DOMAIN_NAME}),
    )
    links = RegulatorWarningLinks([warning], candidates=[])
    (record,) = RegulatorWarningsFileBuilder(GENERATED_AT).build(links).warnings
    return record.url


def test_the_regulator_s_own_https_page_stays_a_link() -> None:
    url_text = "https://www.regulator.example/en/investors/warnings/polar-pay-invest"

    assert build_link(url_text) == url_text


@pytest.mark.parametrize(
    "url_text",
    [
        "http://www.regulator.example/en/investors/warnings/polar-pay-invest",
        "https://polarpay-invest.test/offer",
        "https://login.polarpay-invest.test/",
        "https://192.0.2.7/warnings",
    ],
    ids=["plain http", "a site the warning names", "a subdomain of one", "a bare IP address"],
)
def test_any_other_page_gets_no_link(url_text: str) -> None:
    assert build_link(url_text) is None
