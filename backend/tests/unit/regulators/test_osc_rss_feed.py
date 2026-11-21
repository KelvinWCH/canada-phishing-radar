import time
from datetime import date
from xml.sax.saxutils import escape

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.regulators.models.regulator_warning import (
    MAX_TITLE_LENGTH,
    RegulatorWarning,
    RegulatorWarningKind,
)
from phishing_radar.regulators.osc_rss_feed import (
    OSC_INVESTOR_ALERTS_FEED_URL,
    OSC_INVESTOR_WARNINGS_FEED_URL,
    REGULATOR_DOMAIN_NAMES,
    OscRssFeed,
)
from tests.examples.recorded_fixtures import read_fixture
from tests.fakes.fake_http_client import FakeHttpClient

FEED_URL_TEXT = "https://feeds.example.com/InvestorWarnings"
TEST_REGULATOR_DOMAIN_NAMES = frozenset({DomainName("osc.test")})
PAGE = "https://www.osc.test/en/investors/investor-warnings-and-alerts"

_XML_TEXT = st.text(
    alphabet=st.characters(blacklist_categories=("Cs", "Cc"), blacklist_characters="￾￿"), max_size=200
)


def _feed(body: bytes, kind: RegulatorWarningKind = RegulatorWarningKind.INVESTOR_WARNING) -> OscRssFeed:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, body, content_type="application/rss+xml")
    return OscRssFeed(
        http_client=http_client,
        kind=kind,
        feed_url=Url.parse(FEED_URL_TEXT),
        regulator_domain_names=TEST_REGULATOR_DOMAIN_NAMES,
    )


def _rss(*items: str) -> bytes:
    channel = f"<channel><title>t</title>{''.join(items)}</channel>"
    return f'<?xml version="1.0"?><rss version="2.0">{channel}</rss>'.encode()


def _item(title: str, description: str = "", link: str = f"{PAGE}/firm") -> str:
    return (
        f"<item><title>{escape(title)}</title><link>{link}</link>"
        f"<description>{escape(description)}</description>"
        "<pubDate>Tue, 08 Dec 2026 15:30:00 -0500</pubDate></item>"
    )


def _domain_names(*names: str) -> frozenset[DomainName]:
    return frozenset(DomainName(name) for name in names)


def test_default_feed_urls_follow_the_kind() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(str(OSC_INVESTOR_ALERTS_FEED_URL), _rss())
    http_client.add_response(str(OSC_INVESTOR_WARNINGS_FEED_URL), _rss())

    alerts = OscRssFeed(http_client=http_client, kind=RegulatorWarningKind.INVESTOR_ALERT)
    warnings = OscRssFeed(http_client=http_client, kind=RegulatorWarningKind.INVESTOR_WARNING)

    assert alerts.fetch_regulator_warnings() == warnings.fetch_regulator_warnings() == []
    assert http_client.requested_urls == [
        "https://feeds.feedburner.com/rss_osc_investor_alerts_en",
        "https://feeds.feedburner.com/InvestorWarnings",
    ]
    assert alerts.kind is RegulatorWarningKind.INVESTOR_ALERT
    assert DomainName("osc.ca") in REGULATOR_DOMAIN_NAMES


def test_fetch_parses_the_recorded_feed() -> None:
    warnings = _feed(read_fixture("osc_investor_warnings.rss")).fetch_regulator_warnings()

    assert warnings == [
        RegulatorWarning(
            regulator="OSC",
            kind=RegulatorWarningKind.INVESTOR_WARNING,
            title="Maple Crest Capital Ltd.",
            published_on=date(2026, 12, 8),
            url=Url.parse(f"{PAGE}/maple-crest-capital-ltd"),
            named_domain_names=_domain_names("www.maplecrest-capital.test", "maplecrest-invest.test"),
        ),
        RegulatorWarning(
            regulator="OSC",
            kind=RegulatorWarningKind.INVESTOR_WARNING,
            title="Northern Yield Partners (also operating as NYP Global)",
            published_on=date(2026, 12, 8),
            url=Url.parse(f"{PAGE}/northern-yield-partners"),
            named_domain_names=_domain_names(
                "northern-yield.test", "northern-yield-help.test", "nyp-global.test"
            ),
        ),
        RegulatorWarning(
            regulator="OSC",
            kind=RegulatorWarningKind.INVESTOR_WARNING,
            title="Smith & Jones Wealth Management",
            published_on=date(2026, 12, 4),
            url=Url.parse(f"{PAGE}/smith-jones-wealth"),
        ),
        RegulatorWarning(
            regulator="OSC",
            kind=RegulatorWarningKind.INVESTOR_WARNING,
            title="Harbour Ridge FX",
            published_on=date(2026, 12, 3),
            url=Url.parse(f"{PAGE}/harbour-ridge-fx"),
            named_domain_names=_domain_names("harbourridge-fx.test"),
        ),
    ]


def test_kind_is_taken_from_the_feed() -> None:
    feed = _feed(_rss(_item("Alerted Firm")), kind=RegulatorWarningKind.INVESTOR_ALERT)

    (warning,) = feed.fetch_regulator_warnings()

    assert warning.kind is RegulatorWarningKind.INVESTOR_ALERT


def test_long_titles_are_shortened_with_an_ellipsis() -> None:
    (warning,) = _feed(_rss(_item("Firm " * 100))).fetch_regulator_warnings()

    assert len(warning.title) <= MAX_TITLE_LENGTH
    assert warning.title.endswith("…")


def test_html_in_descriptions_is_reduced_to_text() -> None:
    description = '<script>var page = "a";</script><p>Uses <b>bad-firm</b>.test &amp; <i>ok-firm.test</i></p>'

    (warning,) = _feed(_rss(_item("Firm", description))).fetch_regulator_warnings()

    assert warning.named_domain_names == _domain_names("ok-firm.test")


@pytest.mark.parametrize("markup", ["<" * 200_000, "<b " * 100_000 + "<b>ok-firm.test</b>"])
def test_a_description_full_of_unclosed_tags_parses_in_linear_time(markup: str) -> None:
    feed = _feed(_rss(_item("Firm", markup)))
    started_at = time.perf_counter()

    (warning,) = feed.fetch_regulator_warnings()

    assert time.perf_counter() - started_at < 1.0
    assert warning.title == "Firm"


def test_body_that_is_not_xml_is_unavailable() -> None:
    with pytest.raises(SourceUnavailableError, match="well-formed XML"):
        _feed(b"<html><body>Service unavailable").fetch_regulator_warnings()


def test_atom_feed_is_not_accepted_as_rss() -> None:
    with pytest.raises(SourceUnavailableError, match=r"not an RSS 2\.0 feed"):
        _feed(b'<feed xmlns="http://www.w3.org/2005/Atom"><title>t</title></feed>').fetch_regulator_warnings()


def test_entity_expansion_is_refused() -> None:
    body = (
        b'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;">]>'
        b"<rss><channel><item><title>&b;</title></item></channel></rss>"
    )

    with pytest.raises(SourceUnavailableError):
        _feed(body).fetch_regulator_warnings()


def test_external_entities_are_refused() -> None:
    body = (
        b'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY secret SYSTEM "file:///etc/hostname">]>'
        b"<rss><channel><item><title>&secret;</title></item></channel></rss>"
    )

    with pytest.raises(SourceUnavailableError):
        _feed(body).fetch_regulator_warnings()


def test_missing_feed_is_unavailable() -> None:
    http_client = FakeHttpClient()
    http_client.add_response(FEED_URL_TEXT, b"", status_code=404)
    feed = OscRssFeed(
        http_client=http_client, kind=RegulatorWarningKind.INVESTOR_WARNING, feed_url=Url.parse(FEED_URL_TEXT)
    )

    with pytest.raises(SourceUnavailableError):
        feed.fetch_regulator_warnings()


@given(title=_XML_TEXT, description=_XML_TEXT, published=_XML_TEXT)
def test_any_item_text_parses_without_raising(title: str, description: str, published: str) -> None:
    item = (
        f"<item><title>{escape(title)}</title><link>{PAGE}/firm</link>"
        f"<description>{escape(description)}</description><pubDate>{escape(published)}</pubDate></item>"
    )

    warnings = _feed(_rss(item)).fetch_regulator_warnings()

    assert len(warnings) <= 1
    for warning in warnings:
        assert 0 < len(warning.title) <= MAX_TITLE_LENGTH
        assert not any(name.is_within(DomainName("osc.test")) for name in warning.named_domain_names)
