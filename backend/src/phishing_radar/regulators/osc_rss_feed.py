import email.utils
import html
import logging
import re
from datetime import UTC, date
from typing import Final, override
from xml.etree.ElementTree import Element

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError, SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.feed_downloader import FeedDownloader
from phishing_radar.http.interfaces.http_client import HttpClient
from phishing_radar.regulators.domain_name_finder import DomainNameFinder
from phishing_radar.regulators.interfaces.regulator_warning_feed import RegulatorWarningFeed
from phishing_radar.regulators.models.regulator_warning import (
    MAX_TITLE_LENGTH,
    RegulatorWarning,
    RegulatorWarningKind,
)

REGULATOR_NAME: Final = "OSC"
OSC_INVESTOR_WARNINGS_FEED_URL: Final = Url.parse("https://feeds.feedburner.com/InvestorWarnings")
OSC_INVESTOR_ALERTS_FEED_URL: Final = Url.parse("https://feeds.feedburner.com/rss_osc_investor_alerts_en")
OSC_RSS_MAX_BYTES: Final = 4 * 1024 * 1024
REGULATOR_DOMAIN_NAMES: Final = frozenset(
    DomainName(name)
    for name in (
        "osc.ca",
        "osc.gov.on.ca",
        "getsmarteraboutmoney.ca",
        "securities-administrators.ca",
        "aretheyregistered.ca",
    )
)
FEED_HOST_DOMAIN_NAMES: Final = frozenset(
    DomainName(name) for name in ("feedburner.com", "feedproxy.google.com")
)
_FEEDBURNER_NAMESPACE: Final = "http://rssnamespace.org/feedburner/ext/1.0"
_ORIGINAL_LINK_TAG: Final = f"{{{_FEEDBURNER_NAMESPACE}}}origLink"
_HTML_TAG_PATTERN: Final = re.compile(r"<[^<>]*>")
_WHITESPACE_PATTERN: Final = re.compile(r"\s+")
_ELLIPSIS: Final = "…"
_LOGGER: Final = logging.getLogger(__name__)


class OscRssFeed(RegulatorWarningFeed):
    """Reads one of the OSC's RSS feeds into regulator warnings of one kind."""

    def __init__(
        self,
        *,
        http_client: HttpClient,
        kind: RegulatorWarningKind,
        feed_url: Url | None = None,
        regulator_domain_names: frozenset[DomainName] = REGULATOR_DOMAIN_NAMES,
        max_bytes: int = OSC_RSS_MAX_BYTES,
    ) -> None:
        url = feed_url if feed_url is not None else _default_feed_url(kind)
        self._downloader = FeedDownloader(http_client=http_client, feed_url=url, max_bytes=max_bytes)
        self._kind = kind
        self._regulator_domain_names = regulator_domain_names
        ignored_domain_names = regulator_domain_names | FEED_HOST_DOMAIN_NAMES
        if url.domain_name is not None:
            ignored_domain_names |= {url.domain_name}
        self._finder = DomainNameFinder(ignored_domain_names)

    @property
    def kind(self) -> RegulatorWarningKind:
        return self._kind

    @override
    def fetch_regulator_warnings(self) -> list[RegulatorWarning]:
        channel = self._parse_channel(self._downloader.download())
        warning_by_url: dict[Url, RegulatorWarning] = {}
        skipped_item_count = 0
        for item in channel.iterfind("item"):
            warning = self._parse_item(item)
            if warning is None:
                skipped_item_count += 1
            else:
                warning_by_url.setdefault(warning.url, warning)
        if skipped_item_count:
            _LOGGER.warning(
                "Skipped %d unusable items in %s", skipped_item_count, self._downloader.feed_url.defanged()
            )
        return list(warning_by_url.values())

    def _parse_channel(self, body: bytes) -> Element:
        feed_text = self._downloader.feed_url.defanged()
        try:
            root = fromstring(body)
        except (ParseError, DefusedXmlException) as error:
            raise SourceUnavailableError(f"{feed_text} is not safe, well-formed XML") from error
        channel = root.find("channel")
        if root.tag != "rss" or channel is None:
            raise SourceUnavailableError(f"{feed_text} is not an RSS 2.0 feed")
        return channel

    def _parse_item(self, item: Element) -> RegulatorWarning | None:
        title = _plain_text(_child_text(item, "title"))
        url = self._find_item_url(item)
        published_on = _parse_publication_date(_child_text(item, "pubDate"))
        if not title or url is None or published_on is None:
            return None
        description = _plain_text(_child_text(item, "description"))
        try:
            return RegulatorWarning(
                regulator=REGULATOR_NAME,
                kind=self._kind,
                title=_shortened(title),
                published_on=published_on,
                url=url,
                named_domain_names=self._finder.find_domain_names(f"{title}\n{description}"),
            )
        except InvalidValueError:
            return None

    def _find_item_url(self, item: Element) -> Url | None:
        guid = item.find("guid")
        guid_text = ""
        if guid is not None and guid.get("isPermaLink", "true").strip().lower() != "false":
            guid_text = _element_text(guid)
        for link_text in (_child_text(item, _ORIGINAL_LINK_TAG), _child_text(item, "link"), guid_text):
            url = self._regulator_url(link_text)
            if url is not None:
                return url
        return None

    def _regulator_url(self, link_text: str) -> Url | None:
        if not link_text:
            return None
        try:
            url = Url.parse(link_text)
        except InvalidValueError:
            return None
        domain_name = url.domain_name
        if domain_name is None or not any(
            domain_name.is_within(name) for name in self._regulator_domain_names
        ):
            return None
        return url


def _default_feed_url(kind: RegulatorWarningKind) -> Url:
    if kind is RegulatorWarningKind.INVESTOR_WARNING:
        return OSC_INVESTOR_WARNINGS_FEED_URL
    return OSC_INVESTOR_ALERTS_FEED_URL


def _child_text(element: Element, tag: str) -> str:
    child = element.find(tag)
    return _element_text(child) if child is not None else ""


def _element_text(element: Element) -> str:
    return "".join(element.itertext()).strip()


def _plain_text(markup: str) -> str:
    without_tags = _HTML_TAG_PATTERN.sub(" ", markup)
    return _WHITESPACE_PATTERN.sub(" ", html.unescape(without_tags)).strip()


def _parse_publication_date(text: str) -> date | None:
    if not text:
        return None
    try:
        moment = email.utils.parsedate_to_datetime(text)
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=UTC)
        return moment.astimezone(UTC).date()
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


def _shortened(title: str) -> str:
    if len(title) <= MAX_TITLE_LENGTH:
        return title
    return title[: MAX_TITLE_LENGTH - len(_ELLIPSIS)].rstrip() + _ELLIPSIS
