from collections import defaultdict
from collections.abc import Iterable
from datetime import date, datetime

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.feeds.models.reported_url import ReportedUrl


class ReportedUrlIndex:
    """Counts distinct URLs: a URL listed by several feeds, or on several fetches, counts once."""

    def __init__(self, reported_urls: Iterable[ReportedUrl]) -> None:
        self._latest_seen_at_by_url: dict[Url, datetime] = {}
        self._urls_by_date: defaultdict[date, set[Url]] = defaultdict(set)
        self._urls_by_domain_name: defaultdict[DomainName, set[Url]] = defaultdict(set)
        for reported_url in reported_urls:
            self._add(reported_url)

    def count_for(self, domain_name: DomainName) -> int:
        return len(self._urls_by_domain_name.get(domain_name, frozenset()))

    def find_newest_for(self, domain_name: DomainName, limit: int) -> list[Url]:
        urls = self._urls_by_domain_name.get(domain_name)
        if not urls:
            return []
        ranked = sorted(urls, key=lambda url: (-self._latest_seen_at_by_url[url].timestamp(), str(url)))
        return ranked[:limit]

    def count_on(self, day: date) -> int:
        return len(self._urls_by_date.get(day, frozenset()))

    def count_since(self, moment: datetime) -> int:
        return sum(1 for seen_at in self._latest_seen_at_by_url.values() if seen_at >= moment)

    def _add(self, reported_url: ReportedUrl) -> None:
        url = reported_url.url
        latest_seen_at = self._latest_seen_at_by_url.get(url)
        if latest_seen_at is None or reported_url.seen_at > latest_seen_at:
            self._latest_seen_at_by_url[url] = reported_url.seen_at
        self._urls_by_date[reported_url.seen_at.date()].add(url)
        if url.domain_name is not None:
            self._urls_by_domain_name[url.domain_name].add(url)
