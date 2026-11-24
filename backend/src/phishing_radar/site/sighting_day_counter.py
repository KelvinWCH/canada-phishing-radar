from collections import Counter, defaultdict
from collections.abc import Iterable
from datetime import date

from phishing_radar.candidates.models.sighting import Sighting
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.site import contract
from phishing_radar.site.publishing_window import PublishingWindow


class SightingDayCounter:
    """How often each domain name was seen on each UTC day of the window; older sightings are left out."""

    def __init__(self, sightings: Iterable[Sighting], window: PublishingWindow) -> None:
        self._count_by_date_by_domain_name: defaultdict[DomainName, Counter[date]] = defaultdict(Counter)
        for sighting in sightings:
            day = sighting.seen_at.date()
            if window.includes(day):
                self._count_by_date_by_domain_name[sighting.domain_name][day] += 1

    def count_by_day(self, domain_name: DomainName) -> list[contract.DayCount]:
        count_by_date = self._count_by_date_by_domain_name.get(domain_name, Counter())
        return [contract.DayCount(date=day, count=count_by_date[day]) for day in sorted(count_by_date)]
