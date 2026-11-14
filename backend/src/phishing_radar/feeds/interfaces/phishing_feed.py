from abc import ABC, abstractmethod

from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.feeds.models.reported_url import FeedSnapshot


class PhishingFeed(ABC):
    """A public feed of reported phishing URLs, such as Phishunt or OpenPhish."""

    @property
    @abstractmethod
    def source(self) -> SightingSource: ...

    @abstractmethod
    def fetch_reported_urls(self) -> FeedSnapshot: ...
