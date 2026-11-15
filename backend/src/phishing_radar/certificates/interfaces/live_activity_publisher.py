from abc import ABC, abstractmethod

from phishing_radar.certificates.models.live_activity import LiveActivity


class LiveActivityPublisher(ABC):
    """Publishes the latest live activity in place of the one before."""

    @abstractmethod
    def publish(self, activity: LiveActivity) -> None: ...
