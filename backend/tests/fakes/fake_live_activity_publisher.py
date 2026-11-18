from typing import override

from phishing_radar.certificates.interfaces.live_activity_publisher import LiveActivityPublisher
from phishing_radar.certificates.models.live_activity import LiveActivity


class FakeLiveActivityPublisher(LiveActivityPublisher):
    """Keeps each published activity in ``activities``; the first ``failing_publish_count`` publishes fail."""

    def __init__(self, *, failing_publish_count: int = 0) -> None:
        self.activities: list[LiveActivity] = []
        self.publish_count = 0
        self._failing_publish_count = failing_publish_count

    @override
    def publish(self, activity: LiveActivity) -> None:
        self.publish_count += 1
        if self.publish_count <= self._failing_publish_count:
            raise OSError("No space left on device")
        self.activities.append(activity)
