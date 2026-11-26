from collections.abc import Iterable
from pathlib import Path
from typing import override

from phishing_radar.brands.models.brand import Brand
from phishing_radar.certificates.interfaces.live_activity_publisher import LiveActivityPublisher
from phishing_radar.certificates.models.live_activity import LiveActivity
from phishing_radar.site.live_activity_file_builder import LiveActivityFileBuilder
from phishing_radar.site.site_file_writer import LIVE_ACTIVITY_FILE_NAME, write_atomically


class JsonLiveActivityPublisher(LiveActivityPublisher):
    """Replaces ``live.json`` in its folder whole each time, so the site never reads half a file."""

    def __init__(self, *, live_activity_folder: Path, brands: Iterable[Brand]) -> None:
        self._path = live_activity_folder / LIVE_ACTIVITY_FILE_NAME
        self._file_builder = LiveActivityFileBuilder(brands)

    @override
    def publish(self, activity: LiveActivity) -> None:
        live_activity_file = self._file_builder.build(activity)
        write_atomically(self._path, live_activity_file.model_dump_json().encode("utf-8"))
