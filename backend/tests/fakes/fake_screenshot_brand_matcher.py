from collections.abc import Sequence
from typing import Final, override

from phishing_radar.brand_matching.interfaces.screenshot_brand_matcher import ScreenshotBrandMatcher
from phishing_radar.brand_matching.models.resemblance_map import ResemblanceMap
from phishing_radar.brand_matching.models.visual_closeness import VisualCloseness
from phishing_radar.common.models.errors import ConfigurationError
from tests.fakes.visual_closeness_examples import closeness_at

UNMATCHED_SIMILARITY: Final = 0.45
FAKE_MAP_DROPS: Final = (0.06, -0.01)


class FakeScreenshotBrandMatcher(ScreenshotBrandMatcher):
    """Compares each screenshot by ``closeness_by_screenshot`` and records every call."""

    def __init__(self, matcher_version: str | None = "clip-b32-000000000001") -> None:
        self.matcher_version = matcher_version
        self.closeness_by_screenshot: dict[bytes, VisualCloseness] = {}
        self.compare_calls: list[list[bytes]] = []
        self.mapped_screenshots: list[bytes] = []

    @property
    @override
    def version(self) -> str | None:
        return self.matcher_version

    @override
    def compare_screenshots(self, screenshots: Sequence[bytes]) -> list[VisualCloseness]:
        self._require_model()
        self.compare_calls.append(list(screenshots))
        return [
            self.closeness_by_screenshot.get(screenshot, closeness_at(UNMATCHED_SIMILARITY))
            for screenshot in screenshots
        ]

    @override
    def map_resemblance(self, screenshot: bytes, closeness: VisualCloseness) -> ResemblanceMap:
        self._require_model()
        self.mapped_screenshots.append(screenshot)
        closest = closeness.closest
        return ResemblanceMap(
            brand_id=closest.brand_id,
            reference_source=closest.reference_source,
            column_count=2,
            row_count=1,
            similarity_drops=FAKE_MAP_DROPS,
        )

    def _require_model(self) -> None:
        if self.matcher_version is None:
            raise ConfigurationError("brand matching is off")
