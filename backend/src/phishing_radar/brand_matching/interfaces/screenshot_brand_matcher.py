from abc import ABC, abstractmethod
from collections.abc import Sequence

from phishing_radar.brand_matching.models.resemblance_map import ResemblanceMap
from phishing_radar.brand_matching.models.visual_closeness import VisualCloseness


class ScreenshotBrandMatcher(ABC):
    """Compares page screenshots with reference pages of the brands we protect."""

    @property
    @abstractmethod
    def version(self) -> str | None: ...

    @abstractmethod
    def compare_screenshots(self, screenshots: Sequence[bytes]) -> list[VisualCloseness]: ...

    @abstractmethod
    def map_resemblance(self, screenshot: bytes, closeness: VisualCloseness) -> ResemblanceMap: ...
