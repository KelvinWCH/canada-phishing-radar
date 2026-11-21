from abc import ABC, abstractmethod

from phishing_radar.regulators.models.regulator_warning import RegulatorWarning


class RegulatorWarningFeed(ABC):
    """A securities regulator's RSS feed of investor warnings or alerts."""

    @abstractmethod
    def fetch_regulator_warnings(self) -> list[RegulatorWarning]: ...
