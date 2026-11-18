from collections.abc import Sequence
from typing import override

from phishing_radar.regulators.interfaces.regulator_warning_feed import RegulatorWarningFeed
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning


class FakeRegulatorWarningFeed(RegulatorWarningFeed):
    """Returns ``warnings`` or raises ``error``."""

    def __init__(self, warnings: Sequence[RegulatorWarning] = (), *, error: Exception | None = None) -> None:
        self.warnings = list(warnings)
        self.error = error

    @override
    def fetch_regulator_warnings(self) -> list[RegulatorWarning]:
        if self.error is not None:
            raise self.error
        return list(self.warnings)
