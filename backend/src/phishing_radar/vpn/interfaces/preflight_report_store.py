from abc import ABC, abstractmethod

from phishing_radar.vpn.models.preflight_report import PreflightReport


class PreflightReportStore(ABC):
    """Saves a preflight report and finds the latest one."""

    @abstractmethod
    def save(self, report: PreflightReport) -> None: ...

    @abstractmethod
    def find_latest(self) -> PreflightReport | None: ...
