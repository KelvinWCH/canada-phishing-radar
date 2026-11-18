from typing import override

from phishing_radar.vpn.interfaces.preflight_report_store import PreflightReportStore
from phishing_radar.vpn.models.preflight_report import PreflightReport


class InMemoryPreflightReportStore(PreflightReportStore):
    """Keeps the latest report, starting with the one given (or none)."""

    def __init__(self, report: PreflightReport | None = None) -> None:
        self._report = report

    @override
    def save(self, report: PreflightReport) -> None:
        self._report = report

    @override
    def find_latest(self) -> PreflightReport | None:
        return self._report
