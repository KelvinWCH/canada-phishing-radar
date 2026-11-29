from datetime import UTC, datetime
from ipaddress import IPv4Address
from pathlib import Path

import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.storage.json_preflight_report_file import JsonPreflightReportFile
from phishing_radar.vpn.models.preflight_report import PreflightCheck, PreflightReport

REPORT = PreflightReport(
    checked_at=datetime(2026, 12, 9, 6, 0, tzinfo=UTC),
    checks=(
        PreflightCheck(name="Tunnel up", passed=True, detail="wg0 is up"),
        PreflightCheck(name="Kill switch", passed=False, detail="traffic left with the tunnel down: DNS"),
    ),
    exit_city="Montreal",
    exit_country="Canada",
    exit_ip=IPv4Address("198.51.100.7"),
)
HOST_SCRIPT_REPORT = """{
  "schema_version": 1,
  "checked_at": "2026-12-09T06:05:00.123456Z",
  "exit_ip": null,
  "exit_city": null,
  "exit_country": null,
  "checks": [{"name": "hardening: phishing-radar-vpn-1", "passed": true, "detail": "ok"}]
}
"""


def test_a_saved_report_reads_back_unchanged(tmp_path: Path) -> None:
    store = JsonPreflightReportFile(tmp_path / "preflight" / "vpn.json")

    store.save(REPORT)

    assert store.find_latest() == REPORT
    assert sorted(path.name for path in (tmp_path / "preflight").iterdir()) == ["vpn.json"]


def test_a_missing_report_means_the_suite_never_ran(tmp_path: Path) -> None:
    assert JsonPreflightReportFile(tmp_path / "vpn.json").find_latest() is None


def test_the_host_scripts_format_is_read(tmp_path: Path) -> None:
    path = tmp_path / "host.json"
    path.write_text(HOST_SCRIPT_REPORT, encoding="utf-8")

    report = JsonPreflightReportFile(path).find_latest()

    assert report is not None
    assert report.passed
    assert report.checked_at == datetime(2026, 12, 9, 6, 5, 0, 123456, tzinfo=UTC)


@pytest.mark.parametrize(
    "text", ["not json", '{"schema_version": 2}', HOST_SCRIPT_REPORT.replace("}]", ', "x": 1}]')]
)
def test_a_damaged_report_raises_instead_of_passing(tmp_path: Path, text: str) -> None:
    path = tmp_path / "vpn.json"
    path.write_text(text, encoding="utf-8")

    with pytest.raises(InvalidValueError):
        JsonPreflightReportFile(path).find_latest()
