from datetime import datetime
from ipaddress import ip_address
from pathlib import Path
from typing import Final, Literal, override

from pydantic import BaseModel, ConfigDict, ValidationError

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.vpn.interfaces.preflight_report_store import PreflightReportStore
from phishing_radar.vpn.models.preflight_report import PreflightCheck, PreflightReport

REPORT_SCHEMA_VERSION: Final = 1


class _CheckRecord(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    name: str
    passed: bool
    detail: str | None


class _ReportRecord(BaseModel):
    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    schema_version: Literal[1]
    checked_at: datetime
    exit_ip: str | None
    exit_city: str | None
    exit_country: str | None
    checks: list[_CheckRecord]


class JsonPreflightReportFile(PreflightReportStore):
    """Saves the report atomically and reads it back; the host's deploy checks write the same format."""

    def __init__(self, path: Path) -> None:
        self._path = path

    @override
    def save(self, report: PreflightReport) -> None:
        record = _ReportRecord(
            schema_version=REPORT_SCHEMA_VERSION,
            checked_at=report.checked_at,
            exit_ip=str(report.exit_ip) if report.exit_ip else None,
            exit_city=report.exit_city,
            exit_country=report.exit_country,
            checks=[
                _CheckRecord(name=check.name, passed=check.passed, detail=check.detail)
                for check in report.checks
            ],
        )
        self._path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = self._path.with_name(f".{self._path.name}.tmp")
        temporary_path.write_text(record.model_dump_json(indent=2) + "\n", encoding="utf-8")
        temporary_path.replace(self._path)

    @override
    def find_latest(self) -> PreflightReport | None:
        try:
            text = self._path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return None
        try:
            record = _ReportRecord.model_validate_json(text)
            return PreflightReport(
                checked_at=record.checked_at,
                checks=tuple(
                    PreflightCheck(name=check.name, passed=check.passed, detail=check.detail)
                    for check in record.checks
                ),
                exit_city=record.exit_city,
                exit_country=record.exit_country,
                exit_ip=ip_address(record.exit_ip) if record.exit_ip else None,
            )
        except (ValidationError, ValueError) as error:
            raise InvalidValueError(f"{self._path.name} is not a valid preflight report") from error
