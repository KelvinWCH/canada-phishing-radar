import math
from collections.abc import Iterable
from datetime import datetime
from typing import Final, Literal

from phishing_radar.common.models.job_run import JobRun
from phishing_radar.device.models.device_memory import DeviceMemory
from phishing_radar.site import contract
from phishing_radar.site.certificate_stream_statistics import CertificateStreamStatistics
from phishing_radar.site.defanged_free_text import defang_optional_free_text
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.vpn.models.preflight_report import PreflightReport

type VpnState = Literal["up", "down", "unknown"]

SANDBOX_TESTS_FAILING_REASON: Final = "tests failing"
SANDBOX_NOT_SET_UP_REASON: Final = "not set up"
DURATION_DECIMALS: Final = 2
BANDWIDTH_DECIMALS: Final = 2


class PipelineHealthFileBuilder:
    """Reports how the pipeline is doing at the snapshot's time."""

    def __init__(self, stream: CertificateStreamStatistics) -> None:
        self._stream = stream

    def build(self, snapshot: SiteSnapshot) -> contract.PipelineHealthFile:
        return contract.PipelineHealthFile(
            generated_at=snapshot.generated_at,
            is_public_copy=False,
            jobs=_job_statuses(snapshot.job_runs),
            vpn=_vpn_status(snapshot.vpn_preflight),
            sandbox=_sandbox_status(snapshot.sandbox_preflight, snapshot.sandbox_capture_count_24h),
            certificate_stream=contract.CertificateStreamStatus(
                connected=self._stream.is_connected(),
                certificates_per_minute=self._stream.find_certificates_per_minute(),
                bandwidth_mbps=_bandwidth(snapshot.stream_bandwidth_mbps),
                last_certificate_at=self._stream.find_last_certificate_at(),
            ),
            storage=contract.StorageStatus(
                data_bytes=max(0, snapshot.data_bytes), disk_free_bytes=max(0, snapshot.disk_free_bytes)
            ),
            device=_device_status(snapshot.device_memory, snapshot.device_name),
        )


def _device_status(memory: DeviceMemory | None, name: str | None) -> contract.DeviceStatus | None:
    if memory is None:
        return None
    return contract.DeviceStatus(
        name=name, memory_total_bytes=memory.total_bytes, memory_used_bytes=memory.used_bytes
    )


def _job_statuses(job_runs: Iterable[JobRun]) -> list[contract.JobStatus]:
    latest_run_by_name: dict[str, JobRun] = {}
    for run in job_runs:
        current = latest_run_by_name.get(run.job_name)
        if current is None or _run_order(run) > _run_order(current):
            latest_run_by_name[run.job_name] = run
    return [_job_status(latest_run_by_name[name]) for name in sorted(latest_run_by_name)]


def _run_order(run: JobRun) -> tuple[datetime, datetime]:
    return run.started_at, run.finished_at or run.started_at


def _job_status(run: JobRun) -> contract.JobStatus:
    duration_seconds = run.duration_seconds
    return contract.JobStatus(
        name=run.job_name,
        state=run.state,
        last_started_at=run.started_at,
        last_finished_at=run.finished_at,
        duration_seconds=None if duration_seconds is None else round(duration_seconds, DURATION_DECIMALS),
        items=run.item_count,
        message=defang_optional_free_text(run.message),
    )


def _vpn_status(report: PreflightReport | None) -> contract.VpnStatus:
    if report is None:
        return contract.VpnStatus(
            status="unknown",
            exit_city=None,
            exit_country=None,
            checked_at=None,
            preflight=_preflight_result(None),
        )
    status: VpnState = "up" if report.passed else "down"
    return contract.VpnStatus(
        status=status,
        exit_city=report.exit_city if report.passed else None,
        exit_country=report.exit_country if report.passed else None,
        checked_at=report.checked_at,
        preflight=_preflight_result(report),
    )


def _sandbox_status(report: PreflightReport | None, capture_count_24h: int) -> contract.SandboxStatus:
    is_enabled = report is not None and report.passed
    reason: str | None = None
    if report is None:
        reason = SANDBOX_NOT_SET_UP_REASON
    elif not report.passed:
        reason = SANDBOX_TESTS_FAILING_REASON
    return contract.SandboxStatus(
        enabled=is_enabled,
        reason=reason,
        captures_24h=max(0, capture_count_24h),
        preflight=_preflight_result(report),
    )


def _preflight_result(report: PreflightReport | None) -> contract.PreflightResult:
    if report is None:
        return contract.PreflightResult(passed=False, checked_at=None, checks=[])
    return contract.PreflightResult(
        passed=report.passed,
        checked_at=report.checked_at,
        checks=[
            contract.PreflightCheck(
                name=check.name, passed=check.passed, detail=defang_optional_free_text(check.detail)
            )
            for check in report.checks
        ],
    )


def _bandwidth(bandwidth_mbps: float | None) -> float | None:
    if bandwidth_mbps is None or not math.isfinite(bandwidth_mbps) or bandwidth_mbps < 0:
        return None
    return round(bandwidth_mbps, BANDWIDTH_DECIMALS)
