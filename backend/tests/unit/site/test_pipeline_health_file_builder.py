from dataclasses import replace
from datetime import timedelta

import pytest

from phishing_radar.common.models.job_run import JobRun, JobState
from phishing_radar.device.models.device_memory import DeviceMemory
from phishing_radar.site import contract
from phishing_radar.site.certificate_stream_statistics import CertificateStreamStatistics
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.site.pipeline_health_file_builder import PipelineHealthFileBuilder
from phishing_radar.vpn.models.preflight_report import PreflightCheck, PreflightReport
from tests.examples.site_snapshot_examples import NOW, SANDBOX_REPORT, VPN_REPORT, build_site_snapshot

PASSING_REPORT = PreflightReport(
    checked_at=NOW - timedelta(minutes=1),
    checks=(PreflightCheck(name="LAN blocked", passed=True, detail="5 addresses blocked"),),
)
FAILING_REPORT = PreflightReport(
    checked_at=NOW - timedelta(minutes=1),
    checks=(
        PreflightCheck(name="Kill switch", passed=False, detail="traffic left with the tunnel down: DNS"),
    ),
    exit_city="Montreal",
    exit_country="Canada",
)
EMPTY_REPORT = PreflightReport(checked_at=NOW, checks=())


def build_health(snapshot: SiteSnapshot) -> contract.PipelineHealthFile:
    stream = CertificateStreamStatistics(
        stream_minutes=snapshot.stream_minutes, certificates=snapshot.certificates, generated_at=NOW
    )
    return PipelineHealthFileBuilder(stream).build(snapshot)


@pytest.mark.parametrize(
    ("vpn_preflight", "expected_status"),
    [(VPN_REPORT, "up"), (FAILING_REPORT, "down"), (EMPTY_REPORT, "down"), (None, "unknown")],
)
def test_vpn_status_follows_its_preflight(
    vpn_preflight: PreflightReport | None, expected_status: str
) -> None:
    vpn = build_health(replace(build_site_snapshot(), vpn_preflight=vpn_preflight)).vpn

    assert vpn.status == expected_status
    if vpn_preflight is None:
        assert (vpn.exit_city, vpn.checked_at, vpn.preflight.checks) == (None, None, [])
    else:
        assert vpn.checked_at == vpn_preflight.checked_at
        assert len(vpn.preflight.checks) == len(vpn_preflight.checks)


def test_the_vpn_exit_place_is_shown_only_after_a_passing_preflight() -> None:
    up = build_health(replace(build_site_snapshot(), vpn_preflight=VPN_REPORT)).vpn
    down = build_health(replace(build_site_snapshot(), vpn_preflight=FAILING_REPORT)).vpn

    assert up.exit_city is not None
    assert (up.exit_city, up.exit_country) == (VPN_REPORT.exit_city, VPN_REPORT.exit_country)
    assert (down.exit_city, down.exit_country) == (None, None)


@pytest.mark.parametrize(
    ("sandbox_preflight", "is_enabled", "reason"),
    [(PASSING_REPORT, True, None), (SANDBOX_REPORT, False, "tests failing"), (None, False, "not set up")],
)
def test_the_sandbox_is_enabled_only_when_its_preflight_passed(
    sandbox_preflight: PreflightReport | None, is_enabled: bool, reason: str | None
) -> None:
    sandbox = build_health(replace(build_site_snapshot(), sandbox_preflight=sandbox_preflight)).sandbox

    assert (sandbox.enabled, sandbox.reason) == (is_enabled, reason)


def test_each_job_shows_its_latest_run() -> None:
    later_run = JobRun(
        job_name="score-candidates",
        state=JobState.OK,
        started_at=NOW - timedelta(minutes=1),
        finished_at=NOW,
        item_count=7,
        message=None,
    )

    jobs = build_health(
        replace(build_site_snapshot(), job_runs=(later_run, *build_site_snapshot().job_runs))
    ).jobs

    assert [(job.name, job.state, job.items) for job in jobs] == [
        ("collect-feeds", JobState.FAILED, 0),
        ("score-candidates", JobState.OK, 7),
    ]


@pytest.mark.parametrize("bandwidth_mbps", [None, float("nan"), float("inf"), -1.0])
def test_a_missing_or_impossible_bandwidth_is_shown_as_unknown(bandwidth_mbps: float | None) -> None:
    health = build_health(replace(build_site_snapshot(), stream_bandwidth_mbps=bandwidth_mbps))

    assert health.certificate_stream.bandwidth_mbps is None


def test_the_machine_shows_its_name_and_the_memory_in_use() -> None:
    memory = DeviceMemory(total_bytes=8_000_000_000, available_bytes=2_500_000_000)

    health = build_health(replace(build_site_snapshot(), device_memory=memory, device_name="Example board"))

    assert health.device == contract.DeviceStatus(
        name="Example board", memory_total_bytes=8_000_000_000, memory_used_bytes=5_500_000_000
    )


def test_the_machine_is_left_out_while_its_memory_cannot_be_read() -> None:
    health = build_health(replace(build_site_snapshot(), device_memory=None, device_name="Example board"))

    assert health.device is None


def test_storage_never_goes_below_zero() -> None:
    health = build_health(
        replace(build_site_snapshot(), data_bytes=-5, disk_free_bytes=-1, sandbox_capture_count_24h=-2)
    )

    assert health.storage == contract.StorageStatus(data_bytes=0, disk_free_bytes=0)
    assert health.sandbox.captures_24h == 0
