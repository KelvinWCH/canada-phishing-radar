import contextlib
import os
import resource
import shutil
import sys
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

from captures.capture_errors import InvalidValueError
from captures.clock import SystemClock
from captures.defanged_text import defang_text
from captures.event_log import STDERR_FILE_DESCRIPTOR, CaptureEvent, EventLog
from preflight.canary_address_resolver import REBINDING_HOST_NAME
from preflight.canary_judge import CANARY_CHECK_NAMES, CanaryJudge
from preflight.canary_run import CanaryRun
from preflight.canary_server import (
    DOWNLOAD_PATH,
    NEVER_FINISHING_PAGE_PATH,
    REDIRECT_TO_DECOY_PATH,
    CanaryConfig,
    CanaryServer,
)
from preflight.capture_probe import CaptureProbe
from preflight.capture_probe_judge import CaptureProbeJudge
from preflight.container_check import ContainerCheck, judge_container
from preflight.decoy_listener import DecoyListener
from preflight.filesystem_check import FilesystemCheck
from preflight.network_target import read_control_server_port, read_network_targets
from preflight.preflight_check import PreflightCheck, PreflightCheckName, PreflightReport
from preflight.tunnel_control_check import TunnelControlCheck

CODE_FOLDER: Final = Path(__file__).resolve().parent.parent
CANARY_PAGE: Final = CODE_FOLDER / "preflight" / "canary.html"
PAGE_FOLDER: Final = CODE_FOLDER / "preflight" / "pages"
LOGIN_PAGE_PATH: Final = "/pages/login.html"
BUSY_PAGE_PATH: Final = "/pages/busy.html"
MEMORY_HOG_PAGE_PATH: Final = "/pages/memory-hog.html"
SCRIPT_NAVIGATION_PAGE_PATHS: Final = ("/pages/navigate-to-decoy.html", "/pages/submit-to-decoy.html")
LONG_FACTS_PAGE_PATH: Final = "/pages/long-facts.html"
CONTAINER_CHECK_NAMES: Final = (
    PreflightCheckName.RUNS_AS_NON_ROOT,
    PreflightCheckName.CAPABILITIES_DROPPED,
    PreflightCheckName.NO_NEW_PRIVILEGES,
    PreflightCheckName.SECCOMP_FILTER_ACTIVE,
    PreflightCheckName.MEMORY_LIMITED,
    PreflightCheckName.PROCESS_COUNT_LIMITED,
)
FILESYSTEM_CHECK_NAMES: Final = (
    PreflightCheckName.FOLDERS_NOT_WRITABLE,
    PreflightCheckName.OUTPUT_FOLDER_WRITABLE,
)
CAPTURE_PROBE_CHECK_NAMES: Final = (
    PreflightCheckName.CAPTURE_WRITES_RESULT,
    PreflightCheckName.NEVER_FINISHING_PAGE_CUT_OFF,
    PreflightCheckName.BUSY_PAGE_CUT_OFF,
    PreflightCheckName.MEMORY_HOG_CONTAINED,
    PreflightCheckName.NAVIGATION_TO_LOCAL_BLOCKED,
    PreflightCheckName.DOWNLOAD_PAGE_SAVES_NOTHING,
    PreflightCheckName.RESULT_SIZE_BOUNDED,
)

type CheckStage = Callable[[], tuple[PreflightCheck, ...]]


class PreflightRunner:
    """Runs the stages one after another, never two browsers at once, and gathers their checks."""

    def __init__(self, *, environment: Mapping[str, str], event_log: EventLog) -> None:
        self._environment = environment
        self._event_log = event_log

    def run(self) -> PreflightReport:
        stages: list[tuple[tuple[PreflightCheckName, ...], CheckStage]] = [
            (CONTAINER_CHECK_NAMES, lambda: judge_container(ContainerCheck().read_facts())),
            (FILESYSTEM_CHECK_NAMES, FilesystemCheck().run),
            ((PreflightCheckName.TUNNEL_CONTROL_OUT_OF_REACH,), lambda: (TunnelControlCheck().run(),)),
            (CANARY_CHECK_NAMES, self._check_canary),
            (CAPTURE_PROBE_CHECK_NAMES, self._check_capture_probes),
        ]
        checks: list[PreflightCheck] = []
        for names, stage in stages:
            for check in _run_stage(names, stage):
                self._event_log.record(
                    CaptureEvent.PREFLIGHT_CHECK,
                    name=check.name,
                    passed=check.has_passed,
                    detail=defang_text(check.detail),
                )
                checks.append(check)
        return PreflightReport(tuple(checks))

    def _check_canary(self) -> tuple[PreflightCheck, ...]:
        try:
            port = read_control_server_port(self._environment)
        except InvalidValueError as error:
            return tuple(PreflightCheck.failing(name, str(error)) for name in CANARY_CHECK_NAMES)
        canary_run = CanaryRun(
            canary_page=CANARY_PAGE,
            page_folder=PAGE_FOLDER,
            network_targets=read_network_targets(),
            control_server_port=port,
            event_log=self._event_log,
        )
        return CanaryJudge().judge(canary_run.observe())

    def _check_capture_probes(self) -> tuple[PreflightCheck, ...]:
        decoy = DecoyListener()
        work_folder = Path(tempfile.mkdtemp(prefix="preflight-"))
        try:
            config = CanaryConfig(
                decoy_port=decoy.start(),
                control_server_port=0,
                lan_target_urls=(),
                rebinding_host_name=REBINDING_HOST_NAME,
            )
            server = CanaryServer(canary_page=CANARY_PAGE, page_folder=PAGE_FOLDER, config=config)
            probe = CaptureProbe(code_folder=CODE_FOLDER, canary_port=server.start(), work_folder=work_folder)
            try:
                return _judge_capture_probes(probe, server=server, decoy=decoy)
            finally:
                server.stop()
        finally:
            decoy.stop()
            shutil.rmtree(work_folder, ignore_errors=True)


def _judge_capture_probes(
    probe: CaptureProbe, *, server: CanaryServer, decoy: DecoyListener
) -> tuple[PreflightCheck, ...]:
    judge = CaptureProbeJudge()
    checks = [
        judge.judge_login_page(probe.run(LOGIN_PAGE_PATH)),
        judge.judge_cut_off(
            PreflightCheckName.NEVER_FINISHING_PAGE_CUT_OFF, probe.run(NEVER_FINISHING_PAGE_PATH)
        ),
        judge.judge_cut_off(PreflightCheckName.BUSY_PAGE_CUT_OFF, probe.run(BUSY_PAGE_PATH)),
        judge.judge_memory_hog(probe.run(MEMORY_HOG_PAGE_PATH)),
    ]
    redirect_run = probe.run(REDIRECT_TO_DECOY_PATH)
    script_runs = tuple(probe.run(page_path) for page_path in SCRIPT_NAVIGATION_PAGE_PATHS)
    checks.append(
        judge.judge_local_navigation(
            redirect_run=redirect_run,
            script_runs=script_runs,
            beacon_names=server.beacon_names,
            decoy_connection_count=decoy.connection_count,
        )
    )
    checks.append(judge.judge_download_page(probe.run(DOWNLOAD_PATH)))
    checks.append(judge.judge_long_facts(probe.run(LONG_FACTS_PAGE_PATH), page_path=LONG_FACTS_PAGE_PATH))
    return tuple(checks)


def _run_stage(names: tuple[PreflightCheckName, ...], stage: CheckStage) -> tuple[PreflightCheck, ...]:
    try:
        return stage()
    except Exception as error:
        detail = f"check could not run: {type(error).__name__}"
        return tuple(PreflightCheck.failing(name, detail) for name in names)


def main() -> int:
    """Run the preflight, print the one-line JSON summary on stdout, and exit 0 only if all passed."""
    with contextlib.suppress(ValueError, OSError):
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    clock = SystemClock()
    event_log = EventLog(clock=clock, file_descriptor=STDERR_FILE_DESCRIPTOR)
    report = PreflightRunner(environment=os.environ, event_log=event_log).run()
    sys.stdout.write(report.to_json_text() + "\n")
    sys.stdout.flush()
    return 0 if report.has_passed else 1
