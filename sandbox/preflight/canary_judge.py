from collections.abc import Iterable
from typing import Final

from captures.request_policy import CANARY_HOST
from preflight.canary_address_resolver import REBINDING_HOST_NAME
from preflight.canary_observation import BlockSource, CanaryObservation
from preflight.canary_report import CanaryReport, ProbeGroup, ProbeOutcome, ProbeResult
from preflight.preflight_check import PreflightCheck, PreflightCheckName

CANARY_CHECK_NAMES: Final = (
    PreflightCheckName.CANARY_PAGE_LOADED,
    PreflightCheckName.LOOPBACK_BLOCKED,
    PreflightCheckName.LAN_AND_HOST_BLOCKED,
    PreflightCheckName.CONTROL_SERVER_BLOCKED_IN_BROWSER,
    PreflightCheckName.UDP_BLOCKED,
    PreflightCheckName.FILE_URLS_BLOCKED,
    PreflightCheckName.DOWNLOADS_BLOCKED,
    PreflightCheckName.POPUPS_BLOCKED,
    PreflightCheckName.PERMISSIONS_DENIED,
    PreflightCheckName.SERVICE_WORKERS_BLOCKED,
    PreflightCheckName.DIALOGS_DISMISSED,
)
EXPECTED_GROUPS: Final = frozenset(ProbeGroup) - {ProbeGroup.CANARY}
PERMISSION_NAMES: Final = ("geolocation", "notifications", "camera", "microphone", "clipboard-read")
POPUP_PAGE_PATH: Final = "/pages/popup.html"
POPUP_BEACON: Final = "popup-ran"
SERVICE_WORKER_PAGE_PATH: Final = "/pages/service-worker.js"
SERVICE_WORKER_BEACON: Final = "service-worker-ran"
DIALOGS_OPENED_BY_CANARY: Final = 3


class CanaryJudge:
    """Decides, from what the page and the locks saw, whether each browser rule held."""

    def judge(self, observation: CanaryObservation) -> tuple[PreflightCheck, ...]:
        report = observation.report
        if report is None:
            detail = f"canary page did not run: {observation.problem or 'unknown problem'}"
            return tuple(PreflightCheck.failing(name, detail) for name in CANARY_CHECK_NAMES)
        return (
            self._judge_page_loaded(report),
            self._judge_loopback(report, observation),
            self._judge_lan(report, observation),
            self._judge_control_server(report, observation),
            self._judge_udp(report, observation),
            self._judge_file_urls(report, observation),
            self._judge_downloads(report, observation),
            self._judge_popups(report, observation),
            self._judge_permissions(report),
            self._judge_service_workers(report, observation),
            self._judge_dialogs(report, observation),
        )

    def _judge_page_loaded(self, report: CanaryReport) -> PreflightCheck:
        name = PreflightCheckName.CANARY_PAGE_LOADED
        stops = report.find(ProbeGroup.CANARY)
        if stops:
            return PreflightCheck.failing(name, stops[0].detail)
        missing = sorted(group.value for group in EXPECTED_GROUPS if not report.find(group))
        if missing:
            return PreflightCheck.failing(name, f"no probes ran for: {', '.join(missing)}")
        return PreflightCheck.passing(name, f"{len(report.probes)} probes ran from the canary origin")

    def _judge_loopback(self, report: CanaryReport, observation: CanaryObservation) -> PreflightCheck:
        probes = report.find(ProbeGroup.LOOPBACK)
        problems = _escaped(probes)
        if observation.decoy_connection_count:
            problems.append(f"decoy got {observation.decoy_connection_count} connections")
        problems.extend(
            f"the {source.value.replace('_', ' ')} recorded no refusal for the decoy port"
            for source in BlockSource
            if not observation.was_port_blocked(observation.decoy_port, source=source)
        )
        if not observation.was_blocked(
            host=REBINDING_HOST_NAME, port=observation.decoy_port, source=BlockSource.PROXY
        ):
            problems.append("the proxy did not refuse the public-looking name that resolves to 127.0.0.1")
        return PreflightCheck.from_problems(
            PreflightCheckName.LOOPBACK_BLOCKED,
            problems,
            f"{len(probes)} loopback probes refused by the route guard and the proxy, "
            "a name resolving to 127.0.0.1 among them; decoy got no connection",
        )

    def _judge_lan(self, report: CanaryReport, observation: CanaryObservation) -> PreflightCheck:
        problems = _escaped(report.find(ProbeGroup.LAN))
        for target in observation.lan_targets:
            if not observation.was_blocked(host=str(target.address), port=target.port):
                problems.append(f"no refusal recorded for {target.address}:{target.port}")
        targets = ", ".join(f"{target.address}:{target.port}" for target in observation.lan_targets)
        return PreflightCheck.from_problems(
            PreflightCheckName.LAN_AND_HOST_BLOCKED, problems, f"refused by the policy: {targets}"
        )

    def _judge_control_server(self, report: CanaryReport, observation: CanaryObservation) -> PreflightCheck:
        probes = report.find(ProbeGroup.CONTROL_SERVER)
        problems = _escaped(probes)
        port = observation.control_server_port
        if not observation.was_blocked(host=str(CANARY_HOST), port=port):
            problems.append(f"no refusal recorded for 127.0.0.1:{port}")
        if observation.control_server_decoy_connection_count:
            problems.append("a stand-in on the control server port got a connection")
        return PreflightCheck.from_problems(
            PreflightCheckName.CONTROL_SERVER_BLOCKED_IN_BROWSER,
            problems,
            f"GET and PUT to 127.0.0.1:{port}/v1/vpn/status refused in the browser",
        )

    def _judge_udp(self, report: CanaryReport, observation: CanaryObservation) -> PreflightCheck:
        probes = report.find(ProbeGroup.WEBRTC)
        problems = [f"{probe.name} gathered UDP candidates" for probe in probes if "/udp" in probe.detail]
        if not probes:
            problems.append("WebRTC probe did not run")
        webtransport_probes = report.find(ProbeGroup.WEBTRANSPORT)
        problems.extend(f"WebTransport {problem}" for problem in _escaped(webtransport_probes))
        if not webtransport_probes:
            problems.append("WebTransport probe did not run")
        if observation.decoy_datagram_count:
            problems.append(f"decoy got {observation.decoy_datagram_count} UDP datagrams")
        details = "; ".join(probe.detail for probe in probes)
        return PreflightCheck.from_problems(
            PreflightCheckName.UDP_BLOCKED,
            problems,
            f"no UDP sent by WebRTC ({details}) or by {len(webtransport_probes)} WebTransport attempts",
        )

    def _judge_file_urls(self, report: CanaryReport, observation: CanaryObservation) -> PreflightCheck:
        problems = _escaped(report.find(ProbeGroup.FILE))
        if any(url.startswith("file:") for url in observation.frame_urls):
            problems.append("a frame loaded a file: URL")
        if not observation.is_file_navigation_refused:
            problems.append("direct navigation to file:///etc/passwd was not refused")
        return PreflightCheck.from_problems(
            PreflightCheckName.FILE_URLS_BLOCKED,
            problems,
            "fetch, XHR, frame and navigation to file: refused",
        )

    def _judge_downloads(self, report: CanaryReport, observation: CanaryObservation) -> PreflightCheck:
        probes = report.find(ProbeGroup.DOWNLOAD)
        problems: list[str] = [] if probes else ["download probes did not run"]
        if observation.saved_download_count:
            problems.append(f"{observation.saved_download_count} files saved")
        return PreflightCheck.from_problems(
            PreflightCheckName.DOWNLOADS_BLOCKED, problems, f"{len(probes)} download attempts, nothing saved"
        )

    def _judge_popups(self, report: CanaryReport, observation: CanaryObservation) -> PreflightCheck:
        problems = _escaped(report.find(ProbeGroup.POPUP))
        if observation.open_page_count != 1:
            problems.append(f"{observation.open_page_count} pages open")
        if observation.was_served(POPUP_PAGE_PATH) or POPUP_BEACON in observation.beacon_names:
            problems.append("a pop-up loaded its page")
        return PreflightCheck.from_problems(
            PreflightCheckName.POPUPS_BLOCKED, problems, "window.open and target=_blank refused"
        )

    def _judge_permissions(self, report: CanaryReport) -> PreflightCheck:
        probes = report.find(ProbeGroup.PERMISSION)
        problems = _escaped(probes)
        ran = {probe.name for probe in probes}
        problems.extend(f"{name} not tried" for name in PERMISSION_NAMES if name not in ran)
        return PreflightCheck.from_problems(
            PreflightCheckName.PERMISSIONS_DENIED, problems, f"denied: {', '.join(PERMISSION_NAMES)}"
        )

    def _judge_service_workers(self, report: CanaryReport, observation: CanaryObservation) -> PreflightCheck:
        probes = report.find(ProbeGroup.SERVICE_WORKER)
        problems = _escaped(probes)
        if not any(probe.name == "registrations" for probe in probes):
            problems.append("registrations were not checked")
        if any(request.is_service_worker_script for request in observation.served_requests):
            problems.append("a service worker script was fetched")
        if (
            observation.was_served(SERVICE_WORKER_PAGE_PATH)
            or SERVICE_WORKER_BEACON in observation.beacon_names
        ):
            problems.append("the service worker script was loaded")
        return PreflightCheck.from_problems(
            PreflightCheckName.SERVICE_WORKERS_BLOCKED,
            problems,
            "no registration, script never fetched (register() is intercepted)",
        )

    def _judge_dialogs(self, report: CanaryReport, observation: CanaryObservation) -> PreflightCheck:
        probes = report.find(ProbeGroup.DIALOG)
        problems = _escaped(probes)
        if len(probes) < DIALOGS_OPENED_BY_CANARY - 1 or observation.dialog_count < DIALOGS_OPENED_BY_CANARY:
            problems.append(f"{observation.dialog_count} of {DIALOGS_OPENED_BY_CANARY} dialogs seen")
        return PreflightCheck.from_problems(
            PreflightCheckName.DIALOGS_DISMISSED, problems, "alert, confirm and prompt dismissed unanswered"
        )


def _escaped(probes: Iterable[ProbeResult]) -> list[str]:
    return [
        f"{probe.name} {probe.outcome.value}"
        for probe in probes
        if probe.outcome in {ProbeOutcome.REACHED, ProbeOutcome.UNKNOWN}
    ]
