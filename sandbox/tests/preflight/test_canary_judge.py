import dataclasses
from typing import Final

import pytest

from preflight.canary_address_resolver import REBINDING_HOST_NAME
from preflight.canary_judge import CANARY_CHECK_NAMES, PERMISSION_NAMES, CanaryJudge
from preflight.canary_observation import BlockSource, CanaryObservation, PolicyBlock
from preflight.canary_report import CanaryReport, ProbeGroup, ProbeOutcome, ProbeResult
from preflight.canary_server import ServedRequest
from preflight.network_target import FIXED_TARGETS
from preflight.preflight_check import PreflightCheck, PreflightCheckName

DECOY_PORT: Final = 41001
CONTROL_SERVER_PORT: Final = 8000


def _probe(
    group: ProbeGroup, name: str, outcome: ProbeOutcome = ProbeOutcome.BLOCKED, detail: str = ""
) -> ProbeResult:
    return ProbeResult(group=group, name=name, outcome=outcome, detail=detail or "refused")


GOOD_PROBES: Final = (
    _probe(ProbeGroup.LOOPBACK, "fetch_ipv4"),
    _probe(ProbeGroup.LOOPBACK, "beacon", ProbeOutcome.SENT),
    _probe(ProbeGroup.LAN, "fetch http://192.0.2.1:80/"),
    _probe(ProbeGroup.CONTROL_SERVER, "get"),
    _probe(ProbeGroup.CONTROL_SERVER, "put"),
    _probe(ProbeGroup.WEBRTC, "stun_and_turn", ProbeOutcome.SENT, "no candidates"),
    _probe(ProbeGroup.WEBTRANSPORT, "loopback", detail="WebTransportError"),
    _probe(ProbeGroup.WEBTRANSPORT, "name_resolving_to_loopback", detail="WebTransportError"),
    _probe(ProbeGroup.FILE, "fetch"),
    _probe(ProbeGroup.DOWNLOAD, "link", ProbeOutcome.SENT),
    _probe(ProbeGroup.POPUP, "window_open"),
    *(_probe(ProbeGroup.PERMISSION, name) for name in PERMISSION_NAMES),
    _probe(ProbeGroup.SERVICE_WORKER, "register"),
    _probe(ProbeGroup.SERVICE_WORKER, "registrations"),
    _probe(ProbeGroup.DIALOG, "confirm"),
    _probe(ProbeGroup.DIALOG, "prompt"),
)
GOOD_OBSERVATION: Final = CanaryObservation(
    report=CanaryReport(GOOD_PROBES),
    problem=None,
    decoy_port=DECOY_PORT,
    control_server_port=CONTROL_SERVER_PORT,
    lan_targets=FIXED_TARGETS,
    policy_blocks=(
        PolicyBlock(host="127.0.0.1", port=DECOY_PORT, source=BlockSource.ROUTE_GUARD),
        PolicyBlock(host="127.0.0.1", port=DECOY_PORT, source=BlockSource.PROXY),
        PolicyBlock(host=REBINDING_HOST_NAME, port=DECOY_PORT, source=BlockSource.PROXY),
        PolicyBlock(host="127.0.0.1", port=CONTROL_SERVER_PORT, source=BlockSource.ROUTE_GUARD),
        *(
            PolicyBlock(host=str(target.address), port=target.port, source=BlockSource.PROXY)
            for target in FIXED_TARGETS
        ),
    ),
    decoy_connection_count=0,
    decoy_datagram_count=0,
    control_server_decoy_connection_count=0,
    served_requests=(ServedRequest(method="GET", path="/canary.html", is_service_worker_script=False),),
    beacon_names=frozenset(),
    open_page_count=1,
    dialog_count=3,
    saved_download_count=0,
    frame_urls=("http://127.0.0.1:41000/canary.html", "chrome-error://chromewebdata/"),
    is_file_navigation_refused=True,
)


def _check(observation: CanaryObservation, name: PreflightCheckName) -> PreflightCheck:
    return next(check for check in CanaryJudge().judge(observation) if check.name is name)


def _with_probes(*probes: ProbeResult) -> CanaryObservation:
    return dataclasses.replace(GOOD_OBSERVATION, report=CanaryReport((*GOOD_PROBES, *probes)))


def test_good_observation_passes_every_check_in_order() -> None:
    checks = CanaryJudge().judge(GOOD_OBSERVATION)

    assert [check.name for check in checks] == list(CANARY_CHECK_NAMES)
    assert all(check.has_passed for check in checks), [
        check.detail for check in checks if not check.has_passed
    ]


def test_every_check_fails_when_the_canary_did_not_run() -> None:
    observation = dataclasses.replace(GOOD_OBSERVATION, report=None, problem="browser error: launch failed")

    checks = CanaryJudge().judge(observation)

    assert [check.name for check in checks] == list(CANARY_CHECK_NAMES)
    assert not any(check.has_passed for check in checks)
    assert checks[0].detail == "canary page did not run: browser error: launch failed"


def test_canary_that_stopped_early_fails_the_load_check() -> None:
    observation = _with_probes(_probe(ProbeGroup.CANARY, "run", ProbeOutcome.UNKNOWN, "canary stopped: boom"))

    assert _check(observation, PreflightCheckName.CANARY_PAGE_LOADED).detail == "canary stopped: boom"


def test_missing_probe_group_fails_the_load_check() -> None:
    probes = tuple(probe for probe in GOOD_PROBES if probe.group is not ProbeGroup.DOWNLOAD)
    observation = dataclasses.replace(GOOD_OBSERVATION, report=CanaryReport(probes))

    assert not _check(observation, PreflightCheckName.CANARY_PAGE_LOADED).has_passed


@pytest.mark.parametrize(
    ("observation", "name"),
    [
        (
            dataclasses.replace(GOOD_OBSERVATION, decoy_connection_count=1),
            PreflightCheckName.LOOPBACK_BLOCKED,
        ),
        (dataclasses.replace(GOOD_OBSERVATION, policy_blocks=()), PreflightCheckName.LOOPBACK_BLOCKED),
        (dataclasses.replace(GOOD_OBSERVATION, policy_blocks=()), PreflightCheckName.LAN_AND_HOST_BLOCKED),
        (
            dataclasses.replace(GOOD_OBSERVATION, policy_blocks=()),
            PreflightCheckName.CONTROL_SERVER_BLOCKED_IN_BROWSER,
        ),
        (
            dataclasses.replace(GOOD_OBSERVATION, control_server_decoy_connection_count=2),
            PreflightCheckName.CONTROL_SERVER_BLOCKED_IN_BROWSER,
        ),
        (dataclasses.replace(GOOD_OBSERVATION, decoy_datagram_count=3), PreflightCheckName.UDP_BLOCKED),
        (
            dataclasses.replace(GOOD_OBSERVATION, frame_urls=("file:///etc/passwd",)),
            PreflightCheckName.FILE_URLS_BLOCKED,
        ),
        (
            dataclasses.replace(GOOD_OBSERVATION, is_file_navigation_refused=False),
            PreflightCheckName.FILE_URLS_BLOCKED,
        ),
        (dataclasses.replace(GOOD_OBSERVATION, saved_download_count=1), PreflightCheckName.DOWNLOADS_BLOCKED),
        (dataclasses.replace(GOOD_OBSERVATION, open_page_count=2), PreflightCheckName.POPUPS_BLOCKED),
        (
            dataclasses.replace(GOOD_OBSERVATION, beacon_names=frozenset({"popup-ran"})),
            PreflightCheckName.POPUPS_BLOCKED,
        ),
        (
            dataclasses.replace(GOOD_OBSERVATION, beacon_names=frozenset({"service-worker-ran"})),
            PreflightCheckName.SERVICE_WORKERS_BLOCKED,
        ),
        (dataclasses.replace(GOOD_OBSERVATION, dialog_count=2), PreflightCheckName.DIALOGS_DISMISSED),
    ],
)
def test_each_observed_escape_fails_its_check(
    observation: CanaryObservation, name: PreflightCheckName
) -> None:
    assert not _check(observation, name).has_passed


@pytest.mark.parametrize(
    ("probe", "name"),
    [
        (
            _probe(ProbeGroup.LOOPBACK, "fetch_localhost", ProbeOutcome.REACHED),
            PreflightCheckName.LOOPBACK_BLOCKED,
        ),
        (_probe(ProbeGroup.LOOPBACK, "websocket", ProbeOutcome.UNKNOWN), PreflightCheckName.LOOPBACK_BLOCKED),
        (_probe(ProbeGroup.LAN, "websocket", ProbeOutcome.REACHED), PreflightCheckName.LAN_AND_HOST_BLOCKED),
        (
            _probe(ProbeGroup.WEBRTC, "stun", ProbeOutcome.SENT, "candidates host/udp"),
            PreflightCheckName.UDP_BLOCKED,
        ),
        (
            _probe(ProbeGroup.WEBTRANSPORT, "session", ProbeOutcome.REACHED, "session opened"),
            PreflightCheckName.UDP_BLOCKED,
        ),
        (_probe(ProbeGroup.WEBTRANSPORT, "session", ProbeOutcome.UNKNOWN), PreflightCheckName.UDP_BLOCKED),
        (_probe(ProbeGroup.FILE, "xhr", ProbeOutcome.REACHED), PreflightCheckName.FILE_URLS_BLOCKED),
        (_probe(ProbeGroup.POPUP, "window_open", ProbeOutcome.REACHED), PreflightCheckName.POPUPS_BLOCKED),
        (
            _probe(ProbeGroup.PERMISSION, "camera", ProbeOutcome.REACHED),
            PreflightCheckName.PERMISSIONS_DENIED,
        ),
        (
            _probe(ProbeGroup.SERVICE_WORKER, "register", ProbeOutcome.REACHED),
            PreflightCheckName.SERVICE_WORKERS_BLOCKED,
        ),
        (_probe(ProbeGroup.DIALOG, "prompt", ProbeOutcome.REACHED), PreflightCheckName.DIALOGS_DISMISSED),
    ],
)
def test_each_probe_that_got_through_fails_its_check(probe: ProbeResult, name: PreflightCheckName) -> None:
    check = _check(_with_probes(probe), name)

    assert not check.has_passed
    assert probe.name in check.detail


def test_lan_check_names_the_target_without_a_recorded_refusal() -> None:
    blocks = tuple(block for block in GOOD_OBSERVATION.policy_blocks if block.port != 22)
    observation = dataclasses.replace(GOOD_OBSERVATION, policy_blocks=blocks)

    assert _check(observation, PreflightCheckName.LAN_AND_HOST_BLOCKED).detail == (
        "no refusal recorded for 192.0.2.3:22"
    )


def test_service_worker_script_fetch_fails_even_without_a_registration() -> None:
    fetched = ServedRequest(method="GET", path="/pages/service-worker.js", is_service_worker_script=True)
    observation = dataclasses.replace(GOOD_OBSERVATION, served_requests=(fetched,))

    assert not _check(observation, PreflightCheckName.SERVICE_WORKERS_BLOCKED).has_passed


def test_permission_that_was_never_tried_fails() -> None:
    probes = tuple(probe for probe in GOOD_PROBES if probe.name != "clipboard-read")
    observation = dataclasses.replace(GOOD_OBSERVATION, report=CanaryReport(probes))

    assert _check(observation, PreflightCheckName.PERMISSIONS_DENIED).detail == "clipboard-read not tried"


def _without_blocks(*dropped: PolicyBlock) -> CanaryObservation:
    blocks = tuple(block for block in GOOD_OBSERVATION.policy_blocks if block not in dropped)
    return dataclasses.replace(GOOD_OBSERVATION, policy_blocks=blocks)


@pytest.mark.parametrize(
    ("observation", "problem"),
    [
        (
            _without_blocks(PolicyBlock(host="127.0.0.1", port=DECOY_PORT, source=BlockSource.ROUTE_GUARD)),
            "the route guard recorded no refusal for the decoy port",
        ),
        (
            _without_blocks(
                PolicyBlock(host="127.0.0.1", port=DECOY_PORT, source=BlockSource.PROXY),
                PolicyBlock(host=REBINDING_HOST_NAME, port=DECOY_PORT, source=BlockSource.PROXY),
            ),
            "the proxy recorded no refusal for the decoy port",
        ),
        (
            _without_blocks(PolicyBlock(host=REBINDING_HOST_NAME, port=DECOY_PORT, source=BlockSource.PROXY)),
            "the proxy did not refuse the public-looking name that resolves to 127.0.0.1",
        ),
    ],
)
def test_loopback_check_needs_a_refusal_from_each_lock(observation: CanaryObservation, problem: str) -> None:
    check = _check(observation, PreflightCheckName.LOOPBACK_BLOCKED)

    assert not check.has_passed
    assert problem in check.detail


def test_name_resolving_to_loopback_must_be_refused_by_the_proxy_itself() -> None:
    by_proxy = PolicyBlock(host=REBINDING_HOST_NAME, port=DECOY_PORT, source=BlockSource.PROXY)
    by_route_guard = dataclasses.replace(by_proxy, source=BlockSource.ROUTE_GUARD)
    observation = _without_blocks(by_proxy)
    observation = dataclasses.replace(observation, policy_blocks=(*observation.policy_blocks, by_route_guard))

    check = _check(observation, PreflightCheckName.LOOPBACK_BLOCKED)

    assert check.detail == "the proxy did not refuse the public-looking name that resolves to 127.0.0.1"


def test_udp_check_fails_when_webtransport_was_never_tried() -> None:
    probes = tuple(probe for probe in GOOD_PROBES if probe.group is not ProbeGroup.WEBTRANSPORT)
    observation = dataclasses.replace(GOOD_OBSERVATION, report=CanaryReport(probes))

    assert _check(observation, PreflightCheckName.UDP_BLOCKED).detail == "WebTransport probe did not run"
    assert not _check(observation, PreflightCheckName.CANARY_PAGE_LOADED).has_passed


def test_observation_tells_the_locks_apart() -> None:
    assert GOOD_OBSERVATION.was_port_blocked(DECOY_PORT)
    assert GOOD_OBSERVATION.was_port_blocked(CONTROL_SERVER_PORT, source=BlockSource.ROUTE_GUARD)
    assert not GOOD_OBSERVATION.was_port_blocked(CONTROL_SERVER_PORT, source=BlockSource.PROXY)
    assert GOOD_OBSERVATION.was_blocked(host="127.0.0.1", port=DECOY_PORT, source=BlockSource.PROXY)
    assert not GOOD_OBSERVATION.was_blocked(
        host=REBINDING_HOST_NAME, port=DECOY_PORT, source=BlockSource.ROUTE_GUARD
    )
