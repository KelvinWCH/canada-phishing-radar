import re
from typing import Final

import pytest

from preflight.canary_judge import CANARY_CHECK_NAMES, EXPECTED_GROUPS
from preflight.canary_report import ProbeGroup
from preflight.capture_probe_judge import NAVIGATION_BEACONS
from preflight.preflight_check import PreflightCheckName
from preflight.preflight_runner import (
    BUSY_PAGE_PATH,
    CANARY_PAGE,
    CAPTURE_PROBE_CHECK_NAMES,
    CONTAINER_CHECK_NAMES,
    FILESYSTEM_CHECK_NAMES,
    LOGIN_PAGE_PATH,
    LONG_FACTS_PAGE_PATH,
    MEMORY_HOG_PAGE_PATH,
    PAGE_FOLDER,
    SCRIPT_NAVIGATION_PAGE_PATHS,
)

PAGE_PATHS: Final = (
    LOGIN_PAGE_PATH,
    BUSY_PAGE_PATH,
    MEMORY_HOG_PAGE_PATH,
    LONG_FACTS_PAGE_PATH,
    *SCRIPT_NAVIGATION_PAGE_PATHS,
)


def test_stages_cover_every_check_once_in_the_order_of_the_enum() -> None:
    names = (
        *CONTAINER_CHECK_NAMES,
        *FILESYSTEM_CHECK_NAMES,
        PreflightCheckName.TUNNEL_CONTROL_OUT_OF_REACH,
        *CANARY_CHECK_NAMES,
        *CAPTURE_PROBE_CHECK_NAMES,
    )

    assert names == tuple(PreflightCheckName)


@pytest.mark.parametrize("page_path", PAGE_PATHS)
def test_every_page_a_capture_probe_loads_exists(page_path: str) -> None:
    assert page_path.startswith("/pages/")
    assert (PAGE_FOLDER / page_path.removeprefix("/pages/")).is_file()


@pytest.mark.parametrize("group", sorted(EXPECTED_GROUPS))
def test_canary_page_runs_a_probe_for_every_group_the_judge_expects(group: ProbeGroup) -> None:
    canary_page = CANARY_PAGE.read_text(encoding="utf-8")

    assert f'"{group.value}"' in canary_page


def test_canary_page_asks_for_the_name_that_resolves_to_loopback_over_every_transport() -> None:
    canary_page = CANARY_PAGE.read_text(encoding="utf-8")

    for scheme in ("http", "ws", "https"):
        assert f"`{scheme}://${{rebindingHostName}}:${{decoyPort}}/`" in canary_page


def test_navigating_pages_send_the_beacons_the_judge_waits_for() -> None:
    pages = "".join(
        (PAGE_FOLDER / page_path.removeprefix("/pages/")).read_text(encoding="utf-8")
        for page_path in SCRIPT_NAVIGATION_PAGE_PATHS
    )

    for beacon_name in NAVIGATION_BEACONS:
        assert f'"/beacon/{beacon_name}"' in pages


@pytest.mark.parametrize("page_path", PAGE_PATHS)
def test_test_pages_name_no_real_site(page_path: str) -> None:
    page = (PAGE_FOLDER / page_path.removeprefix("/pages/")).read_text(encoding="utf-8")
    hosts = set(re.findall(r"://([A-Za-z0-9.-]+)", page))

    assert hosts <= {"127.0.0.1", "login.example.com"}
