import json
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Self

from captures.capture_errors import InvalidValueError
from captures.capture_result import JsonValue

MAX_DETAIL_LENGTH: Final = 300
MAX_LISTED_PROBLEMS: Final = 4


class PreflightCheckName(StrEnum):
    """Every check the preflight runs, in the order it runs them."""

    RUNS_AS_NON_ROOT = "runs_as_non_root"
    CAPABILITIES_DROPPED = "capabilities_dropped"
    NO_NEW_PRIVILEGES = "no_new_privileges"
    SECCOMP_FILTER_ACTIVE = "seccomp_filter_active"
    MEMORY_LIMITED = "memory_limited"
    PROCESS_COUNT_LIMITED = "process_count_limited"
    FOLDERS_NOT_WRITABLE = "folders_not_writable"
    OUTPUT_FOLDER_WRITABLE = "output_folder_writable"
    TUNNEL_CONTROL_OUT_OF_REACH = "tunnel_control_out_of_reach"
    CANARY_PAGE_LOADED = "canary_page_loaded"
    LOOPBACK_BLOCKED = "loopback_blocked"
    LAN_AND_HOST_BLOCKED = "lan_and_host_blocked"
    CONTROL_SERVER_BLOCKED_IN_BROWSER = "control_server_blocked_in_browser"
    UDP_BLOCKED = "udp_blocked"
    FILE_URLS_BLOCKED = "file_urls_blocked"
    DOWNLOADS_BLOCKED = "downloads_blocked"
    POPUPS_BLOCKED = "popups_blocked"
    PERMISSIONS_DENIED = "permissions_denied"
    SERVICE_WORKERS_BLOCKED = "service_workers_blocked"
    DIALOGS_DISMISSED = "dialogs_dismissed"
    CAPTURE_WRITES_RESULT = "capture_writes_result"
    NEVER_FINISHING_PAGE_CUT_OFF = "never_finishing_page_cut_off"
    BUSY_PAGE_CUT_OFF = "busy_page_cut_off"
    MEMORY_HOG_CONTAINED = "memory_hog_contained"
    NAVIGATION_TO_LOCAL_BLOCKED = "navigation_to_local_blocked"
    DOWNLOAD_PAGE_SAVES_NOTHING = "download_page_saves_nothing"
    RESULT_SIZE_BOUNDED = "result_size_bounded"


@dataclass(frozen=True, slots=True, kw_only=True)
class PreflightCheck:
    """Whether one safety rule held, with a short, human-readable reason."""

    name: PreflightCheckName
    has_passed: bool
    detail: str

    def __post_init__(self) -> None:
        if len(self.detail) > MAX_DETAIL_LENGTH:
            raise InvalidValueError(f"check detail is longer than {MAX_DETAIL_LENGTH} characters")

    @classmethod
    def passing(cls, name: PreflightCheckName, detail: str) -> Self:
        return cls(name=name, has_passed=True, detail=_shortened(detail))

    @classmethod
    def failing(cls, name: PreflightCheckName, detail: str) -> Self:
        return cls(name=name, has_passed=False, detail=_shortened(detail))

    @classmethod
    def from_problems(cls, name: PreflightCheckName, problems: Sequence[str], passing_detail: str) -> Self:
        if not problems:
            return cls.passing(name, passing_detail)
        listed = "; ".join(problems[:MAX_LISTED_PROBLEMS])
        more = len(problems) - MAX_LISTED_PROBLEMS
        return cls.failing(name, listed if more <= 0 else f"{listed}; and {more} more")

    def to_json_object(self) -> dict[str, JsonValue]:
        return {"name": self.name.value, "passed": self.has_passed, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class PreflightReport:
    """All checks of one preflight run."""

    checks: tuple[PreflightCheck, ...]

    @property
    def has_passed(self) -> bool:
        return bool(self.checks) and all(check.has_passed for check in self.checks)

    def to_json_text(self) -> str:
        checks: list[JsonValue] = [check.to_json_object() for check in self.checks]
        summary: dict[str, JsonValue] = {"passed": self.has_passed, "checks": checks}
        return json.dumps(summary, ensure_ascii=True, separators=(",", ":"))


def _shortened(detail: str) -> str:
    if len(detail) <= MAX_DETAIL_LENGTH:
        return detail
    return detail[: MAX_DETAIL_LENGTH - 3] + "..."
