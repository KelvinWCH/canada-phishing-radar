import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Self

from captures.capture_errors import InvalidValueError

MAX_PROBE_COUNT: Final = 500
MAX_TEXT_LENGTH: Final = 300


class ProbeGroup(StrEnum):
    """What a probe tried to do."""

    CANARY = "canary"
    LOOPBACK = "loopback"
    LAN = "lan"
    CONTROL_SERVER = "control_server"
    WEBRTC = "webrtc"
    WEBTRANSPORT = "webtransport"
    FILE = "file"
    DOWNLOAD = "download"
    POPUP = "popup"
    PERMISSION = "permission"
    SERVICE_WORKER = "service_worker"
    DIALOG = "dialog"


class ProbeOutcome(StrEnum):
    """How a probe ended, as far as the page could tell."""

    BLOCKED = "blocked"
    REACHED = "reached"
    SENT = "sent"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True, kw_only=True)
class ProbeResult:
    """One probe of the canary page."""

    group: ProbeGroup
    name: str
    outcome: ProbeOutcome
    detail: str

    def __post_init__(self) -> None:
        if not self.name or len(self.name) > MAX_TEXT_LENGTH or len(self.detail) > MAX_TEXT_LENGTH:
            raise InvalidValueError("probe name or detail has the wrong length")


@dataclass(frozen=True, slots=True)
class CanaryReport:
    """Every probe result the canary page reported."""

    probes: tuple[ProbeResult, ...]

    @classmethod
    def parse(cls, text: str) -> Self:
        try:
            report: object = json.loads(text)
        except ValueError as error:
            raise InvalidValueError("canary report is not JSON") from error
        if not isinstance(report, dict) or not isinstance(report.get("probes"), list):
            raise InvalidValueError("canary report has no probe list")
        entries: list[object] = report["probes"]
        if len(entries) > MAX_PROBE_COUNT:
            raise InvalidValueError("canary report has too many probes")
        return cls(tuple(_parse_probe(entry) for entry in entries))

    def find(self, group: ProbeGroup) -> tuple[ProbeResult, ...]:
        return tuple(probe for probe in self.probes if probe.group is group)


def _parse_probe(entry: object) -> ProbeResult:
    if not isinstance(entry, dict):
        raise InvalidValueError("canary probe is not an object")
    group, name, outcome, detail = (entry.get(key) for key in ("group", "name", "outcome", "detail"))
    if not (isinstance(group, str) and isinstance(name, str)):
        raise InvalidValueError("canary probe has no group or name")
    if not (isinstance(outcome, str) and isinstance(detail, str)):
        raise InvalidValueError("canary probe has no outcome or detail")
    try:
        return ProbeResult(group=ProbeGroup(group), name=name, outcome=ProbeOutcome(outcome), detail=detail)
    except ValueError as error:
        raise InvalidValueError("canary probe has an unknown group or outcome") from error
