import json
import os
import threading
from collections.abc import Mapping
from enum import StrEnum
from typing import Final

from captures.capture_id import CandidateId, CaptureId
from captures.clock import Clock, format_utc_timestamp
from captures.defanged_text import DefangedText

STDOUT_FILE_DESCRIPTOR: Final = 1
STDERR_FILE_DESCRIPTOR: Final = 2
MAX_REPEATED_EVENTS: Final = 50

type LogValue = DefangedText | CaptureId | CandidateId | StrEnum | int | float | bool | None


class CaptureEvent(StrEnum):
    """Everything the capture and the preflight log."""

    CAPTURE_STARTED = "capture_started"
    JOB_REJECTED = "job_rejected"
    URL_BLOCKED = "url_blocked"
    BROWSER_STARTED = "browser_started"
    BROWSER_FAILED = "browser_failed"
    REQUEST_BLOCKED = "request_blocked"
    CONNECTION_BLOCKED = "connection_blocked"
    NAME_NOT_RESOLVED = "name_not_resolved"
    NAVIGATION_FINISHED = "navigation_finished"
    NAVIGATION_FAILED = "navigation_failed"
    NAVIGATION_TIMED_OUT = "navigation_timed_out"
    POPUP_CLOSED = "popup_closed"
    DIALOG_DISMISSED = "dialog_dismissed"
    DOWNLOAD_REFUSED = "download_refused"
    PAGE_CRASHED = "page_crashed"
    STEP_SKIPPED = "step_skipped"
    SCREENSHOT_SAVED = "screenshot_saved"
    REDIRECTS_RECORDED = "redirects_recorded"
    PAGE_FACTS_GATHERED = "page_facts_gathered"
    DEADLINE_REACHED = "deadline_reached"
    RESULT_WRITTEN = "result_written"
    RESULT_NOT_WRITTEN = "result_not_written"
    EVENTS_SUPPRESSED = "events_suppressed"
    PREFLIGHT_CHECK = "preflight_check"


_REPEATABLE_EVENTS: Final = frozenset(
    {
        CaptureEvent.REQUEST_BLOCKED,
        CaptureEvent.CONNECTION_BLOCKED,
        CaptureEvent.NAME_NOT_RESOLVED,
        CaptureEvent.POPUP_CLOSED,
        CaptureEvent.DIALOG_DISMISSED,
        CaptureEvent.DOWNLOAD_REFUSED,
    }
)


class EventLog:
    """Writes one JSON line per event to a file descriptor (stdout by default)."""

    def __init__(self, *, clock: Clock, file_descriptor: int = STDOUT_FILE_DESCRIPTOR) -> None:
        self._clock = clock
        self._file_descriptor = file_descriptor
        self._lock = threading.RLock()
        self._count_by_event: dict[CaptureEvent, int] = {}

    def record(self, event: CaptureEvent, **fields: LogValue) -> None:
        with self._lock:
            count = self._count_by_event.get(event, 0) + 1
            self._count_by_event[event] = count
            if event in _REPEATABLE_EVENTS and count > MAX_REPEATED_EVENTS:
                if count == MAX_REPEATED_EVENTS + 1:
                    self._write(CaptureEvent.EVENTS_SUPPRESSED, {"suppressed_event": event})
                return
            self._write(event, fields)

    def _write(self, event: CaptureEvent, fields: Mapping[str, LogValue]) -> None:
        line = json.dumps(
            {"at": format_utc_timestamp(self._clock.now()), "event": event.value, **fields},
            ensure_ascii=True,
            separators=(",", ":"),
        )
        data = (line + "\n").encode("ascii")
        written = 0
        while written < len(data):
            try:
                written += os.write(self._file_descriptor, data[written:])
            except OSError:
                return
