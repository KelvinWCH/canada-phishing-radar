import json
import os
from pathlib import Path

from captures.defanged_text import defang_url
from captures.event_log import MAX_REPEATED_EVENTS, CaptureEvent, EventLog
from captures.request_policy import BlockReason
from tests.fakes import FakeClock, open_log_file


def _read_lines(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="ascii").splitlines()]


def test_record_writes_one_json_line_per_event(tmp_path: Path) -> None:
    log_file = tmp_path / "log.jsonl"
    with open_log_file(log_file, FakeClock()) as event_log:
        event_log.record(
            CaptureEvent.REQUEST_BLOCKED,
            url=defang_url("http://192.0.2.1/admin"),
            reason=BlockReason.PRIVATE_ADDRESS,
            is_navigation=False,
        )

    assert _read_lines(log_file) == [
        {
            "at": "2026-12-09T06:00:00Z",
            "event": "request_blocked",
            "url": "hxxp://192[.]0[.]2[.]1/admin",
            "reason": "private_address",
            "is_navigation": False,
        }
    ]


def test_repeated_events_stop_after_the_limit_with_one_note(tmp_path: Path) -> None:
    log_file = tmp_path / "log.jsonl"
    with open_log_file(log_file, FakeClock()) as event_log:
        for _ in range(MAX_REPEATED_EVENTS + 20):
            event_log.record(CaptureEvent.POPUP_CLOSED)
        event_log.record(CaptureEvent.RESULT_WRITTEN, status=None)

    events = [line["event"] for line in _read_lines(log_file)]
    assert events.count("popup_closed") == MAX_REPEATED_EVENTS
    assert events.count("events_suppressed") == 1
    assert events[-1] == "result_written"


def test_a_broken_log_stream_never_stops_the_capture() -> None:
    read_end, write_end = os.pipe()
    os.close(read_end)
    try:
        EventLog(clock=FakeClock(), file_descriptor=write_end).record(CaptureEvent.CAPTURE_STARTED)
    finally:
        os.close(write_end)
