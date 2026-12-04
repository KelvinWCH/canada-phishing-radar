import json
from pathlib import Path

import pytest

from captures.capture_result import CaptureStatus, JsonValue
from captures.capture_runner import EXIT_CODE_BY_STATUS, CaptureRunner
from captures.request_policy import RequestPolicy
from captures.result_writer import RESULT_FILE_NAME, ResultWriter
from tests.fakes import FakeClock, open_log_file

CAPTURE_ID = "0123456789abcdef"
CANDIDATE_ID = "a1b2c3d4e5f6"


def _run(tmp_path: Path, job_text: str) -> tuple[int, dict[str, JsonValue], list[str]]:
    job_file = tmp_path / "job.json"
    job_file.write_text(job_text, encoding="utf-8")
    output_folder = tmp_path / "out"
    output_folder.mkdir()
    log_file = tmp_path / "log.jsonl"
    clock = FakeClock()
    with open_log_file(log_file, clock) as event_log:
        runner = CaptureRunner(
            job_file=job_file,
            writer=ResultWriter(output_folder),
            policy=RequestPolicy(),
            clock=clock,
            event_log=event_log,
        )
        exit_code = runner.run()
    result: dict[str, JsonValue] = json.loads((output_folder / RESULT_FILE_NAME).read_text(encoding="ascii"))
    log_text = log_file.read_text(encoding="ascii")
    return exit_code, result, log_text.splitlines()


def _job_text(url: str) -> str:
    return json.dumps(
        {
            "schema_version": 1,
            "capture_id": CAPTURE_ID,
            "candidate_id": CANDIDATE_ID,
            "url": url,
            "queued_at": "2026-12-09T06:00:00Z",
        }
    )


def test_invalid_job_ends_with_an_error_result_and_a_non_zero_exit(tmp_path: Path) -> None:
    exit_code, result, _ = _run(tmp_path, "{not json")

    assert exit_code == EXIT_CODE_BY_STATUS[CaptureStatus.ERROR]
    assert result["status"] == "error"
    assert result["error"] == "invalid job: job file is not valid JSON"
    assert result["capture_id"] is None
    assert result["screenshot_file"] is None


def test_invalid_url_keeps_the_valid_ids_in_the_error_result(tmp_path: Path) -> None:
    exit_code, result, _ = _run(tmp_path, _job_text("file:///etc/passwd"))

    assert exit_code != 0
    assert result["error"] == "invalid job: url must be a valid http or https address"
    assert result["capture_id"] == CAPTURE_ID
    assert result["candidate_id"] == CANDIDATE_ID


@pytest.mark.parametrize(
    "url", ["http://192.0.2.1/", "http://localhost:8000/", "http://[::1]/", "http://2130706433/"]
)
def test_local_url_is_blocked_before_any_browser_starts(tmp_path: Path, url: str) -> None:
    exit_code, result, log_lines = _run(tmp_path, _job_text(url))

    assert exit_code == EXIT_CODE_BY_STATUS[CaptureStatus.BLOCKED]
    assert result["status"] == "blocked"
    assert isinstance(result["error"], str)
    assert result["error"].startswith("requested URL is not allowed")
    assert result["requested_url"] == url
    assert not any('"browser_started"' in line for line in log_lines)


def test_capture_that_loaded_no_page_has_no_page_code_and_loaded_no_files(tmp_path: Path) -> None:
    _, result, _ = _run(tmp_path, _job_text("http://192.0.2.1/"))

    assert result["schema_version"] == 3
    assert result["page_code_signs"] is None
    assert result["site_builders"] is None
    assert result["redirect_steps"] is None
    assert result["loaded_from_domain_names"] == []


def test_log_never_holds_a_clickable_address(tmp_path: Path) -> None:
    _, _, log_lines = _run(tmp_path, _job_text("http://192.0.2.1/login.example.test"))

    assert log_lines
    assert not any("http://" in line or "192.0.2.1" in line for line in log_lines)
