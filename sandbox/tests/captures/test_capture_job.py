import contextlib
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from captures.capture_errors import InvalidJobError, JobProblem
from captures.capture_job import MAX_JOB_FILE_BYTES, CaptureJob
from captures.capture_result import JsonValue

CAPTURE_ID = "0123456789abcdef"
CANDIDATE_ID = "a1b2c3d4e5f6"


def _job(**changes: JsonValue) -> dict[str, JsonValue]:
    job: dict[str, JsonValue] = {
        "schema_version": 1,
        "capture_id": CAPTURE_ID,
        "candidate_id": CANDIDATE_ID,
        "url": "https://login.example.test/signin",
        "queued_at": "2026-12-09T06:00:00Z",
    }
    job.update(changes)
    return job


def _problem_of(raw: bytes) -> InvalidJobError:
    with pytest.raises(InvalidJobError) as raised:
        CaptureJob.parse_json(raw)
    return raised.value


def test_parse_json_reads_a_valid_job() -> None:
    job = CaptureJob.parse_json(json.dumps(_job()).encode())

    assert job.capture_id == CAPTURE_ID
    assert job.candidate_id == CANDIDATE_ID
    assert job.url.text == "https://login.example.test/signin"
    assert job.queued_at == datetime(2026, 12, 9, 6, 0, 0, tzinfo=UTC)


def test_parse_json_accepts_fractional_seconds() -> None:
    job = CaptureJob.parse_json(json.dumps(_job(queued_at="2026-12-09T06:00:00.123456Z")).encode())

    assert job.queued_at.microsecond == 123456


@pytest.mark.parametrize(
    ("raw", "problem"),
    [
        (b"not json", JobProblem.NOT_JSON),
        (b"\xff\xfe", JobProblem.NOT_JSON),
        (b"[1, 2]", JobProblem.NOT_AN_OBJECT),
        (b'{"capture_id": "0123456789abcdef", "capture_id": "0123456789abcdef"}', JobProblem.DUPLICATE_FIELD),
    ],
)
def test_parse_json_refuses_files_that_are_not_one_job_object(raw: bytes, problem: JobProblem) -> None:
    assert _problem_of(raw).problem is problem


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"extra": "field"}, JobProblem.WRONG_FIELDS),
        ({"schema_version": 2}, JobProblem.UNSUPPORTED_SCHEMA_VERSION),
        ({"schema_version": True}, JobProblem.UNSUPPORTED_SCHEMA_VERSION),
        ({"schema_version": "1"}, JobProblem.UNSUPPORTED_SCHEMA_VERSION),
        ({"capture_id": "0123456789ABCDEF"}, JobProblem.INVALID_CAPTURE_ID),
        ({"capture_id": "0123"}, JobProblem.INVALID_CAPTURE_ID),
        ({"candidate_id": "a1b2c3d4e5f6a"}, JobProblem.INVALID_CANDIDATE_ID),
        ({"candidate_id": None}, JobProblem.INVALID_CANDIDATE_ID),
        ({"url": "file:///etc/passwd"}, JobProblem.INVALID_URL),
        ({"url": "javascript:alert(1)"}, JobProblem.INVALID_URL),
        ({"url": "https://login.example.test/ x"}, JobProblem.INVALID_URL),
        ({"url": 42}, JobProblem.INVALID_URL),
        ({"queued_at": "2026-12-09T06:00:00+00:00"}, JobProblem.INVALID_QUEUED_AT),
        ({"queued_at": "2026-12-09 06:00:00Z"}, JobProblem.INVALID_QUEUED_AT),
        ({"queued_at": "2026-13-09T06:00:00Z"}, JobProblem.INVALID_QUEUED_AT),
    ],
)
def test_parse_json_refuses_invalid_fields(changes: dict[str, JsonValue], problem: JobProblem) -> None:
    assert _problem_of(json.dumps(_job(**changes)).encode()).problem is problem


def test_missing_field_is_refused() -> None:
    job = _job()
    del job["queued_at"]

    assert _problem_of(json.dumps(job).encode()).problem is JobProblem.WRONG_FIELDS


def test_errors_carry_the_ids_that_were_valid_on_their_own() -> None:
    error = _problem_of(json.dumps(_job(url="ftp://files.example.test/")).encode())

    assert error.capture_id == CAPTURE_ID
    assert error.candidate_id == CANDIDATE_ID


def test_errors_leave_out_invalid_ids() -> None:
    error = _problem_of(json.dumps(_job(capture_id="nope", url="ftp://files.example.test/")).encode())

    assert error.capture_id is None
    assert error.candidate_id == CANDIDATE_ID


def test_read_refuses_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(InvalidJobError) as raised:
        CaptureJob.read(tmp_path / "job.json")

    assert raised.value.problem is JobProblem.UNREADABLE


def test_read_refuses_an_oversized_file(tmp_path: Path) -> None:
    job_file = tmp_path / "job.json"
    job_file.write_bytes(b" " * (MAX_JOB_FILE_BYTES + 1))

    with pytest.raises(InvalidJobError) as raised:
        CaptureJob.read(job_file)

    assert raised.value.problem is JobProblem.TOO_LARGE


def test_read_reads_a_job_file(tmp_path: Path) -> None:
    job_file = tmp_path / "job.json"
    job_file.write_text(json.dumps(_job()), encoding="utf-8")

    assert CaptureJob.read(job_file).capture_id == CAPTURE_ID


@given(st.binary(max_size=300))
def test_parse_json_never_fails_with_anything_but_invalid_job_error(raw: bytes) -> None:
    with contextlib.suppress(InvalidJobError):
        CaptureJob.parse_json(raw)
