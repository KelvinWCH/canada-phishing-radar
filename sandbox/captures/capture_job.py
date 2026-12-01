import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, Self

from captures.capture_errors import InvalidJobError, InvalidUrlError, JobProblem
from captures.capture_id import CandidateId, CaptureId, is_candidate_id, is_capture_id
from captures.clock import is_utc
from captures.url import Url

JOB_SCHEMA_VERSION: Final = 1
MAX_JOB_FILE_BYTES: Final = 64 * 1024
JOB_FIELD_NAMES: Final = frozenset({"schema_version", "capture_id", "candidate_id", "url", "queued_at"})
_UTC_TIMESTAMP_PATTERN: Final = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,6})?Z"
)


class _DuplicateFieldError(ValueError):
    """A JSON object in the job file repeats a key."""


@dataclass(frozen=True, slots=True, kw_only=True)
class CaptureJob:
    """One page to capture, as queued by the pipeline in ``/job/job.json``."""

    capture_id: CaptureId
    candidate_id: CandidateId
    url: Url
    queued_at: datetime

    def __post_init__(self) -> None:
        if not is_utc(self.queued_at):
            raise InvalidJobError(JobProblem.INVALID_QUEUED_AT)

    @classmethod
    def read(cls, path: Path) -> Self:
        try:
            with path.open("rb") as file:
                raw = file.read(MAX_JOB_FILE_BYTES + 1)
        except OSError as error:
            raise InvalidJobError(JobProblem.UNREADABLE) from error
        if len(raw) > MAX_JOB_FILE_BYTES:
            raise InvalidJobError(JobProblem.TOO_LARGE)
        return cls.parse_json(raw)

    @classmethod
    def parse_json(cls, raw: bytes) -> Self:
        try:
            value: object = json.loads(raw, object_pairs_hook=_reject_duplicate_fields)
        except _DuplicateFieldError as error:
            raise InvalidJobError(JobProblem.DUPLICATE_FIELD) from error
        except ValueError as error:
            raise InvalidJobError(JobProblem.NOT_JSON) from error
        if not isinstance(value, dict):
            raise InvalidJobError(JobProblem.NOT_AN_OBJECT)
        fields: dict[str, object] = value
        capture_id = _find_capture_id(fields)
        candidate_id = _find_candidate_id(fields)

        def failure(problem: JobProblem) -> InvalidJobError:
            return InvalidJobError(problem, capture_id=capture_id, candidate_id=candidate_id)

        if set(fields) != JOB_FIELD_NAMES:
            raise failure(JobProblem.WRONG_FIELDS)
        schema_version = fields["schema_version"]
        if isinstance(schema_version, bool) or schema_version != JOB_SCHEMA_VERSION:
            raise failure(JobProblem.UNSUPPORTED_SCHEMA_VERSION)
        if capture_id is None:
            raise failure(JobProblem.INVALID_CAPTURE_ID)
        if candidate_id is None:
            raise failure(JobProblem.INVALID_CANDIDATE_ID)
        url = _parse_url(fields["url"])
        if url is None:
            raise failure(JobProblem.INVALID_URL)
        queued_at = _parse_queued_at(fields["queued_at"])
        if queued_at is None:
            raise failure(JobProblem.INVALID_QUEUED_AT)
        return cls(capture_id=capture_id, candidate_id=candidate_id, url=url, queued_at=queued_at)


def _reject_duplicate_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields: dict[str, object] = {}
    for key, value in pairs:
        if key in fields:
            raise _DuplicateFieldError(key)
        fields[key] = value
    return fields


def _find_capture_id(fields: dict[str, object]) -> CaptureId | None:
    raw = fields.get("capture_id")
    return CaptureId(raw) if isinstance(raw, str) and is_capture_id(raw) else None


def _find_candidate_id(fields: dict[str, object]) -> CandidateId | None:
    raw = fields.get("candidate_id")
    return CandidateId(raw) if isinstance(raw, str) and is_candidate_id(raw) else None


def _parse_url(raw: object) -> Url | None:
    if not isinstance(raw, str):
        return None
    try:
        return Url.parse(raw)
    except InvalidUrlError:
        return None


def _parse_queued_at(raw: object) -> datetime | None:
    if not isinstance(raw, str) or _UTC_TIMESTAMP_PATTERN.fullmatch(raw) is None:
        return None
    try:
        return datetime.fromisoformat(raw).astimezone(UTC)
    except ValueError:
        return None
