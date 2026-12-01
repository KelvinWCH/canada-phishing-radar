from enum import StrEnum

from captures.capture_id import CandidateId, CaptureId


class CaptureError(Exception):
    """Base class for every error the capture code raises on purpose."""


class InvalidValueError(CaptureError):
    """A value broke a rule, such as a naive datetime or an over-long title."""


class InvalidUrlError(InvalidValueError):
    """A URL or host broke a rule: wrong scheme, no host, or text a browser might read differently."""


class JobProblem(StrEnum):
    """What can be wrong with a job file."""

    UNREADABLE = "job file cannot be read"
    TOO_LARGE = "job file is too large"
    NOT_JSON = "job file is not valid JSON"
    NOT_AN_OBJECT = "job file must hold a JSON object"
    DUPLICATE_FIELD = "job file repeats a field"
    WRONG_FIELDS = "job file must have exactly the five job fields"
    UNSUPPORTED_SCHEMA_VERSION = "schema_version must be 1"
    INVALID_CAPTURE_ID = "capture_id must be 16 lowercase hex characters"
    INVALID_CANDIDATE_ID = "candidate_id must be 12 lowercase hex characters"
    INVALID_URL = "url must be a valid http or https address"
    INVALID_QUEUED_AT = "queued_at must be an ISO 8601 UTC time ending in Z"


class InvalidJobError(CaptureError):
    """The job file is missing, too large, not JSON, or breaks the job format."""

    def __init__(
        self,
        problem: JobProblem,
        *,
        capture_id: CaptureId | None = None,
        candidate_id: CandidateId | None = None,
    ) -> None:
        super().__init__(problem.value)
        self.problem = problem
        self.capture_id = capture_id
        self.candidate_id = candidate_id


class DeadlineReachedError(CaptureError):
    """The capture ran out of time before a step could start."""


class ResultNotWrittenError(CaptureError):
    """A file could not be written to the output folder."""
