from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.validation import require_utc

MAX_MESSAGE_LENGTH: Final = 200


class JobState(StrEnum):
    """How a job's latest run went."""

    OK = "ok"
    FAILED = "failed"
    RUNNING = "running"
    NEVER = "never"


class SourceState(StrEnum):
    """How the latest fetch of a source went."""

    OK = "ok"
    FAILED = "failed"
    SKIPPED = "skipped"
    NEVER = "never"


def _check_message(message: str | None) -> None:
    if message is not None and len(message) > MAX_MESSAGE_LENGTH:
        raise InvalidValueError(f"message is longer than {MAX_MESSAGE_LENGTH} characters")


@dataclass(frozen=True, slots=True, kw_only=True)
class JobOutcome:
    """What one finished job run did: how many items it handled, and an optional short note."""

    item_count: int
    message: str | None = None

    def __post_init__(self) -> None:
        if self.item_count < 0:
            raise InvalidValueError("item count can't be negative")
        _check_message(self.message)


@dataclass(frozen=True, slots=True, kw_only=True)
class JobRun:
    """One run of one pipeline job: when it ran, how it ended and how many items it handled."""

    job_name: str
    state: JobState
    started_at: datetime
    finished_at: datetime | None
    item_count: int | None
    message: str | None

    def __post_init__(self) -> None:
        if not self.job_name.strip():
            raise InvalidValueError("job name must not be empty")
        require_utc(self.started_at, field_name="started_at")
        if self.finished_at is not None:
            require_utc(self.finished_at, field_name="finished_at")
            if self.finished_at < self.started_at:
                raise InvalidValueError("a job can't finish before it starts")
        if self.item_count is not None and self.item_count < 0:
            raise InvalidValueError("item count can't be negative")
        _check_message(self.message)

    @property
    def duration_seconds(self) -> float | None:
        if self.finished_at is None:
            return None
        return (self.finished_at - self.started_at).total_seconds()


@dataclass(frozen=True, slots=True, kw_only=True)
class SourceFetch:
    """One fetch of one external source, such as a phishing feed."""

    source_id: str
    state: SourceState
    fetched_at: datetime
    item_count: int
    skipped_line_count: int
    message: str | None

    def __post_init__(self) -> None:
        if not self.source_id.strip():
            raise InvalidValueError("source id must not be empty")
        require_utc(self.fetched_at, field_name="fetched_at")
        if self.item_count < 0 or self.skipped_line_count < 0:
            raise InvalidValueError("counts can't be negative")
        _check_message(self.message)
