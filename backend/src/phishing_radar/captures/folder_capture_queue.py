import hashlib
import logging
import os
import re
import stat
import uuid
from collections.abc import Iterator
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Final, override

from pydantic import BaseModel, ConfigDict, ValidationError

from phishing_radar.candidates.models.candidate import CandidateId, parse_candidate_id
from phishing_radar.captures.capture_result import PAGE_STATUSES, SCREENSHOT_FILE_NAME, CaptureResult
from phishing_radar.captures.interfaces.capture_queue import CaptureQueue
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.common.models.validation import require_utc
from phishing_radar.evidence.models.evidence import (
    CaptureId,
    PageCodeRecord,
    PageRecord,
    PageVisitRecord,
    parse_capture_id,
)
from phishing_radar.evidence.screenshot_image import MAX_SCREENSHOT_BYTES, ScreenshotImage
from phishing_radar.evidence.utc_timestamp import format_utc_timestamp, parse_utc_timestamp

JOB_SCHEMA_VERSION: Final = 1
JOB_FILE_SUFFIX: Final = ".json"
RESULT_FILE_NAME: Final = "result.json"
CAPTURE_INTERVAL: Final = timedelta(hours=24)
MAX_CLOCK_SKEW: Final = timedelta(hours=1)
RESULT_FOLDER_CHANGE_MARGIN: Final = timedelta(hours=1)
MAX_JOB_WAIT_DAYS: Final = 14
MAX_URL_LENGTH: Final = 2000
MAX_JOB_BYTES: Final = 16_000
MAX_RESULT_BYTES: Final = 64_000
JOB_FILE_MODE: Final = 0o644
_CAPTURE_ID_LENGTH: Final = 16
_CAPTURE_ID_PATTERN: Final = re.compile(r"[0-9a-f]{16}")
_JOB_FILE_NAME_PATTERN: Final = re.compile(r"[0-9a-f]{16}\.json")
_READ_CHUNK_BYTES: Final = 65_536

_LOGGER: Final = logging.getLogger(__name__)


def capture_id_for(candidate_id: CandidateId, day: date) -> CaptureId:
    """The capture id for a candidate on one UTC day, so a candidate gets at most one capture a day."""
    digest = hashlib.sha256(f"{candidate_id}:{day.isoformat()}".encode("ascii")).hexdigest()
    return CaptureId(digest[:_CAPTURE_ID_LENGTH])


class _CaptureJobFile(BaseModel):
    """A job file, schema version 1."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    schema_version: int
    capture_id: str
    candidate_id: str
    url: str
    queued_at: str


class FolderCaptureQueue(CaptureQueue):
    """A capture queue kept as files in two folders that the pipeline and the sandbox container share."""

    def __init__(
        self,
        queue_folder: Path,
        results_folder: Path,
        clock: Clock,
        *,
        published_screenshots_folder: Path | None = None,
    ) -> None:
        self._queue_folder = queue_folder
        self._results_folder = results_folder
        self._clock = clock
        self._published_screenshots_folder = published_screenshots_folder
        self._skipped_result_count = 0

    @property
    def skipped_result_count(self) -> int:
        return self._skipped_result_count

    @override
    def enqueue(self, candidate_id: CandidateId, url: Url) -> CaptureId | None:
        parse_candidate_id(candidate_id)
        url_text = str(url)
        if len(url_text) > MAX_URL_LENGTH:
            raise InvalidValueError(f"capture URL is longer than {MAX_URL_LENGTH} characters")
        now = self._clock.now()
        if self._has_recent_capture(candidate_id, now):
            return None
        capture_id = capture_id_for(candidate_id, now.date())
        job = _CaptureJobFile(
            schema_version=JOB_SCHEMA_VERSION,
            capture_id=capture_id,
            candidate_id=candidate_id,
            url=url_text,
            queued_at=format_utc_timestamp(now),
        )
        self._write_job(capture_id, job.model_dump_json().encode("utf-8"))
        return capture_id

    @override
    def count_pending_jobs(self) -> int:
        return len(self._pending_capture_ids())

    @override
    def find_pending_candidate_ids(self) -> frozenset[CandidateId]:
        candidate_ids: set[CandidateId] = set()
        for capture_id in self._pending_capture_ids():
            job = self._read_job(capture_id)
            if job is None or job.capture_id != capture_id:
                continue
            try:
                candidate_ids.add(parse_candidate_id(job.candidate_id))
            except InvalidValueError:
                continue
        return frozenset(candidate_ids)

    @override
    def find_finished_pages(self, since: datetime) -> list[PageRecord]:
        require_utc(since, field_name="since")
        page_records = [
            self._page_record(result)
            for result in self._read_results(since)
            if result.finished_at >= since and result.status in PAGE_STATUSES
        ]
        return sorted(
            page_records, key=lambda page_record: (page_record.captured_at, page_record.candidate_id)
        )

    @override
    def find_finished_page_codes(self, since: datetime) -> list[PageCodeRecord]:
        require_utc(since, field_name="since")
        page_code_records = [
            page_code_record
            for result in self._read_results(since)
            if result.finished_at >= since and result.status in PAGE_STATUSES
            if (page_code_record := _page_code_record(result)) is not None
        ]
        return sorted(page_code_records, key=lambda record: (record.captured_at, record.candidate_id))

    @override
    def find_finished_page_visits(self, since: datetime) -> list[PageVisitRecord]:
        require_utc(since, field_name="since")
        page_visit_records = [
            page_visit_record
            for result in self._read_results(since)
            if result.finished_at >= since and result.status in PAGE_STATUSES
            if (page_visit_record := _page_visit_record(result)) is not None
        ]
        return sorted(page_visit_records, key=lambda record: (record.captured_at, record.candidate_id))

    @override
    def count_finished_since(self, since: datetime) -> int:
        require_utc(since, field_name="since")
        return sum(1 for result in self._read_results(since) if result.finished_at >= since)

    @override
    def read_screenshot(self, capture_id: CaptureId) -> bytes | None:
        checked_capture_id = parse_capture_id(capture_id)
        capture_folder = self._results_folder / checked_capture_id
        if capture_folder.exists(follow_symlinks=False):
            screenshot = self._load_screenshot(checked_capture_id)
        else:
            screenshot = self._load_published_screenshot(checked_capture_id)
        return None if screenshot is None else screenshot.encode_pixels_only()

    def find_screenshot_path(self, capture_id: CaptureId) -> Path | None:
        checked_capture_id = parse_capture_id(capture_id)
        if self._load_screenshot(checked_capture_id) is None:
            return None
        return self._results_folder / checked_capture_id / SCREENSHOT_FILE_NAME

    def _has_recent_capture(self, candidate_id: CandidateId, now: datetime) -> bool:
        today = now.date()
        todays_capture_id = capture_id_for(candidate_id, today)
        if self._job_path(todays_capture_id).exists(follow_symlinks=False) or (
            self._results_folder / todays_capture_id
        ).exists(follow_symlinks=False):
            return True
        yesterdays_capture_id = capture_id_for(candidate_id, today - timedelta(days=1))
        return any(
            moment is None or now - moment < CAPTURE_INTERVAL
            for moment in self._activity_times(yesterdays_capture_id)
        )

    def _activity_times(self, capture_id: CaptureId) -> Iterator[datetime | None]:
        if self._job_path(capture_id).exists(follow_symlinks=False):
            yield self._read_queued_at(capture_id)
        if (self._results_folder / capture_id).exists(follow_symlinks=False):
            try:
                result = self._read_result(capture_id)
            except InvalidValueError:
                result = None
            yield None if result is None else result.finished_at

    def _read_queued_at(self, capture_id: CaptureId) -> datetime | None:
        job = self._read_job(capture_id)
        if job is None:
            return None
        try:
            return parse_utc_timestamp(job.queued_at)
        except InvalidValueError:
            return None

    def _read_job(self, capture_id: CaptureId) -> _CaptureJobFile | None:
        try:
            raw = _read_untrusted_file(
                self._queue_folder, self._job_path(capture_id).name, max_bytes=MAX_JOB_BYTES
            )
            return None if raw is None else _CaptureJobFile.model_validate_json(raw)
        except (InvalidValueError, ValidationError):
            return None

    def _pending_capture_ids(self) -> list[CaptureId]:
        try:
            with os.scandir(self._queue_folder) as entries:
                names = [entry.name for entry in entries]
        except FileNotFoundError:
            return []
        return sorted(
            CaptureId(name.removesuffix(JOB_FILE_SUFFIX))
            for name in names
            if _JOB_FILE_NAME_PATTERN.fullmatch(name)
        )

    def _write_job(self, capture_id: CaptureId, job_bytes: bytes) -> None:
        self._queue_folder.mkdir(parents=True, exist_ok=True)
        temporary_path = self._queue_folder / f".{capture_id}.{uuid.uuid4().hex}.tmp"
        try:
            with temporary_path.open("xb") as handle:
                handle.write(job_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            temporary_path.chmod(JOB_FILE_MODE)
            temporary_path.replace(self._job_path(capture_id))
        finally:
            temporary_path.unlink(missing_ok=True)

    def _job_path(self, capture_id: CaptureId) -> Path:
        return self._queue_folder / f"{capture_id}{JOB_FILE_SUFFIX}"

    def _read_results(self, since: datetime) -> list[CaptureResult]:
        changed_since_timestamp = since.timestamp() - RESULT_FOLDER_CHANGE_MARGIN.total_seconds()
        results: list[CaptureResult] = []
        skipped_count = 0
        for capture_id in self._capture_ids_in_results_folder(changed_since_timestamp):
            try:
                result = self._read_result(capture_id)
            except InvalidValueError as error:
                skipped_count += 1
                _LOGGER.warning("skipped sandbox result %s: %s", capture_id, error)
                continue
            if result is not None:
                results.append(result)
        self._skipped_result_count = skipped_count
        return results

    def _read_result(self, capture_id: CaptureId) -> CaptureResult | None:
        raw = _read_untrusted_file(
            self._results_folder / capture_id, RESULT_FILE_NAME, max_bytes=MAX_RESULT_BYTES
        )
        if raw is None:
            return None
        result = CaptureResult.parse_json(raw)
        if result.capture_id != capture_id:
            raise InvalidValueError("result.json names a different capture than its folder")
        if result.finished_at > self._clock.now() + MAX_CLOCK_SKEW:
            raise InvalidValueError("result.json says the capture finishes in the future")
        if not _is_capture_of(result.candidate_id, capture_id, result.finished_at.date()):
            raise InvalidValueError("result.json names a candidate that wasn't queued under this capture id")
        return result

    def _capture_ids_in_results_folder(self, changed_since_timestamp: float) -> list[CaptureId]:
        try:
            with os.scandir(self._results_folder) as entries:
                names = [
                    entry.name
                    for entry in entries
                    if _CAPTURE_ID_PATTERN.fullmatch(entry.name)
                    and _changed_at_or_after(entry, changed_since_timestamp)
                ]
        except FileNotFoundError:
            return []
        return sorted(CaptureId(name) for name in names)

    def _page_record(self, result: CaptureResult) -> PageRecord:
        screenshot = self._load_screenshot(result.capture_id) if result.has_screenshot else None
        perceptual_hash = result.perceptual_hash
        if perceptual_hash is None and screenshot is not None:
            perceptual_hash = screenshot.perceptual_hash
        return PageRecord(
            candidate_id=result.candidate_id,
            captured_at=result.finished_at,
            title=result.title,
            final_url=result.final_url,
            has_login_form=result.has_login_form,
            form_action_domain_names=result.form_action_domain_names,
            html_sha256=result.html_sha256,
            perceptual_hash=perceptual_hash,
            capture_id=result.capture_id if screenshot is not None else None,
        )

    def _load_screenshot(self, capture_id: CaptureId) -> ScreenshotImage | None:
        try:
            raw = _read_untrusted_file(
                self._results_folder / capture_id, SCREENSHOT_FILE_NAME, max_bytes=MAX_SCREENSHOT_BYTES
            )
            return None if raw is None else ScreenshotImage.parse(raw)
        except InvalidValueError as error:
            _LOGGER.warning("ignored the screenshot of sandbox capture %s: %s", capture_id, error)
            return None

    def _load_published_screenshot(self, capture_id: CaptureId) -> ScreenshotImage | None:
        if self._published_screenshots_folder is None:
            return None
        try:
            raw = _read_untrusted_file(
                self._published_screenshots_folder, f"{capture_id}.png", max_bytes=MAX_SCREENSHOT_BYTES
            )
            return None if raw is None else ScreenshotImage.parse(raw)
        except InvalidValueError as error:
            _LOGGER.warning("ignored the published screenshot of sandbox capture %s: %s", capture_id, error)
            return None


def _changed_at_or_after(entry: os.DirEntry[str], timestamp: float) -> bool:
    try:
        return entry.stat(follow_symlinks=False).st_mtime >= timestamp
    except FileNotFoundError:
        return False


def _is_capture_of(candidate_id: CandidateId, capture_id: CaptureId, finished_on: date) -> bool:
    return any(
        capture_id_for(candidate_id, finished_on - timedelta(days=days_waited)) == capture_id
        for days_waited in range(MAX_JOB_WAIT_DAYS + 1)
    )


def _page_visit_record(result: CaptureResult) -> PageVisitRecord | None:
    if not result.has_page_visit:
        return None
    return PageVisitRecord(
        candidate_id=result.candidate_id,
        capture_id=result.capture_id,
        captured_at=result.finished_at,
        redirect_steps=result.redirect_steps,
        site_builders=result.site_builders,
    )


def _page_code_record(result: CaptureResult) -> PageCodeRecord | None:
    if result.loaded_from_domain_names is None:
        return None
    return PageCodeRecord(
        candidate_id=result.candidate_id,
        capture_id=result.capture_id,
        captured_at=result.finished_at,
        signs=result.page_code_signs,
        loaded_from_domain_names=result.loaded_from_domain_names,
    )


def _read_untrusted_file(folder: Path, file_name: str, *, max_bytes: int) -> bytes | None:
    try:
        folder_descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise InvalidValueError("not a plain folder") from error
    try:
        return _read_file_in_folder(folder_descriptor, file_name, max_bytes=max_bytes)
    finally:
        os.close(folder_descriptor)


def _read_file_in_folder(folder_descriptor: int, file_name: str, *, max_bytes: int) -> bytes | None:
    try:
        file_descriptor = os.open(
            file_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder_descriptor
        )
    except FileNotFoundError:
        return None
    except OSError as error:
        raise InvalidValueError(f"{file_name} can't be opened as a plain file") from error
    try:
        file_status = os.fstat(file_descriptor)
        if not stat.S_ISREG(file_status.st_mode):
            raise InvalidValueError(f"{file_name} is not a regular file")
        if file_status.st_size > max_bytes:
            raise InvalidValueError(f"{file_name} is over {max_bytes} bytes")
        return _read_at_most(file_descriptor, file_name, max_bytes=max_bytes)
    finally:
        os.close(file_descriptor)


def _read_at_most(file_descriptor: int, file_name: str, *, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total_bytes = 0
    while chunk := os.read(file_descriptor, min(_READ_CHUNK_BYTES, max_bytes + 1 - total_bytes)):
        chunks.append(chunk)
        total_bytes += len(chunk)
        if total_bytes > max_bytes:
            raise InvalidValueError(f"{file_name} is over {max_bytes} bytes")
    return b"".join(chunks)
