import logging
import time
from collections.abc import Callable
from typing import Final

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.jobs.failure_description import describe_failure
from phishing_radar.common.jobs.run_schedule_job import RunScheduleJob, ScheduledJob
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.common.models.job_run import JobRun, JobState
from phishing_radar.public_site.interfaces.public_site_files import PublicSiteFiles
from phishing_radar.public_site.jobs.live_activity_upload import LiveActivityUpload
from phishing_radar.storage.interfaces.record_store import RecordStore

DEFAULT_TICK_SECONDS: Final = 30.0
DEFAULT_RETRY_SECONDS: Final = 5 * 60.0
DEFAULT_RESYNC_SECONDS: Final = 6 * 3600.0

logger = logging.getLogger(__name__)


class PublicSiteUploadLoop:
    """Every tick uploads ``live.json`` if it changed, and the latest publish when an upload is due."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        files: PublicSiteFiles,
        upload_job: Job,
        live_activity_upload: LiveActivityUpload,
        job_run_store: RecordStore[JobRun],
        clock: Clock,
        sleep: Callable[[float], None] = time.sleep,
        tick_seconds: float = DEFAULT_TICK_SECONDS,
        retry_seconds: float = DEFAULT_RETRY_SECONDS,
        resync_seconds: float = DEFAULT_RESYNC_SECONDS,
    ) -> None:
        if min(tick_seconds, retry_seconds, resync_seconds) <= 0:
            raise ConfigurationError("the upload loop's timings must be positive numbers of seconds")
        self._files = files
        self._live_activity_upload = live_activity_upload
        self._clock = clock
        self._sleep = sleep
        self._tick_seconds = tick_seconds
        self._retry_seconds = retry_seconds
        self._resync_seconds = resync_seconds
        self._schedule = RunScheduleJob(
            scheduled_jobs=[ScheduledJob(job=upload_job, interval_seconds=0.0, retry_seconds=0.0)],
            job_run_store=job_run_store,
            clock=clock,
        )
        self._last_attempt: JobRun | None = None
        self._synced_fingerprint: str | None = None
        self._is_live_upload_failing = False

    def run_once(self) -> JobRun | None:
        self._upload_live_activity()
        fingerprint = self._files.find_publish_fingerprint()
        if fingerprint is None or not self._is_upload_due(fingerprint):
            return None
        runs = self._schedule.run_due_jobs()
        if not runs:
            return None
        run = runs[-1]
        self._last_attempt = run
        if run.state is JobState.OK:
            self._synced_fingerprint = fingerprint
        return run

    def run_forever(self, *, should_stop: Callable[[], bool]) -> None:
        while not should_stop():
            try:
                self.run_once()
            except Exception:
                logger.exception("public site upload tick failed")
            self._sleep(self._tick_seconds)

    def _is_upload_due(self, fingerprint: str) -> bool:
        last_attempt = self._last_attempt
        if last_attempt is None:
            return True
        elapsed_seconds = (self._clock.now() - last_attempt.started_at).total_seconds()
        if last_attempt.state is JobState.FAILED:
            return elapsed_seconds >= self._retry_seconds
        return fingerprint != self._synced_fingerprint or elapsed_seconds >= self._resync_seconds

    def _upload_live_activity(self) -> None:
        try:
            self._live_activity_upload.upload_if_changed()
        except Exception as error:
            if not self._is_live_upload_failing:
                logger.warning("live.json upload failing: %s", describe_failure(error))
            self._is_live_upload_failing = True
        else:
            if self._is_live_upload_failing:
                logger.info("live.json upload working again")
            self._is_live_upload_failing = False
