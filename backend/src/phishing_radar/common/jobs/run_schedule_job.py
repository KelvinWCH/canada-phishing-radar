import logging
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.jobs.failure_description import describe_failure
from phishing_radar.common.models.job_run import JobRun, JobState
from phishing_radar.storage.interfaces.record_store import RecordStore

HISTORY_DAYS: Final = 30
DEFAULT_IDLE_SECONDS: Final = 20.0

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True, kw_only=True)
class ScheduledJob:
    """A job, how often it runs, and how soon it is retried after a failure."""

    job: Job
    interval_seconds: float
    retry_seconds: float


class RunScheduleJob:
    """Loops over the scheduled jobs in order."""

    def __init__(
        self,
        *,
        scheduled_jobs: Sequence[ScheduledJob],
        job_run_store: RecordStore[JobRun],
        clock: Clock,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._scheduled_jobs = tuple(scheduled_jobs)
        self._job_run_store = job_run_store
        self._clock = clock
        self._sleep = sleep
        self._last_attempt_by_job_name: dict[str, JobRun] = {}
        self._last_success_at_by_job_name: dict[str, datetime] = {}
        self._has_loaded_history = False

    def run_due_jobs(self) -> list[JobRun]:
        self._load_history_once()
        runs: list[JobRun] = []
        for scheduled_job in self._scheduled_jobs:
            if self._is_due(scheduled_job):
                runs.append(self._run(scheduled_job.job))
        return runs

    def run_forever(
        self, *, should_stop: Callable[[], bool] = lambda: False, idle_seconds: float = DEFAULT_IDLE_SECONDS
    ) -> None:
        while not should_stop():
            self.run_due_jobs()
            self._sleep(idle_seconds)

    def _is_due(self, scheduled_job: ScheduledJob) -> bool:
        last_attempt = self._last_attempt_by_job_name.get(scheduled_job.job.name)
        if last_attempt is None:
            return True
        if last_attempt.state is JobState.FAILED:
            wait_seconds = scheduled_job.retry_seconds
        else:
            wait_seconds = scheduled_job.interval_seconds
        return self._clock.now() - last_attempt.started_at >= timedelta(seconds=wait_seconds)

    def _run(self, job: Job) -> JobRun:
        started_at = self._clock.now()
        logger.info("job %s started", job.name)
        try:
            outcome = job.run(last_success_at=self._last_success_at_by_job_name.get(job.name))
        except Exception as error:
            logger.exception("job %s failed", job.name)
            run = JobRun(
                job_name=job.name,
                state=JobState.FAILED,
                started_at=started_at,
                finished_at=self._clock.now(),
                item_count=None,
                message=describe_failure(error),
            )
        else:
            run = JobRun(
                job_name=job.name,
                state=JobState.OK,
                started_at=started_at,
                finished_at=self._clock.now(),
                item_count=outcome.item_count,
                message=outcome.message,
            )
            self._last_success_at_by_job_name[job.name] = started_at
            logger.info("job %s finished: %d items", job.name, outcome.item_count)
        self._last_attempt_by_job_name[job.name] = run
        self._job_run_store.save([run])
        return run

    def _load_history_once(self) -> None:
        if self._has_loaded_history:
            return
        self._has_loaded_history = True
        since = self._clock.now() - timedelta(days=HISTORY_DAYS)
        for run in sorted(self._job_run_store.find_since(since), key=lambda run: run.started_at):
            self._last_attempt_by_job_name[run.job_name] = run
            if run.state is JobState.OK:
                self._last_success_at_by_job_name[run.job_name] = run.started_at
