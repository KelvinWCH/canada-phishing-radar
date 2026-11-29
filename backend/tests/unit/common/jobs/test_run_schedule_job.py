from datetime import timedelta

from phishing_radar.common.jobs.run_schedule_job import RunScheduleJob, ScheduledJob
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.common.models.job_run import JobRun, JobState
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_job import FakeJob
from tests.fakes.in_memory_record_store import InMemoryRecordStore

HOUR_SECONDS = 3600.0
RETRY_SECONDS = 300.0


def _store() -> InMemoryRecordStore[JobRun]:
    return InMemoryRecordStore(lambda run: run.started_at)


def _schedule(clock: FakeClock, store: InMemoryRecordStore[JobRun], *jobs: FakeJob) -> RunScheduleJob:
    return RunScheduleJob(
        scheduled_jobs=[
            ScheduledJob(job=job, interval_seconds=HOUR_SECONDS, retry_seconds=RETRY_SECONDS) for job in jobs
        ],
        job_run_store=store,
        clock=clock,
        sleep=lambda _seconds: None,
    )


def test_first_pass_runs_every_job_in_order_and_saves_runs() -> None:
    clock = FakeClock()
    store = _store()
    order: list[str] = []
    first = FakeJob("collect-feeds", item_count=3, on_run=lambda: order.append("collect-feeds"))
    second = FakeJob("publish", item_count=1, on_run=lambda: order.append("publish"))

    runs = _schedule(clock, store, first, second).run_due_jobs()

    assert order == ["collect-feeds", "publish"]
    assert [run.job_name for run in runs] == ["collect-feeds", "publish"]
    assert [run.item_count for run in runs] == [3, 1]
    assert all(run.state is JobState.OK for run in runs)
    assert store.find_all() == runs


def test_job_waits_for_its_interval_before_running_again() -> None:
    clock = FakeClock()
    job = FakeJob("collect-feeds")
    schedule = _schedule(clock, _store(), job)
    schedule.run_due_jobs()

    clock.advance(HOUR_SECONDS - 1)
    assert schedule.run_due_jobs() == []
    clock.advance(1)
    assert len(schedule.run_due_jobs()) == 1
    assert job.run_count == 2


def test_job_gets_the_start_of_its_last_successful_run() -> None:
    clock = FakeClock()
    job = FakeJob("find-lookalikes")
    schedule = _schedule(clock, _store(), job)
    first_start = clock.now()
    schedule.run_due_jobs()
    clock.advance(HOUR_SECONDS)
    schedule.run_due_jobs()

    assert job.last_success_ats == [None, first_start]


def test_failing_job_is_recorded_retried_sooner_and_does_not_stop_the_others() -> None:
    clock = FakeClock()
    store = _store()
    failing = FakeJob("collect-feeds", error=SourceUnavailableError("every feed failed"))
    healthy = FakeJob("publish")
    schedule = _schedule(clock, store, failing, healthy)

    runs = schedule.run_due_jobs()

    assert [run.state for run in runs] == [JobState.FAILED, JobState.OK]
    assert runs[0].message == "SourceUnavailableError: every feed failed"
    assert runs[0].item_count is None
    clock.advance(RETRY_SECONDS)
    assert [run.job_name for run in schedule.run_due_jobs()] == ["collect-feeds"]


def test_failed_run_does_not_move_last_success_forward() -> None:
    clock = FakeClock()
    job = FakeJob("find-lookalikes")
    schedule = _schedule(clock, _store(), job)
    first_start = clock.now()
    schedule.run_due_jobs()
    job.error = RuntimeError("disk full")
    clock.advance(HOUR_SECONDS)
    schedule.run_due_jobs()
    job.error = None
    clock.advance(RETRY_SECONDS)
    schedule.run_due_jobs()

    assert job.last_success_ats == [None, first_start, first_start]


def test_saved_runs_decide_what_is_due_after_a_restart() -> None:
    clock = FakeClock()
    store = _store()
    _schedule(clock, store, FakeJob("collect-feeds"), FakeJob("publish")).run_due_jobs()
    earlier_start = clock.now()
    clock.advance(HOUR_SECONDS / 2)

    collect = FakeJob("collect-feeds")
    publish = FakeJob("publish")
    restarted = _schedule(clock, store, collect, publish)

    assert restarted.run_due_jobs() == []
    clock.advance(HOUR_SECONDS / 2)
    restarted.run_due_jobs()
    assert collect.last_success_ats == [earlier_start]


def test_saved_failure_is_retried_after_the_retry_interval_after_a_restart() -> None:
    clock = FakeClock()
    store = _store()
    _schedule(clock, store, FakeJob("collect-feeds", error=RuntimeError("down"))).run_due_jobs()
    clock.advance(RETRY_SECONDS)

    collect = FakeJob("collect-feeds")
    _schedule(clock, store, collect).run_due_jobs()

    assert collect.last_success_ats == [None]


def test_run_forever_runs_until_asked_to_stop() -> None:
    clock = FakeClock()
    job = FakeJob("collect-feeds")
    sleeps: list[float] = []

    def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock.advance(HOUR_SECONDS)

    schedule = RunScheduleJob(
        scheduled_jobs=[ScheduledJob(job=job, interval_seconds=HOUR_SECONDS, retry_seconds=RETRY_SECONDS)],
        job_run_store=_store(),
        clock=clock,
        sleep=sleep,
    )
    schedule.run_forever(should_stop=lambda: job.run_count >= 3, idle_seconds=7.0)

    assert job.run_count == 3
    assert sleeps == [7.0, 7.0, 7.0]


def test_old_runs_outside_the_history_window_are_ignored() -> None:
    clock = FakeClock()
    store = _store()
    _schedule(clock, store, FakeJob("collect-feeds")).run_due_jobs()
    clock.advance(timedelta(days=31).total_seconds())

    collect = FakeJob("collect-feeds")
    _schedule(clock, store, collect).run_due_jobs()

    assert collect.last_success_ats == [None]
