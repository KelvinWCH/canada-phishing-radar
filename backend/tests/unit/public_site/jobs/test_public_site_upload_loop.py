from typing import Final

import pytest

from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.common.models.job_run import JobRun, JobState
from phishing_radar.public_site.jobs.live_activity_upload import LiveActivityUpload
from phishing_radar.public_site.jobs.public_site_upload_loop import PublicSiteUploadLoop
from phishing_radar.public_site.jobs.upload_public_site_job import UploadPublicSiteJob
from phishing_radar.public_site.models.public_bucket_limit import PublicBucketLimit
from tests.examples.public_file_examples import make_file_set, make_json_file
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_public_site_files import FakePublicSiteFiles
from tests.fakes.in_memory_public_bucket import InMemoryPublicBucket
from tests.fakes.in_memory_record_store import InMemoryRecordStore

RETRY_SECONDS: Final = 300.0
RESYNC_SECONDS: Final = 3600.0


class _Setup:
    def __init__(self) -> None:
        self.clock = FakeClock()
        self.files = FakePublicSiteFiles(make_file_set(), live_activity_file=make_json_file("live.json"))
        self.bucket = InMemoryPublicBucket()
        self.job_runs: InMemoryRecordStore[JobRun] = InMemoryRecordStore(lambda run: run.started_at)
        self.sleeps: list[float] = []
        self.loop = PublicSiteUploadLoop(
            files=self.files,
            upload_job=UploadPublicSiteJob(files=self.files, bucket=self.bucket, limit=PublicBucketLimit()),
            live_activity_upload=LiveActivityUpload(files=self.files, bucket=self.bucket),
            job_run_store=self.job_runs,
            clock=self.clock,
            sleep=self.sleeps.append,
            tick_seconds=30.0,
            retry_seconds=RETRY_SECONDS,
            resync_seconds=RESYNC_SECONDS,
        )


def test_run_once_uploads_live_activity_then_the_publish_and_records_the_run() -> None:
    setup = _Setup()

    run = setup.loop.run_once()

    assert run is not None
    assert run.state is JobState.OK
    assert setup.bucket.put_keys[0] == "live.json"
    assert "manifest.json" in setup.bucket.put_keys
    assert setup.job_runs.find_all() == [run]


def test_run_once_skips_the_upload_until_a_new_publish_appears() -> None:
    setup = _Setup()
    setup.loop.run_once()
    setup.clock.advance(60)

    unchanged = setup.loop.run_once()
    setup.files.fingerprint = "second"
    changed = setup.loop.run_once()

    assert unchanged is None
    assert changed is not None
    assert len(setup.job_runs.find_all()) == 2


def test_run_once_uploads_again_every_resync_period() -> None:
    setup = _Setup()
    setup.loop.run_once()
    setup.clock.advance(RESYNC_SECONDS - 1)
    before = setup.loop.run_once()
    setup.clock.advance(1)

    after = setup.loop.run_once()

    assert before is None
    assert after is not None


def test_run_once_retries_a_failed_upload_only_after_the_retry_wait() -> None:
    setup = _Setup()
    setup.files.error = InvalidValueError("candidates.json doesn't match the contract")
    failed = setup.loop.run_once()
    setup.files.error = None
    setup.files.fingerprint = "second"
    setup.clock.advance(RETRY_SECONDS - 1)
    too_soon = setup.loop.run_once()
    setup.clock.advance(1)

    retried = setup.loop.run_once()

    assert failed is not None
    assert failed.state is JobState.FAILED
    assert too_soon is None
    assert retried is not None
    assert retried.state is JobState.OK


def test_run_once_carries_on_with_the_publish_when_live_activity_fails() -> None:
    setup = _Setup()
    setup.bucket.failing_keys.add("live.json")

    run = setup.loop.run_once()

    assert run is not None
    assert run.state is JobState.OK


def test_run_once_does_nothing_before_the_first_publish() -> None:
    setup = _Setup()
    setup.files.fingerprint = None

    assert setup.loop.run_once() is None
    assert setup.files.read_count == 0


def test_run_forever_ticks_until_asked_to_stop_and_survives_a_failing_tick() -> None:
    setup = _Setup()
    stop_answers = iter([False, False, True])
    setup.files.fingerprint_error = OSError("disk unplugged")
    setup.loop.run_forever(should_stop=lambda: next(stop_answers))

    assert setup.sleeps == [30.0, 30.0]


def test_loop_refuses_timings_that_are_not_positive() -> None:
    setup = _Setup()

    with pytest.raises(ConfigurationError):
        PublicSiteUploadLoop(
            files=setup.files,
            upload_job=UploadPublicSiteJob(files=setup.files, bucket=setup.bucket, limit=PublicBucketLimit()),
            live_activity_upload=LiveActivityUpload(files=setup.files, bucket=setup.bucket),
            job_run_store=setup.job_runs,
            clock=setup.clock,
            tick_seconds=0.0,
        )
