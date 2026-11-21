import logging
from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.jobs.failure_description import describe_failure
from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.common.models.job_run import JobOutcome, SourceFetch, SourceState
from phishing_radar.regulators.interfaces.regulator_warning_feed import RegulatorWarningFeed
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning
from phishing_radar.storage.interfaces.record_store import RecordStore

COLLECT_REGULATOR_WARNINGS_JOB_NAME: Final = "collect-regulator-warnings"

logger = logging.getLogger(__name__)


class CollectRegulatorWarningsJob(Job):
    """Fetches each regulator feed on its own and stores each warning once, keyed by its URL."""

    def __init__(
        self,
        *,
        feed_by_source_id: Mapping[str, RegulatorWarningFeed],
        regulator_warning_store: RecordStore[RegulatorWarning],
        source_fetch_store: RecordStore[SourceFetch],
        clock: Clock,
    ) -> None:
        self._feed_by_source_id = dict(feed_by_source_id)
        self._regulator_warning_store = regulator_warning_store
        self._source_fetch_store = source_fetch_store
        self._clock = clock
        self._stored_warning_ids: set[str] | None = None

    @property
    @override
    def name(self) -> str:
        return COLLECT_REGULATOR_WARNINGS_JOB_NAME

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        new_warning_count = 0
        failed_source_ids: list[str] = []
        for source_id, feed in self._feed_by_source_id.items():
            try:
                warnings = feed.fetch_regulator_warnings()
            except Exception as error:
                logger.exception("regulator feed %s failed", source_id)
                self._record_fetch(
                    source_id, SourceState.FAILED, item_count=0, message=describe_failure(error)
                )
                failed_source_ids.append(source_id)
                continue
            new_warnings = self._keep_new(warnings)
            self._regulator_warning_store.save(new_warnings)
            self._record_fetch(
                source_id, SourceState.OK, item_count=len(warnings), message=f"{len(new_warnings)} new"
            )
            new_warning_count += len(new_warnings)
        if self._feed_by_source_id and len(failed_source_ids) == len(self._feed_by_source_id):
            raise SourceUnavailableError(f"every regulator feed failed: {', '.join(failed_source_ids)}")
        return JobOutcome(item_count=new_warning_count)

    def _keep_new(self, warnings: list[RegulatorWarning]) -> list[RegulatorWarning]:
        if self._stored_warning_ids is None:
            self._stored_warning_ids = {
                warning.warning_id for warning in self._regulator_warning_store.find_all()
            }
        new_warnings: list[RegulatorWarning] = []
        for warning in warnings:
            if warning.warning_id not in self._stored_warning_ids:
                self._stored_warning_ids.add(warning.warning_id)
                new_warnings.append(warning)
        return new_warnings

    def _record_fetch(self, source_id: str, state: SourceState, *, item_count: int, message: str) -> None:
        fetch = SourceFetch(
            source_id=source_id,
            state=state,
            fetched_at=self._clock.now(),
            item_count=item_count,
            skipped_line_count=0,
            message=message,
        )
        self._source_fetch_store.save([fetch])
