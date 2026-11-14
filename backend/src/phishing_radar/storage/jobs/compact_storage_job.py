from collections.abc import Sequence
from datetime import datetime
from typing import Final, override

from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.models.job_run import JobOutcome
from phishing_radar.storage.interfaces.compactable_store import CompactableStore

COMPACT_STORAGE_JOB_NAME: Final = "compact-storage"


class CompactStorageJob(Job):
    """Compacts every store in turn; the item count is the number of files merged."""

    def __init__(self, stores: Sequence[CompactableStore]) -> None:
        self._stores = tuple(stores)

    @property
    @override
    def name(self) -> str:
        return COMPACT_STORAGE_JOB_NAME

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        merged_file_count = sum(store.compact_finished_days() for store in self._stores)
        return JobOutcome(item_count=merged_file_count, message=f"{len(self._stores)} stores compacted")
