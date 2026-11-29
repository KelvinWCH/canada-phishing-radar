from typing import override

from phishing_radar.storage.interfaces.compactable_store import CompactableStore
from phishing_radar.storage.jobs.compact_storage_job import CompactStorageJob


class _CountingStore(CompactableStore):
    def __init__(self, merged_file_count: int) -> None:
        self.merged_file_count = merged_file_count
        self.compaction_count = 0

    @override
    def compact_finished_days(self) -> int:
        self.compaction_count += 1
        return self.merged_file_count


def test_compacts_every_store_and_counts_merged_files() -> None:
    stores = [_CountingStore(3), _CountingStore(0), _CountingStore(5)]

    outcome = CompactStorageJob(stores).run(last_success_at=None)

    assert outcome.item_count == 8
    assert outcome.message == "3 stores compacted"
    assert [store.compaction_count for store in stores] == [1, 1, 1]


def test_job_name_is_compact_storage() -> None:
    assert CompactStorageJob([]).name == "compact-storage"
