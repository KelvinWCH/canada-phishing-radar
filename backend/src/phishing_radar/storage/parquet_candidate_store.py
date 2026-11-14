from collections.abc import Sequence
from datetime import date
from pathlib import Path
from typing import Final, override

from phishing_radar.candidates.interfaces.candidate_store import CandidateStore
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.storage.candidate_codec import CandidateCodec
from phishing_radar.storage.interfaces.compactable_store import CompactableStore
from phishing_radar.storage.parquet_record_store import ParquetRecordStore

CANDIDATE_ID_PARAMETER: Final = "candidate_id"

_MERGE_SQL: Final = """
SELECT
    candidate_id,
    domain_name,
    arg_max(
        lookalike_match,
        struct_pack(seen_at := last_seen_at, file_name := filename, row_number := file_row_number)
    ) AS lookalike_match,
    min(first_seen_at) AS first_seen_at,
    max(last_seen_at) AS last_seen_at,
    list_sort(list_distinct(flatten(list(sources)))) AS sources,
    CAST(sum(sighting_count) AS BIGINT) AS sighting_count
FROM read_parquet($files, filename = true, file_row_number = true, hive_partitioning = false)
WHERE $candidate_id IS NULL OR candidate_id = $candidate_id
GROUP BY domain_name, candidate_id
ORDER BY last_seen_at DESC, domain_name
"""


class ParquetCandidateStore(CandidateStore, CompactableStore):
    """Keeps every saved candidate as an observation and merges them per domain name on each read."""

    def __init__(self, *, data_folder: Path, clock: Clock) -> None:
        self._observations = ParquetRecordStore(CandidateCodec(), data_folder=data_folder, clock=clock)

    @property
    def skipped_row_count(self) -> int:
        return self._observations.skipped_row_count

    @override
    def save(self, candidates: Sequence[Candidate]) -> None:
        self._observations.save(candidates)

    @override
    def find_all(self) -> list[Candidate]:
        return self._observations.find_by_sql(_MERGE_SQL, {CANDIDATE_ID_PARAMETER: None})

    @override
    def find_by_id(self, candidate_id: CandidateId) -> Candidate | None:
        candidates = self._observations.find_by_sql(_MERGE_SQL, {CANDIDATE_ID_PARAMETER: candidate_id})
        return candidates[0] if candidates else None

    def compact(self, day: date) -> int:
        return self._observations.compact(day)

    @override
    def compact_finished_days(self) -> int:
        return self._observations.compact_finished_days()
