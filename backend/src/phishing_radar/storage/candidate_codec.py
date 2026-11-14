from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    required_field,
)

LOOKALIKE_MATCH_TYPE: Final = pa.struct(
    [
        required_field("brand_id", pa.string()),
        required_field("match_kind", pa.string()),
        required_field("matched_text", pa.string()),
        required_field("similarity_ratio", pa.float64()),
    ]
)

CANDIDATES_TABLE: Final = TableDefinition(
    name="candidates",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("candidate_id", pa.string()),
            required_field("domain_name", pa.string()),
            required_field("lookalike_match", LOOKALIKE_MATCH_TYPE),
            required_field("first_seen_at", UTC_TIMESTAMP_TYPE),
            required_field("last_seen_at", UTC_TIMESTAMP_TYPE),
            required_field("sources", pa.list_(pa.string())),
            required_field("sighting_count", pa.int64()),
        ]
    ),
    time_column="last_seen_at",
)


class _LookalikeMatchRow(StoredRow):
    brand_id: str
    match_kind: str
    matched_text: str
    similarity_ratio: float


class _CandidateRow(StoredRow):
    candidate_id: str
    domain_name: str
    lookalike_match: _LookalikeMatchRow
    first_seen_at: UtcDatetime
    last_seen_at: UtcDatetime
    sources: list[str]
    sighting_count: int


class CandidateCodec(RecordCodec[Candidate]):
    """One row per saved candidate, partitioned by ``last_seen_at``; the match is a struct without the name.

    The candidate id is stored so that lookups by id can filter in SQL; reading checks it against the name.
    """

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return CANDIDATES_TABLE

    @override
    def time_of(self, record: Candidate) -> datetime:
        return record.last_seen_at

    @override
    def encode(self, record: Candidate) -> Row:
        match = record.lookalike_match
        return {
            "candidate_id": record.candidate_id,
            "domain_name": record.domain_name.value,
            "lookalike_match": {
                "brand_id": match.brand_id,
                "match_kind": match.match_kind.value,
                "matched_text": match.matched_text,
                "similarity_ratio": match.similarity_ratio,
            },
            "first_seen_at": record.first_seen_at,
            "last_seen_at": record.last_seen_at,
            "sources": sorted(source.value for source in record.sources),
            "sighting_count": record.sighting_count,
        }

    @override
    def decode(self, row: Mapping[str, object]) -> Candidate:
        stored = _CandidateRow.model_validate(row)
        domain_name = DomainName(stored.domain_name)
        candidate = Candidate(
            domain_name=domain_name,
            lookalike_match=LookalikeMatch(
                domain_name=domain_name,
                brand_id=BrandId(stored.lookalike_match.brand_id),
                match_kind=MatchKind(stored.lookalike_match.match_kind),
                matched_text=stored.lookalike_match.matched_text,
                similarity_ratio=stored.lookalike_match.similarity_ratio,
            ),
            first_seen_at=stored.first_seen_at,
            last_seen_at=stored.last_seen_at,
            sources=frozenset(SightingSource(source) for source in stored.sources),
            sighting_count=stored.sighting_count,
        )
        if candidate.candidate_id != stored.candidate_id:
            raise InvalidValueError("stored candidate id doesn't belong to the stored domain name")
        return candidate
