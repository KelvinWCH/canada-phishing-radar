from collections.abc import Mapping
from datetime import datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.candidates.models.candidate import parse_candidate_id
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore, ScoreReason
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow, UtcDatetime
from phishing_radar.storage.table_definition import (
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    required_field,
)

SCORE_REASON_TYPE: Final = pa.struct(
    [
        required_field("feature", pa.string()),
        required_field("label", pa.string()),
        required_field("contribution", pa.float64()),
    ]
)

RISK_SCORES_TABLE: Final = TableDefinition(
    name="risk_scores",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("candidate_id", pa.string()),
            required_field("value", pa.float64()),
            required_field("level", pa.string()),
            required_field("reasons", pa.list_(SCORE_REASON_TYPE)),
            required_field("model_version", pa.string()),
            required_field("scored_at", UTC_TIMESTAMP_TYPE),
        ]
    ),
    time_column="scored_at",
)


class _ScoreReasonRow(StoredRow):
    feature: str
    label: str
    contribution: float


class _RiskScoreRow(StoredRow):
    candidate_id: str
    value: float
    level: str
    reasons: list[_ScoreReasonRow]
    model_version: str
    scored_at: UtcDatetime


class RiskScoreCodec(RecordCodec[RiskScore]):
    """The reasons as a list of structs, largest effect first as the model gave them; by ``scored_at``."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return RISK_SCORES_TABLE

    @override
    def time_of(self, record: RiskScore) -> datetime:
        return record.scored_at

    @override
    def encode(self, record: RiskScore) -> Row:
        return {
            "candidate_id": record.candidate_id,
            "value": record.value,
            "level": record.level.value,
            "reasons": [
                {"feature": reason.feature, "label": reason.label, "contribution": reason.contribution}
                for reason in record.reasons
            ],
            "model_version": record.model_version,
            "scored_at": record.scored_at,
        }

    @override
    def decode(self, row: Mapping[str, object]) -> RiskScore:
        stored = _RiskScoreRow.model_validate(row)
        return RiskScore(
            candidate_id=parse_candidate_id(stored.candidate_id),
            value=stored.value,
            level=RiskLevel(stored.level),
            reasons=tuple(
                ScoreReason(feature=reason.feature, label=reason.label, contribution=reason.contribution)
                for reason in stored.reasons
            ),
            model_version=stored.model_version,
            scored_at=stored.scored_at,
        )
