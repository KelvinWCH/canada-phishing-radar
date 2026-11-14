from collections.abc import Mapping
from datetime import UTC, date, datetime
from typing import Final, override

import pyarrow as pa

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning, RegulatorWarningKind
from phishing_radar.storage.record_codec import RecordCodec, Row
from phishing_radar.storage.stored_row import StoredRow
from phishing_radar.storage.table_definition import DATE_TYPE, TableDefinition, required_field

REGULATOR_WARNINGS_TABLE: Final = TableDefinition(
    name="regulator_warnings",
    schema_version=1,
    schema=pa.schema(
        [
            required_field("regulator", pa.string()),
            required_field("kind", pa.string()),
            required_field("title", pa.string()),
            required_field("published_on", DATE_TYPE),
            required_field("url", pa.string()),
            required_field("named_domain_names", pa.list_(pa.string())),
        ]
    ),
    time_column="published_on",
)


class _RegulatorWarningRow(StoredRow):
    regulator: str
    kind: str
    title: str
    published_on: date
    url: str
    named_domain_names: list[str]


class RegulatorWarningCodec(RecordCodec[RegulatorWarning]):
    """Partitioned by ``published_on``, the only time field; ``find_since`` counts it from midnight UTC."""

    @property
    @override
    def table_definition(self) -> TableDefinition:
        return REGULATOR_WARNINGS_TABLE

    @override
    def time_of(self, record: RegulatorWarning) -> datetime:
        published_on = record.published_on
        return datetime(published_on.year, published_on.month, published_on.day, tzinfo=UTC)

    @override
    def encode(self, record: RegulatorWarning) -> Row:
        return {
            "regulator": record.regulator,
            "kind": record.kind.value,
            "title": record.title,
            "published_on": record.published_on,
            "url": str(record.url),
            "named_domain_names": sorted(name.value for name in record.named_domain_names),
        }

    @override
    def decode(self, row: Mapping[str, object]) -> RegulatorWarning:
        stored = _RegulatorWarningRow.model_validate(row)
        return RegulatorWarning(
            regulator=stored.regulator,
            kind=RegulatorWarningKind(stored.kind),
            title=stored.title,
            published_on=stored.published_on,
            url=Url.parse(stored.url),
            named_domain_names=frozenset(DomainName(name) for name in stored.named_domain_names),
        )
