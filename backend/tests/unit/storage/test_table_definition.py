import pyarrow as pa
import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.storage.table_definition import (
    DATE_TYPE,
    UTC_TIMESTAMP_TYPE,
    TableDefinition,
    nullable_field,
    required_field,
)

GOOD_SCHEMA = pa.schema([required_field("seen_at", UTC_TIMESTAMP_TYPE), nullable_field("note", pa.string())])


def test_a_definition_lists_its_columns_in_schema_order() -> None:
    definition = TableDefinition(name="notes", schema_version=1, schema=GOOD_SCHEMA, time_column="seen_at")

    assert definition.column_names == ["seen_at", "note"]


def test_the_time_column_may_hold_dates() -> None:
    schema = pa.schema([required_field("published_on", DATE_TYPE)])

    definition = TableDefinition(name="warnings", schema_version=3, schema=schema, time_column="published_on")

    assert definition.time_column == "published_on"


def test_field_helpers_set_whether_a_column_may_hold_null() -> None:
    assert not required_field("seen_at", UTC_TIMESTAMP_TYPE).nullable
    assert nullable_field("note", pa.string()).nullable


INVALID_DEFINITION_CASES = [
    pytest.param("Notes", 1, GOOD_SCHEMA, "seen_at", "table name", id="capitalized-name"),
    pytest.param("../notes", 1, GOOD_SCHEMA, "seen_at", "table name", id="path-in-name"),
    pytest.param("notes", 0, GOOD_SCHEMA, "seen_at", "start at 1", id="version-zero"),
    pytest.param(
        "notes",
        1,
        pa.schema([required_field("Seen At", UTC_TIMESTAMP_TYPE)]),
        "Seen At",
        "column name",
        id="column-name",
    ),
    pytest.param("notes", 1, GOOD_SCHEMA, "checked_at", "not in table", id="missing-time-column"),
    pytest.param("notes", 1, GOOD_SCHEMA, "note", "UTC timestamp or a date", id="text-time-column"),
    pytest.param(
        "notes",
        1,
        pa.schema([required_field("seen_at", pa.timestamp("us"))]),
        "seen_at",
        "UTC timestamp or a date",
        id="time-without-zone",
    ),
    pytest.param(
        "notes",
        1,
        pa.schema([required_field("seen_at", pa.timestamp("us", tz="America/Toronto"))]),
        "seen_at",
        "UTC timestamp or a date",
        id="time-in-another-zone",
    ),
    pytest.param(
        "notes",
        1,
        GOOD_SCHEMA.with_metadata({b"key": b"value"}),
        "seen_at",
        "no metadata",
        id="schema-metadata",
    ),
]


@pytest.mark.parametrize(
    ("name", "schema_version", "schema", "time_column", "message"), INVALID_DEFINITION_CASES
)
def test_invalid_definitions_are_refused(
    name: str, schema_version: int, schema: pa.Schema, time_column: str, message: str
) -> None:
    with pytest.raises(InvalidValueError, match=message):
        TableDefinition(name=name, schema_version=schema_version, schema=schema, time_column=time_column)
