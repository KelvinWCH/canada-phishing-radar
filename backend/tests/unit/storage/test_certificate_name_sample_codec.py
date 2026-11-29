import tempfile
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pyarrow.parquet as pq
import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from phishing_radar.certificates.models.certificate_name_sample import CertificateNameSample
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.storage.certificate_name_sample_codec import (
    CERTIFICATE_NAME_SAMPLES_TABLE,
    CertificateNameSampleCodec,
)
from phishing_radar.storage.parquet_record_store import ParquetRecordStore
from phishing_radar.storage.parquet_table import SCHEMA_VERSION_KEY
from tests.fakes.fake_clock import FakeClock
from tests.unit.storage.record_strategies import DOMAIN_NAMES, UTC_TIMES

SEEN_AT: Final = datetime(2026, 12, 10, 3, 15, 42, 123456, tzinfo=UTC)
NEXT_DAY: Final = SEEN_AT + timedelta(days=1)
PUNYCODE_NAME: Final = DomainName.parse("www.exämple-shop.test")
SAMPLES: Final = [
    CertificateNameSample(
        domain_name=DomainName("cdn.eu.example.com"),
        registrable_domain_name=DomainName("example.com"),
        seen_at=NEXT_DAY,
    ),
    CertificateNameSample(
        domain_name=PUNYCODE_NAME,
        registrable_domain_name=DomainName.parse("exämple-shop.test"),
        seen_at=SEEN_AT,
    ),
    CertificateNameSample(
        domain_name=DomainName("shop.test"), registrable_domain_name=DomainName("shop.test"), seen_at=SEEN_AT
    ),
]


@st.composite
def certificate_name_samples(draw: st.DrawFn) -> CertificateNameSample:
    """Samples of any name, kept under the name itself or one of its parents with two labels or more."""
    domain_name = draw(DOMAIN_NAMES)
    labels = domain_name.labels
    first_label_index = draw(st.integers(min_value=0, max_value=len(labels) - 2))
    return CertificateNameSample(
        domain_name=domain_name,
        registrable_domain_name=DomainName(".".join(labels[first_label_index:])),
        seen_at=draw(UTC_TIMES),
    )


def _store(data_folder: Path) -> ParquetRecordStore[CertificateNameSample]:
    return ParquetRecordStore(CertificateNameSampleCodec(), data_folder=data_folder, clock=FakeClock())


def test_samples_round_trip_through_parquet_and_duckdb_oldest_first(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(SAMPLES)

    found = store.find_all()

    assert Counter(found) == Counter(SAMPLES)
    assert [sample.seen_at for sample in found] == sorted(sample.seen_at for sample in SAMPLES)
    assert all(sample.seen_at.tzinfo is UTC for sample in found)
    assert store.skipped_row_count == 0


@settings(max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(samples=st.lists(certificate_name_samples(), min_size=1, max_size=5))
def test_any_valid_samples_round_trip(samples: list[CertificateNameSample], tmp_path: Path) -> None:
    store = _store(Path(tempfile.mkdtemp(dir=tmp_path)))
    store.save(samples)

    assert Counter(store.find_all()) == Counter(samples)


def test_samples_live_in_their_own_folder_with_one_folder_per_utc_day(tmp_path: Path) -> None:
    _store(tmp_path).save(SAMPLES)

    files = sorted((tmp_path / "certificate_name_samples").glob("day=*/*.parquet"))

    assert [path.parent.name for path in files] == ["day=2026-12-10", "day=2026-12-11"]
    assert pq.read_schema(files[0]).metadata[SCHEMA_VERSION_KEY] == b"1"


def test_find_since_returns_the_samples_seen_from_then_on(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.save(SAMPLES)

    assert store.find_since(SEEN_AT + timedelta(microseconds=1)) == [SAMPLES[0]]


def test_rows_hold_only_the_names_as_ascii_text_and_when_they_were_seen() -> None:
    codec = CertificateNameSampleCodec()

    row = codec.encode(SAMPLES[1])

    assert list(row) == CERTIFICATE_NAME_SAMPLES_TABLE.column_names
    assert row == {
        "domain_name": "www.xn--exmple-shop-m8a.test",
        "registrable_domain_name": "xn--exmple-shop-m8a.test",
        "seen_at": SEEN_AT,
    }
    assert CERTIFICATE_NAME_SAMPLES_TABLE.time_column == "seen_at"
    assert codec.time_of(SAMPLES[1]) == SEEN_AT


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"registrable_domain_name": "example.net"}, id="name-outside-its-registrable-domain"),
        pytest.param({"domain_name": "Not A Domain"}, id="domain-name"),
        pytest.param({"registrable_domain_name": "test"}, id="registrable-domain-name"),
        pytest.param(
            {"seen_at": datetime(2026, 12, 10, 3, 15)},  # noqa: DTZ001
            id="naive-time",
        ),
        pytest.param({"seen_at": "2026-12-10T03:15:00Z"}, id="time-as-text"),
        pytest.param({"issuer_name": "Example CA"}, id="unknown-column"),
    ],
)
def test_decode_rejects_rows_that_break_a_rule(changes: dict[str, object]) -> None:
    codec = CertificateNameSampleCodec()
    row = {**codec.encode(SAMPLES[0]), **changes}

    with pytest.raises((InvalidValueError, ValueError)):
        codec.decode(row)


def test_decode_rejects_a_row_with_a_missing_column() -> None:
    codec = CertificateNameSampleCodec()
    row = dict(codec.encode(SAMPLES[0]))
    del row["registrable_domain_name"]

    with pytest.raises(ValueError, match="registrable_domain_name"):
        codec.decode(row)
