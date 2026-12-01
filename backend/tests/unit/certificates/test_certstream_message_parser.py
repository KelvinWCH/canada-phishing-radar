import contextlib
import json
from datetime import UTC, datetime

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.certificates.certstream_message_parser import CertstreamMessageParser
from phishing_radar.certificates.models.certificate import MAX_ISSUER_LENGTH, Certificate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from tests.examples.recorded_fixtures import read_fixture
from tests.fakes.fake_clock import DEFAULT_START, FakeClock

RECORDED_MESSAGES = read_fixture("certstream_lite_messages.jsonl").splitlines()
PARSER = CertstreamMessageParser(FakeClock())
SHA1_HEX = "ab" * 20
LOG_NAME = "Example 'Birch2026h2' log"

type JsonValue = bool | int | float | str | list[JsonValue] | dict[str, JsonValue] | None

_JSON_VALUES: st.SearchStrategy[JsonValue] = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(max_size=30),
    lambda children: (
        st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=8), children, max_size=4)
    ),
    max_leaves=12,
)
_LEAF_FIELD_NAMES = st.sampled_from(
    ["all_domains", "fingerprint", "sha1", "sha256", "not_before", "not_after"]
)


def _message(leaf_cert: dict[str, JsonValue], **data: JsonValue) -> bytes:
    return json.dumps(
        {"message_type": "certificate_update", "data": {"leaf_cert": leaf_cert, **data}}
    ).encode()


def _parse_leaf(**leaf_fields: JsonValue) -> Certificate | None:
    leaf_cert: dict[str, JsonValue] = {"all_domains": ["login.example.test"], "sha1": SHA1_HEX, **leaf_fields}
    return PARSER.parse(_message(leaf_cert))


def _domain_names(*names: str) -> frozenset[DomainName]:
    return frozenset(DomainName(name) for name in names)


def test_parse_reads_a_recorded_precertificate() -> None:
    certificate = PARSER.parse(RECORDED_MESSAGES[0])

    assert certificate == Certificate(
        fingerprint="9501a920ef0c8741de9016c11333bdf9a39e546adf95853b5f78e65ed9c704e3",
        domain_names=_domain_names("login.examplebank-secure.test", "examplebank-secure.test"),
        issuer_name="Example Trust Services",
        not_before=datetime(2026, 12, 8, tzinfo=UTC),
        not_after=datetime(2027, 3, 8, 23, 59, 59, tzinfo=UTC),
        seen_at=datetime(2026, 12, 9, 4, 59, 30, 250000, tzinfo=UTC),
        log_name=LOG_NAME,
    )


def test_parse_returns_none_for_heartbeats() -> None:
    assert PARSER.parse(RECORDED_MESSAGES[1]) is None


def test_parse_falls_back_to_the_sha1_fingerprint_and_the_issuer_common_name() -> None:
    certificate = PARSER.parse(RECORDED_MESSAGES[2])

    assert certificate is not None
    assert certificate.fingerprint == "b93b4955f957922b744216e64c682421654d4920"
    assert certificate.issuer_name == "ETS R2"
    assert certificate.domain_names == _domain_names("mail.northwind-payments.test")
    assert certificate.seen_at == datetime(2026, 12, 9, 4, 59, 32, 250000, tzinfo=UTC)


@pytest.mark.parametrize(
    "line_number",
    [
        pytest.param(3, id="only an IP address"),
        pytest.param(4, id="truncated JSON"),
        pytest.param(5, id="domains-only message"),
    ],
)
def test_parse_rejects_unusable_recorded_messages(line_number: int) -> None:
    with pytest.raises(InvalidValueError):
        PARSER.parse(RECORDED_MESSAGES[line_number])


def test_parse_takes_the_clock_time_when_the_message_has_no_seen_time() -> None:
    certificate = PARSER.parse(RECORDED_MESSAGES[6])

    assert certificate is not None
    assert certificate.seen_at == DEFAULT_START
    assert certificate.log_name is None
    assert certificate.domain_names == _domain_names("secure-maple-trust.test")


def test_parse_skips_an_invalid_sha256_and_uses_the_sha1() -> None:
    certificate = _parse_leaf(sha256="not hex at all", fingerprint="12:34")

    assert certificate is not None
    assert certificate.fingerprint == SHA1_HEX


@pytest.mark.parametrize("fingerprint", ["", "AB:CD", "zz" * 20, "ab" * 32 + "ab"])
def test_parse_rejects_certificates_without_a_valid_fingerprint(fingerprint: str) -> None:
    with pytest.raises(InvalidValueError, match="fingerprint"):
        _parse_leaf(sha1=None, fingerprint=fingerprint)


@pytest.mark.parametrize("seconds", [1e20, -1e20, 10**30])
def test_parse_drops_times_that_are_out_of_range(seconds: float) -> None:
    leaf_cert: dict[str, JsonValue] = {"all_domains": ["login.example.test"], "sha1": SHA1_HEX}
    certificate = PARSER.parse(
        _message({**leaf_cert, "not_before": seconds, "not_after": seconds}, seen=seconds)
    )

    assert certificate is not None
    assert certificate.not_before is None
    assert certificate.not_after is None
    assert certificate.seen_at == DEFAULT_START


def test_parse_shortens_long_issuer_and_log_names() -> None:
    leaf_cert: dict[str, JsonValue] = {
        "all_domains": ["login.example.test"],
        "sha1": SHA1_HEX,
        "issuer": {"O": " " + "Issuer " * 60},
    }

    certificate = PARSER.parse(_message(leaf_cert, source={"name": "Log " * 100}))

    assert certificate is not None
    assert certificate.issuer_name is not None
    assert len(certificate.issuer_name) == MAX_ISSUER_LENGTH
    assert certificate.issuer_name.startswith("Issuer")
    assert certificate.log_name is not None
    assert len(certificate.log_name) == 200


def test_parse_cleans_hidden_and_bidirectional_characters_from_the_issuer_name() -> None:
    certificate = _parse_leaf(
        issuer={
            "O": "\N{ZERO WIDTH SPACE}",
            "CN": "Example\N{RIGHT-TO-LEFT OVERRIDE}CA\N{ZERO WIDTH SPACE}R1",
        }
    )

    assert certificate is not None
    assert certificate.issuer_name == "Example CA R1"


def test_parse_uses_the_aggregated_issuer_name_when_the_others_are_blank() -> None:
    certificate = _parse_leaf(issuer={"O": "   ", "CN": None, "aggregated": "/C=CA/CN=Example CA"})

    assert certificate is not None
    assert certificate.issuer_name == "/C=CA/CN=Example CA"


@pytest.mark.parametrize(
    "raw_message",
    [
        b"\xff\xfe\x00",
        b"[]",
        b'{"message_type": 5}',
        b'{"message_type": "certificate_update"}',
        b'{"message_type": "certificate_update", "data": {"leaf_cert": {"all_domains": "a.example.test"}}}',
        b'{"message_type": "certificate_update", "data": {"leaf_cert": {"all_domains": [], "sha1": "ab"}}}',
    ],
)
def test_parse_rejects_messages_in_another_shape(raw_message: bytes) -> None:
    with pytest.raises(InvalidValueError):
        PARSER.parse(raw_message)


def test_parse_rejects_times_sent_as_text_instead_of_numbers() -> None:
    with pytest.raises(InvalidValueError):
        _parse_leaf(not_before="1796688000")


@given(raw_message=st.binary(max_size=300))
def test_parse_raises_only_invalid_value_error_for_any_bytes(raw_message: bytes) -> None:
    with contextlib.suppress(InvalidValueError):
        PARSER.parse(raw_message)


@given(
    leaf_fields=st.dictionaries(_LEAF_FIELD_NAMES, _JSON_VALUES, max_size=6),
    issuer=_JSON_VALUES,
    seen=_JSON_VALUES,
    source=_JSON_VALUES,
)
def test_parse_handles_any_field_values(
    leaf_fields: dict[str, JsonValue], issuer: JsonValue, seen: JsonValue, source: JsonValue
) -> None:
    raw_message = _message({**leaf_fields, "issuer": issuer}, seen=seen, source=source)

    try:
        certificate = PARSER.parse(raw_message)
    except InvalidValueError:
        return

    assert certificate is not None
    assert certificate.domain_names
    assert certificate.seen_at.tzinfo is UTC
