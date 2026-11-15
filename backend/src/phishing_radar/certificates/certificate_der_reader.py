from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError

_SEQUENCE: Final = 0x30
_SET: Final = 0x31
_OBJECT_IDENTIFIER: Final = 0x06
_OCTET_STRING: Final = 0x04
_UTC_TIME: Final = 0x17
_GENERALIZED_TIME: Final = 0x18
_EXPLICIT_VERSION: Final = 0xA0
_EXPLICIT_EXTENSIONS: Final = 0xA3
_DNS_NAME: Final = 0x82
_COMMON_NAME_OID: Final = bytes.fromhex("550403")
_ORGANIZATION_OID: Final = bytes.fromhex("55040a")
_SUBJECT_ALTERNATIVE_NAME_OID: Final = bytes.fromhex("551d11")
_STRING_TAGS: Final = frozenset({0x0C, 0x13, 0x14, 0x16})
_LONG_LENGTH_FLAG: Final = 0x80
_MAX_LENGTH_BYTE_COUNT: Final = 4
_TWO_DIGIT_YEAR_PIVOT: Final = 50


@dataclass(frozen=True, slots=True, kw_only=True)
class _Element:
    """One DER element: its tag and where its contents start and end in the buffer."""

    tag: int
    start: int
    end: int


@dataclass(frozen=True, slots=True, kw_only=True)
class CertificateDetails:
    """What a certificate says about itself, before its names are parsed into domain names."""

    raw_names: list[str]
    issuer_name: str | None
    not_before: datetime | None
    not_after: datetime | None


class CertificateDerReader:
    """Reads ``CertificateDetails`` from DER bytes; raises ``InvalidValueError`` when they don't parse."""

    def read_certificate(self, der: bytes) -> CertificateDetails:
        outer = _read_element(der, 0, len(der))
        _require_tag(outer, _SEQUENCE)
        to_be_signed = _read_element(der, outer.start, outer.end)
        return self._read_to_be_signed(der, to_be_signed)

    def read_to_be_signed(self, der: bytes) -> CertificateDetails:
        return self._read_to_be_signed(der, _read_element(der, 0, len(der)))

    def _read_to_be_signed(self, der: bytes, to_be_signed: _Element) -> CertificateDetails:
        _require_tag(to_be_signed, _SEQUENCE)
        fields = _read_children(der, to_be_signed)
        if fields and fields[0].tag == _EXPLICIT_VERSION:
            fields = fields[1:]
        minimum_field_count = 6
        if len(fields) < minimum_field_count:
            raise InvalidValueError("certificate has too few fields")
        issuer, validity, subject = fields[2], fields[3], fields[4]
        not_before, not_after = _read_validity(der, validity)
        raw_names = _read_name_attributes(der, subject, _COMMON_NAME_OID)[:1]
        for field in fields[6:]:
            if field.tag == _EXPLICIT_EXTENSIONS:
                raw_names.extend(_read_dns_names(der, field))
        issuer_names = _read_name_attributes(der, issuer, _ORGANIZATION_OID) or _read_name_attributes(
            der, issuer, _COMMON_NAME_OID
        )
        return CertificateDetails(
            raw_names=raw_names,
            issuer_name=issuer_names[0] if issuer_names else None,
            not_before=not_before,
            not_after=not_after,
        )


def _read_element(der: bytes, offset: int, limit: int) -> _Element:
    if offset + 2 > limit:
        raise InvalidValueError("DER element runs past its container")
    tag = der[offset]
    length = der[offset + 1]
    start = offset + 2
    if length & _LONG_LENGTH_FLAG:
        byte_count = length & ~_LONG_LENGTH_FLAG
        if byte_count == 0 or byte_count > _MAX_LENGTH_BYTE_COUNT or start + byte_count > limit:
            raise InvalidValueError("DER length is malformed")
        length = int.from_bytes(der[start : start + byte_count], "big")
        start += byte_count
    end = start + length
    if end > limit:
        raise InvalidValueError("DER element runs past its container")
    return _Element(tag=tag, start=start, end=end)


def _read_children(der: bytes, parent: _Element) -> list[_Element]:
    children: list[_Element] = []
    offset = parent.start
    while offset < parent.end:
        child = _read_element(der, offset, parent.end)
        children.append(child)
        offset = child.end
    return children


def _require_tag(element: _Element, tag: int) -> None:
    if element.tag != tag:
        raise InvalidValueError(f"expected DER tag {tag:#04x}, found {element.tag:#04x}")


def _read_validity(der: bytes, validity: _Element) -> tuple[datetime | None, datetime | None]:
    _require_tag(validity, _SEQUENCE)
    times = _read_children(der, validity)
    if len(times) != 2:  # noqa: PLR2004
        raise InvalidValueError("validity must hold two times")
    return _read_time(der, times[0]), _read_time(der, times[1])


def _read_time(der: bytes, element: _Element) -> datetime | None:
    text = der[element.start : element.end].decode("ascii", errors="replace")
    try:
        if element.tag == _UTC_TIME:
            moment = datetime.strptime(text, "%y%m%d%H%M%S%z")
            if int(text[:2]) >= _TWO_DIGIT_YEAR_PIVOT:
                moment = moment.replace(year=1900 + int(text[:2]))
        elif element.tag == _GENERALIZED_TIME:
            moment = datetime.strptime(text, "%Y%m%d%H%M%S%z")
        else:
            return None
        return moment.astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def _read_name_attributes(der: bytes, name: _Element, oid: bytes) -> list[str]:
    _require_tag(name, _SEQUENCE)
    values: list[str] = []
    for relative_name in _read_children(der, name):
        if relative_name.tag != _SET:
            continue
        for attribute in _read_children(der, relative_name):
            parts = _read_children(der, attribute)
            if len(parts) != 2 or parts[0].tag != _OBJECT_IDENTIFIER:  # noqa: PLR2004
                continue
            if der[parts[0].start : parts[0].end] == oid and parts[1].tag in _STRING_TAGS:
                values.append(der[parts[1].start : parts[1].end].decode("utf-8", errors="replace"))
    return values


def _read_dns_names(der: bytes, explicit_extensions: _Element) -> list[str]:
    extension_list = _read_element(der, explicit_extensions.start, explicit_extensions.end)
    _require_tag(extension_list, _SEQUENCE)
    for extension in _read_children(der, extension_list):
        parts = _read_children(der, extension)
        if not parts or der[parts[0].start : parts[0].end] != _SUBJECT_ALTERNATIVE_NAME_OID:
            continue
        value = parts[-1]
        _require_tag(value, _OCTET_STRING)
        general_names = _read_element(der, value.start, value.end)
        _require_tag(general_names, _SEQUENCE)
        return [
            der[general_name.start : general_name.end].decode("ascii", errors="replace")
            for general_name in _read_children(der, general_names)
            if general_name.tag == _DNS_NAME
        ]
    return []
