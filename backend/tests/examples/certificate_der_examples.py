import struct
from collections.abc import Sequence
from typing import Final

ORGANIZATION_OID: Final = bytes.fromhex("55040a")
COMMON_NAME_OID: Final = bytes.fromhex("550403")
SUBJECT_ALTERNATIVE_NAME_OID: Final = bytes.fromhex("551d11")
BASIC_CONSTRAINTS_OID: Final = bytes.fromhex("551d13")
SHA256_WITH_RSA_OID: Final = bytes.fromhex("2a864886f70d01010b")


def encode(tag: int, contents: bytes) -> bytes:
    """One DER element, with a short or long length as its size needs."""
    length = len(contents)
    if length < 0x80:
        return bytes([tag, length]) + contents
    length_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(length_bytes)]) + length_bytes + contents


def sequence(*elements: bytes) -> bytes:
    """A DER SEQUENCE of ``elements``."""
    return encode(0x30, b"".join(elements))


def distinguished_name(*attributes: tuple[bytes, str]) -> bytes:
    """A Name with one relative name per ``(oid, value)`` pair, each value a UTF8String."""
    return sequence(
        *(
            encode(0x31, sequence(encode(0x06, oid), encode(0x0C, value.encode())))
            for oid, value in attributes
        )
    )


def to_be_signed(  # noqa: PLR0913
    *,
    common_name: str | None = "www.example.test",
    dns_names: Sequence[str] = ("www.example.test", "example.test"),
    issuer: bytes | None = None,
    not_before: bytes = encode(0x17, b"261201000000Z"),
    not_after: bytes = encode(0x18, b"20270301000000Z"),
    has_version: bool = True,
) -> bytes:
    """A to-be-signed certificate, as a log keeps it for a precertificate."""
    subject_attributes = [(COMMON_NAME_OID, common_name)] if common_name else []
    extensions = [sequence(encode(0x06, BASIC_CONSTRAINTS_OID), encode(0x04, sequence()))]
    if dns_names:
        general_names = sequence(*(encode(0x82, name.encode()) for name in dns_names))
        extensions.append(sequence(encode(0x06, SUBJECT_ALTERNATIVE_NAME_OID), encode(0x04, general_names)))
    fields = [
        encode(0xA0, encode(0x02, b"\x02")) if has_version else b"",
        encode(0x02, b"\x01\x23"),
        sequence(encode(0x06, SHA256_WITH_RSA_OID)),
        issuer if issuer is not None else distinguished_name((ORGANIZATION_OID, "Example CA")),
        sequence(not_before, not_after),
        distinguished_name(*subject_attributes),
        sequence(sequence(encode(0x06, SHA256_WITH_RSA_OID)), encode(0x03, b"\x00\x01")),
        encode(0xA3, sequence(*extensions)),
    ]
    return sequence(*fields)


def whole_certificate(to_be_signed_der: bytes) -> bytes:
    """A whole certificate around ``to_be_signed_der``, with a dummy signature."""
    return sequence(to_be_signed_der, sequence(encode(0x06, SHA256_WITH_RSA_OID)), encode(0x03, b"\x00\x99"))


def tile_leaf(
    *, logged_at_milliseconds: int, certificate_der: bytes, is_precertificate: bool = False
) -> bytes:
    """One static-ct-api ``TileLeaf`` with one chain fingerprint."""
    timestamp = struct.pack(">Q", logged_at_milliseconds)
    extensions = struct.pack(">H", 0)
    chain = struct.pack(">H", 32) + bytes(32)
    if not is_precertificate:
        return timestamp + struct.pack(">H", 0) + _with_length(certificate_der) + extensions + chain
    precertificate = whole_certificate(certificate_der)
    return (
        timestamp
        + struct.pack(">H", 1)
        + bytes(32)
        + _with_length(certificate_der)
        + extensions
        + _with_length(precertificate)
        + chain
    )


def _with_length(contents: bytes) -> bytes:
    return len(contents).to_bytes(3, "big") + contents
