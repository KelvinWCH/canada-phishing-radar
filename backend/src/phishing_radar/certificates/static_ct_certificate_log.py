import hashlib
from datetime import UTC, datetime
from typing import Final, override

from phishing_radar.certificates.certificate_der_reader import CertificateDerReader, CertificateDetails
from phishing_radar.certificates.interfaces.certificate_log import CertificateLog, CertificateLogTile
from phishing_radar.certificates.models.certificate import MAX_ISSUER_LENGTH, Certificate
from phishing_radar.common.models.display_text import clean_display_text
from phishing_radar.common.models.errors import InvalidValueError, SourceUnavailableError
from phishing_radar.common.models.url import Url
from phishing_radar.http.interfaces.http_client import HttpClient

ENTRIES_PER_TILE: Final = 256
MAX_CHECKPOINT_BYTES: Final = 4096
MAX_TILE_BYTES: Final = 8 * 1024 * 1024
_X509_ENTRY: Final = 0
_PRECERTIFICATE_ENTRY: Final = 1
_ISSUER_KEY_HASH_BYTES: Final = 32
_FINGERPRINT_BYTES: Final = 32
_MILLISECONDS_PER_SECOND: Final = 1000
_HTTP_OK: Final = 200
_DIGITS_PER_PATH_PART: Final = 3


class StaticCtCertificateLog(CertificateLog):
    """One tiled log, read through the shared HTTP client."""

    def __init__(self, *, log_url: Url, log_name: str, http_client: HttpClient) -> None:
        self._log_url = str(log_url).rstrip("/") + "/"
        self._log_name = log_name
        self._http_client = http_client
        self._reader = CertificateDerReader()

    @property
    @override
    def log_name(self) -> str:
        return self._log_name

    @override
    def find_full_tile_count(self) -> int:
        body = self._fetch(self._log_url + "checkpoint", max_bytes=MAX_CHECKPOINT_BYTES)
        lines = body.decode("utf-8", errors="replace").splitlines()
        tree_size_line_index = 1
        if len(lines) <= tree_size_line_index or not lines[tree_size_line_index].isdigit():
            raise SourceUnavailableError("the log's checkpoint has no tree size")
        return int(lines[tree_size_line_index]) // ENTRIES_PER_TILE

    @override
    def read_tile(self, tile_index: int) -> CertificateLogTile:
        body = self._fetch(self._log_url + "tile/data/" + tile_path(tile_index), max_bytes=MAX_TILE_BYTES)
        return self.parse_tile(tile_index, body)

    def parse_tile(self, tile_index: int, body: bytes) -> CertificateLogTile:
        cursor = _Cursor(body)
        certificates: list[Certificate] = []
        first_logged_at: datetime | None = None
        for _ in range(ENTRIES_PER_TILE):
            logged_at, certificate = self._read_entry(cursor)
            first_logged_at = first_logged_at or logged_at
            if certificate is not None:
                certificates.append(certificate)
        if not cursor.is_at_end() or first_logged_at is None:
            raise InvalidValueError(f"tile {tile_index} doesn't hold exactly {ENTRIES_PER_TILE} entries")
        return CertificateLogTile(
            tile_index=tile_index,
            first_logged_at=first_logged_at,
            entry_count=ENTRIES_PER_TILE,
            certificates=certificates,
        )

    def _read_entry(self, cursor: "_Cursor") -> tuple[datetime, Certificate | None]:
        logged_at = _logged_at(cursor.read_integer(8))
        entry_type = cursor.read_integer(2)
        if entry_type not in {_X509_ENTRY, _PRECERTIFICATE_ENTRY}:
            raise InvalidValueError(f"unknown log entry type {entry_type}")
        is_whole_certificate = entry_type == _X509_ENTRY
        if not is_whole_certificate:
            cursor.read_bytes(_ISSUER_KEY_HASH_BYTES)
        details_der = cursor.read_bytes(cursor.read_integer(3))
        cursor.read_bytes(cursor.read_integer(2))
        certificate_der = details_der if is_whole_certificate else cursor.read_bytes(cursor.read_integer(3))
        chain_bytes = cursor.read_integer(2)
        if chain_bytes % _FINGERPRINT_BYTES:
            raise InvalidValueError("a chain must be whole fingerprints")
        cursor.read_bytes(chain_bytes)
        return logged_at, self._build_certificate(
            details_der, certificate_der, is_whole_certificate=is_whole_certificate, logged_at=logged_at
        )

    def _build_certificate(
        self, details_der: bytes, certificate_der: bytes, *, is_whole_certificate: bool, logged_at: datetime
    ) -> Certificate | None:
        try:
            details: CertificateDetails = (
                self._reader.read_certificate(details_der)
                if is_whole_certificate
                else self._reader.read_to_be_signed(details_der)
            )
        except InvalidValueError:
            return None
        domain_names = Certificate.parse_domain_names(details.raw_names)
        if not domain_names:
            return None
        issuer_name = clean_display_text(details.issuer_name, max_length=MAX_ISSUER_LENGTH)
        return Certificate(
            fingerprint=hashlib.sha256(certificate_der).hexdigest(),
            domain_names=domain_names,
            issuer_name=issuer_name,
            not_before=details.not_before,
            not_after=details.not_after,
            seen_at=logged_at,
            log_name=self._log_name,
        )

    def _fetch(self, raw_url: str, *, max_bytes: int) -> bytes:
        response = self._http_client.get(Url.parse(raw_url), max_bytes=max_bytes)
        if response.status_code != _HTTP_OK:
            raise SourceUnavailableError(f"the log answered {response.status_code} for {raw_url}")
        return response.body


def _logged_at(milliseconds: int) -> datetime:
    try:
        return datetime.fromtimestamp(milliseconds / _MILLISECONDS_PER_SECOND, tz=UTC)
    except (OverflowError, OSError, ValueError) as error:
        raise InvalidValueError(f"entry timestamp {milliseconds} ms is out of range") from error


def tile_path(tile_index: int) -> str:
    """The path of a tile under ``tile/data/``: ``x001/x234/067`` for tile 1,234,067."""
    if tile_index < 0:
        raise InvalidValueError("a tile index can't be negative")
    digits = str(tile_index)
    digits = digits.zfill(-(-len(digits) // _DIGITS_PER_PATH_PART) * _DIGITS_PER_PATH_PART)
    parts = [digits[start : start + _DIGITS_PER_PATH_PART] for start in range(0, len(digits), 3)]
    return "/".join([*("x" + part for part in parts[:-1]), parts[-1]])


class _Cursor:
    """Reads big-endian integers and byte strings from a tile, refusing to run past its end."""

    def __init__(self, body: bytes) -> None:
        self._body = body
        self._offset = 0

    def read_integer(self, byte_count: int) -> int:
        return int.from_bytes(self.read_bytes(byte_count), "big")

    def read_bytes(self, byte_count: int) -> bytes:
        end = self._offset + byte_count
        if end > len(self._body):
            raise InvalidValueError("a tile entry runs past the end of the tile")
        chunk = self._body[self._offset : end]
        self._offset = end
        return chunk

    def is_at_end(self) -> bool:
        return self._offset == len(self._body)
