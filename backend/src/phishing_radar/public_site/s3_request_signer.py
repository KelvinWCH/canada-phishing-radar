import hashlib
import hmac
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final
from urllib.parse import quote

from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.common.models.validation import require_utc

ALGORITHM: Final = "AWS4-HMAC-SHA256"
EMPTY_PAYLOAD_SHA256: Final = hashlib.sha256(b"").hexdigest()
_UNRESERVED_CHARACTERS: Final = "-_.~"


@dataclass(frozen=True, slots=True, kw_only=True)
class S3SigningKey:
    """An access key pair and where it is used: R2's region is always ``auto``."""

    access_key_id: str
    secret_access_key: str = field(repr=False)
    region: str = "auto"
    service: str = "s3"

    def __post_init__(self) -> None:
        for field_name, value in (
            ("access_key_id", self.access_key_id),
            ("secret_access_key", self.secret_access_key),
            ("region", self.region),
            ("service", self.service),
        ):
            if not value or not value.isascii() or not value.isprintable() or " " in value:
                raise ConfigurationError(f"{field_name} must be printable ASCII text without spaces")


class S3RequestSigner:
    """Works out a request's ``Authorization`` header the way AWS Signature Version 4 defines it for S3."""

    def __init__(self, key: S3SigningKey) -> None:
        self._key = key

    def sign(  # noqa: PLR0913
        self,
        *,
        method: str,
        path: str,
        query: Sequence[tuple[str, str]],
        headers: Mapping[str, str],
        payload_sha256: str,
        signed_at: datetime,
    ) -> str:
        require_utc(signed_at, field_name="signed_at")
        canonical_headers_by_name = {name.lower(): " ".join(value.split()) for name, value in headers.items()}
        if "host" not in canonical_headers_by_name:
            raise ConfigurationError("a signed request must sign its host header")
        signed_header_names = sorted(canonical_headers_by_name)
        canonical_request = "\n".join(
            (
                method.upper(),
                quote(path, safe="/" + _UNRESERVED_CHARACTERS),
                canonical_query(query),
                "".join(f"{name}:{canonical_headers_by_name[name]}\n" for name in signed_header_names),
                ";".join(signed_header_names),
                payload_sha256,
            )
        )
        date_text = f"{signed_at:%Y%m%d}"
        scope = f"{date_text}/{self._key.region}/{self._key.service}/aws4_request"
        string_to_sign = "\n".join(
            (
                ALGORITHM,
                amz_date(signed_at),
                scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            )
        )
        signature = hmac.new(self._signing_key(date_text), string_to_sign.encode("utf-8"), hashlib.sha256)
        return (
            f"{ALGORITHM} Credential={self._key.access_key_id}/{scope}, "
            f"SignedHeaders={';'.join(signed_header_names)}, Signature={signature.hexdigest()}"
        )

    def _signing_key(self, date_text: str) -> bytes:
        signing_key = f"AWS4{self._key.secret_access_key}".encode()
        for part in (date_text, self._key.region, self._key.service, "aws4_request"):
            signing_key = hmac.new(signing_key, part.encode("utf-8"), hashlib.sha256).digest()
        return signing_key


def amz_date(moment: datetime) -> str:
    """``moment`` as the ``x-amz-date`` header writes it, such as ``20130524T000000Z``."""
    require_utc(moment, field_name="moment")
    return f"{moment:%Y%m%dT%H%M%SZ}"


def canonical_query(query: Sequence[tuple[str, str]]) -> str:
    """The query string as SigV4 signs it: names and values encoded, sorted, an empty value as ``name=``."""
    encoded_pairs = sorted(
        (quote(name, safe=_UNRESERVED_CHARACTERS), quote(value, safe=_UNRESERVED_CHARACTERS))
        for name, value in query
    )
    return "&".join(f"{name}={value}" for name, value in encoded_pairs)
