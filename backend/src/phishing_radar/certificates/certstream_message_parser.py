import math
import re
from datetime import UTC, datetime
from typing import Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from phishing_radar.certificates.models.certificate import MAX_ISSUER_LENGTH, Certificate
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.display_text import clean_display_text
from phishing_radar.common.models.errors import InvalidValueError

CERTIFICATE_UPDATE_MESSAGE_TYPE: Final = "certificate_update"
HEARTBEAT_MESSAGE_TYPE: Final = "heartbeat"
_HEX_DIGEST_PATTERN: Final = re.compile(r"[0-9a-f]{64}|[0-9a-f]{40}")
_MAX_LOG_NAME_LENGTH: Final = 200
_THIRD_PARTY_MODEL_CONFIG: Final = ConfigDict(frozen=True, strict=True, extra="ignore")


class _DistinguishedName(BaseModel):
    """The parts of a certificate subject or issuer name that we read."""

    model_config = _THIRD_PARTY_MODEL_CONFIG

    organization: str | None = Field(default=None, alias="O")
    common_name: str | None = Field(default=None, alias="CN")
    aggregated: str | None = None


class _LeafCertificate(BaseModel):
    """The certificate itself, as certstream-server-go describes it."""

    model_config = _THIRD_PARTY_MODEL_CONFIG

    all_domains: list[str]
    fingerprint: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    not_before: float | None = None
    not_after: float | None = None
    issuer: _DistinguishedName | None = None


class _LogSource(BaseModel):
    """The Certificate Transparency log the certificate came from."""

    model_config = _THIRD_PARTY_MODEL_CONFIG

    name: str | None = None


class _CertificateUpdate(BaseModel):
    """The ``data`` part of a ``certificate_update`` message."""

    model_config = _THIRD_PARTY_MODEL_CONFIG

    leaf_cert: _LeafCertificate
    seen: float | None = None
    source: _LogSource | None = None


class _StreamMessage(BaseModel):
    """Any message on the stream."""

    model_config = _THIRD_PARTY_MODEL_CONFIG

    message_type: str
    data: _CertificateUpdate | None = None


class CertstreamMessageParser:
    """Parses one stream message into a ``Certificate``, or ``None`` for a heartbeat."""

    def __init__(self, clock: Clock) -> None:
        self._clock = clock

    def parse(self, raw_message: bytes) -> Certificate | None:
        try:
            message = _StreamMessage.model_validate_json(raw_message)
        except ValidationError as error:
            raise InvalidValueError("certificate stream message is not in the expected format") from error
        if message.message_type == HEARTBEAT_MESSAGE_TYPE:
            return None
        if message.message_type != CERTIFICATE_UPDATE_MESSAGE_TYPE or message.data is None:
            raise InvalidValueError(
                f"unexpected certificate stream message type {message.message_type[:40]!r}"
            )
        return self._to_certificate(message.data)

    def _to_certificate(self, update: _CertificateUpdate) -> Certificate:
        leaf = update.leaf_cert
        seen_at = _utc_from_epoch_seconds(update.seen)
        return Certificate(
            fingerprint=_pick_fingerprint(leaf),
            domain_names=Certificate.parse_domain_names(leaf.all_domains),
            issuer_name=_pick_issuer_name(leaf.issuer),
            not_before=_utc_from_epoch_seconds(leaf.not_before),
            not_after=_utc_from_epoch_seconds(leaf.not_after),
            seen_at=seen_at if seen_at is not None else self._clock.now(),
            log_name=_pick_log_name(update.source),
        )


def _pick_fingerprint(leaf: _LeafCertificate) -> str:
    for raw_fingerprint in (leaf.sha256, leaf.fingerprint, leaf.sha1):
        if raw_fingerprint is None:
            continue
        fingerprint = Certificate.normalize_fingerprint(raw_fingerprint)
        if _HEX_DIGEST_PATTERN.fullmatch(fingerprint):
            return fingerprint
    raise InvalidValueError("certificate has no valid SHA-256 or SHA-1 fingerprint")


def _pick_issuer_name(issuer: _DistinguishedName | None) -> str | None:
    if issuer is None:
        return None
    for name in (issuer.organization, issuer.common_name, issuer.aggregated):
        issuer_name = clean_display_text(name, max_length=MAX_ISSUER_LENGTH)
        if issuer_name is not None:
            return issuer_name
    return None


def _pick_log_name(source: _LogSource | None) -> str | None:
    if source is None or source.name is None or not source.name.strip():
        return None
    return source.name.strip()[:_MAX_LOG_NAME_LENGTH]


def _utc_from_epoch_seconds(seconds: float | None) -> datetime | None:
    if seconds is None or not math.isfinite(seconds):
        return None
    try:
        return datetime.fromtimestamp(seconds, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None
