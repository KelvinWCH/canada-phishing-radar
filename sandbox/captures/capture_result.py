import json
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Final

from captures.capture_errors import InvalidValueError
from captures.capture_id import CandidateId, CaptureId, is_candidate_id, is_capture_id
from captures.clock import format_utc_timestamp, is_utc
from captures.page_code_sign import PageCodeSign
from captures.redirect_steps import MAX_REDIRECT_STEPS, RedirectStep, steps_to_json
from captures.site_builder import SiteBuilder
from captures.url import MAX_URL_LENGTH

RESULT_SCHEMA_VERSION: Final = 3
MAX_TITLE_LENGTH: Final = 300
MAX_ERROR_LENGTH: Final = 200
MAX_FORM_ACTION_DOMAIN_NAMES: Final = 50
MAX_LOADED_FROM_DOMAIN_NAMES: Final = 50
MAX_DOMAIN_NAME_LENGTH: Final = 253
SCREENSHOT_FILE_NAME: Final = "screenshot.png"
MAX_RESULT_BYTES: Final = 64_000
_SHA256_PATTERN: Final = re.compile(r"[0-9a-f]{64}")
_PERCEPTUAL_HASH_PATTERN: Final = re.compile(r"[0-9a-f]{16}")
_DROPPED_CHARACTER_CATEGORIES: Final = frozenset({"Cc", "Cf", "Cs"})
_KEPT_JOINERS: Final = frozenset({"\N{ZERO WIDTH NON-JOINER}", "\N{ZERO WIDTH JOINER}"})

type JsonValue = str | int | float | bool | Sequence[JsonValue] | Mapping[str, JsonValue] | None


class CaptureStatus(StrEnum):
    """How a capture ended."""

    OK = "ok"
    TIMEOUT = "timeout"
    ERROR = "error"
    BLOCKED = "blocked"


@dataclass(frozen=True, slots=True, kw_only=True)
class CaptureResult:
    """Everything one capture reports."""

    capture_id: CaptureId | None
    candidate_id: CandidateId | None
    status: CaptureStatus
    error: str | None
    requested_url: str | None
    final_url: str | None
    title: str | None
    has_login_form: bool | None
    form_action_domain_names: tuple[str, ...]
    page_code_signs: tuple[str, ...] | None
    site_builders: tuple[str, ...] | None
    loaded_from_domain_names: tuple[str, ...]
    redirect_steps: tuple[RedirectStep, ...] | None
    html_sha256: str | None
    perceptual_hash: str | None
    screenshot_file: str | None
    started_at: datetime
    finished_at: datetime

    def __post_init__(self) -> None:
        self._check_ids_and_ending()
        self._check_page_facts()
        self._check_page_code()
        if not (is_utc(self.started_at) and is_utc(self.finished_at)):
            raise InvalidValueError("result times must be timezone-aware UTC")
        if self.finished_at < self.started_at:
            raise InvalidValueError("a capture can't finish before it starts")

    def _check_ids_and_ending(self) -> None:
        if self.capture_id is not None and not is_capture_id(self.capture_id):
            raise InvalidValueError("capture_id must be 16 lowercase hex characters")
        if self.candidate_id is not None and not is_candidate_id(self.candidate_id):
            raise InvalidValueError("candidate_id must be 12 lowercase hex characters")
        if (self.status is CaptureStatus.OK) != (self.error is None):
            raise InvalidValueError("an ok result has no error, and every other result says why")
        if self.error is not None and not 0 < len(self.error) <= MAX_ERROR_LENGTH:
            raise InvalidValueError(f"error must have 1 to {MAX_ERROR_LENGTH} characters")
        if self.requested_url is not None and not 0 < len(self.requested_url) <= MAX_URL_LENGTH:
            raise InvalidValueError(f"requested_url must have 1 to {MAX_URL_LENGTH} characters")

    def _check_page_facts(self) -> None:
        if self.final_url is not None and not _is_short_ascii(self.final_url, max_length=MAX_URL_LENGTH):
            raise InvalidValueError(f"final_url must have 1 to {MAX_URL_LENGTH} ASCII characters")
        if self.title is not None and not 0 < len(self.title) <= MAX_TITLE_LENGTH:
            raise InvalidValueError(f"title must have 1 to {MAX_TITLE_LENGTH} characters")
        if len(self.form_action_domain_names) > MAX_FORM_ACTION_DOMAIN_NAMES:
            raise InvalidValueError("too many form action domain names")
        if not all(
            _is_short_ascii(domain_name, max_length=MAX_DOMAIN_NAME_LENGTH)
            for domain_name in self.form_action_domain_names
        ):
            raise InvalidValueError(
                f"form action domain names must have 1 to {MAX_DOMAIN_NAME_LENGTH} ASCII characters"
            )
        if self.html_sha256 is not None and not _SHA256_PATTERN.fullmatch(self.html_sha256):
            raise InvalidValueError("html_sha256 must be 64 lowercase hex characters")
        if self.perceptual_hash is not None and not _PERCEPTUAL_HASH_PATTERN.fullmatch(self.perceptual_hash):
            raise InvalidValueError("perceptual_hash must be 16 lowercase hex characters")
        if self.screenshot_file not in {None, SCREENSHOT_FILE_NAME}:
            raise InvalidValueError(f"screenshot_file must be {SCREENSHOT_FILE_NAME!r} or missing")

    def _check_page_code(self) -> None:
        if self.page_code_signs is not None and self.page_code_signs != _in_sign_order(self.page_code_signs):
            raise InvalidValueError(
                "page code signs must be PageCodeSign values, each once, in the enum's order"
            )
        if self.site_builders is not None and self.site_builders != _in_builder_order(self.site_builders):
            raise InvalidValueError(
                "site builders must be SiteBuilder values, each once, in the enum's order"
            )
        if self.redirect_steps is not None and len(self.redirect_steps) > MAX_REDIRECT_STEPS:
            raise InvalidValueError(f"a result holds at most {MAX_REDIRECT_STEPS} redirect steps")
        domain_names = self.loaded_from_domain_names
        if len(domain_names) > MAX_LOADED_FROM_DOMAIN_NAMES:
            raise InvalidValueError("too many domain names the page loaded files from")
        if not all(
            _is_short_ascii(domain_name, max_length=MAX_DOMAIN_NAME_LENGTH) for domain_name in domain_names
        ):
            raise InvalidValueError(
                f"loaded-from domain names must have 1 to {MAX_DOMAIN_NAME_LENGTH} ASCII characters"
            )
        if list(domain_names) != sorted(set(domain_names)):
            raise InvalidValueError("loaded-from domain names must be sorted, each once")

    def to_json_bytes(self) -> bytes:
        text = json.dumps(self.to_json_object(), ensure_ascii=True, indent=2) + "\n"
        return text.encode("ascii")

    def to_json_object(self) -> dict[str, JsonValue]:
        return {
            "schema_version": RESULT_SCHEMA_VERSION,
            "capture_id": self.capture_id,
            "candidate_id": self.candidate_id,
            "status": self.status.value,
            "error": self.error,
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "title": self.title,
            "has_login_form": self.has_login_form,
            "form_action_domain_names": self.form_action_domain_names,
            "page_code_signs": self.page_code_signs,
            "site_builders": self.site_builders,
            "loaded_from_domain_names": self.loaded_from_domain_names,
            "redirect_steps": steps_to_json(self.redirect_steps),
            "html_sha256": self.html_sha256,
            "perceptual_hash": self.perceptual_hash,
            "screenshot_file": self.screenshot_file,
            "started_at": format_utc_timestamp(self.started_at),
            "finished_at": format_utc_timestamp(self.finished_at),
        }


def clean_title(raw: str) -> str | None:
    """Collapse whitespace, drop control and invisible characters, cut to 300; ``None`` if nothing is left."""
    kept = "".join(
        character
        for character in raw
        if character.isspace()
        or character in _KEPT_JOINERS
        or unicodedata.category(character) not in _DROPPED_CHARACTER_CATEGORIES
    )
    collapsed = " ".join(kept.split())
    return collapsed[:MAX_TITLE_LENGTH] or None


def _is_short_ascii(text: str, *, max_length: int) -> bool:
    return 0 < len(text) <= max_length and text.isascii()


def _in_sign_order(values: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sign.value for sign in PageCodeSign if sign.value in values)


def _in_builder_order(values: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(builder.value for builder in SiteBuilder if builder.value in values)


def shorten_error(message: str) -> str:
    """Cut an error message to the result's length limit."""
    return message[:MAX_ERROR_LENGTH]
