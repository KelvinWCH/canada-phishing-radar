import re
from dataclasses import dataclass
from typing import Final, Self, override
from urllib.parse import SplitResult, urlsplit, urlunsplit

from captures.capture_errors import InvalidUrlError
from captures.defanged_text import DefangedText, defang_url
from captures.request_policy import ALLOWED_SCHEMES, Host, parse_host

MAX_URL_LENGTH: Final = 2000
_FORBIDDEN_CHARACTER_PATTERN: Final = re.compile("[\\s\\x00-\\x1f\\x7f-\\x9f\\\\\ud800-\udfff]")


@dataclass(frozen=True, slots=True)
class Url:
    """A validated http or https address, kept exactly as written."""

    text: str

    def __post_init__(self) -> None:
        if not self.text or len(self.text) > MAX_URL_LENGTH:
            raise InvalidUrlError(f"URL must have 1 to {MAX_URL_LENGTH} characters")
        if _FORBIDDEN_CHARACTER_PATTERN.search(self.text):
            raise InvalidUrlError("URL contains whitespace, control characters or backslashes")
        parts = _split(self.text)
        if parts.scheme not in ALLOWED_SCHEMES:
            raise InvalidUrlError("URL must use http or https")
        if not parts.hostname:
            raise InvalidUrlError("URL has no host")
        parse_host(parts.hostname)

    @classmethod
    def parse(cls, raw: str) -> Self:
        return cls(raw)

    @property
    def host(self) -> Host:
        hostname = _split(self.text).hostname
        if hostname is None:
            raise InvalidUrlError("URL has no host")
        return parse_host(hostname)

    def defanged(self) -> DefangedText:
        return defang_url(self.text)

    @override
    def __str__(self) -> str:
        return self.text


def shorten_final_url(text: str) -> str | None:
    """The URL a page ended on, cut to what a result may hold; ``None`` when it isn't an http(s) URL."""
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if parts.scheme not in ALLOWED_SCHEMES or not parts.netloc or not text.isascii():
        return None
    without_query = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    origin = urlunsplit((parts.scheme, parts.netloc, "/", "", ""))
    return next((url for url in (text, without_query, origin) if len(url) <= MAX_URL_LENGTH), None)


def _split(text: str) -> SplitResult:
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as error:
        raise InvalidUrlError("URL is malformed") from error
    if port == 0:
        raise InvalidUrlError("URL port must be between 1 and 65535")
    return parts
