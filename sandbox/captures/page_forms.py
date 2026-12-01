from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Final, Self, override
from urllib.parse import urljoin, urlsplit

from captures.capture_errors import InvalidUrlError, InvalidValueError
from captures.capture_result import MAX_DOMAIN_NAME_LENGTH
from captures.request_policy import ALLOWED_SCHEMES, parse_host

MAX_ACTION_DOMAIN_NAMES: Final = 50
MAX_HTML_CHARACTERS: Final = 4_000_000


@dataclass(frozen=True, slots=True, kw_only=True)
class PageForms:
    """Login-form facts, read from HTML with the standard-library parser."""

    has_login_form: bool
    action_domain_names: tuple[str, ...]

    def __post_init__(self) -> None:
        if len(self.action_domain_names) > MAX_ACTION_DOMAIN_NAMES:
            raise InvalidValueError(f"at most {MAX_ACTION_DOMAIN_NAMES} form action domain names")

    @classmethod
    def scan(cls, html: str, *, document_url: str) -> Self:
        parser = _FormParser()
        parser.feed(html[:MAX_HTML_CHARACTERS])
        parser.close()
        base_url = _find_base_url(parser.base_href, document_url=document_url)
        domain_names = {
            domain_name
            for action in parser.actions
            if (domain_name := _find_action_domain_name(action, base_url=base_url, document_url=document_url))
        }
        return cls(
            has_login_form=parser.password_input_count > 0,
            action_domain_names=tuple(sorted(domain_names)[:MAX_ACTION_DOMAIN_NAMES]),
        )

    def combined_with(self, other: Self) -> Self:
        domain_names = sorted(set(self.action_domain_names) | set(other.action_domain_names))
        return type(self)(
            has_login_form=self.has_login_form or other.has_login_form,
            action_domain_names=tuple(domain_names[:MAX_ACTION_DOMAIN_NAMES]),
        )


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.base_href: str | None = None
        self.actions: list[str] = []
        self.password_input_count = 0

    @override
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes: dict[str, str] = {}
        for name, value in attrs:
            attributes.setdefault(name, (value or "").strip())
        if tag == "base" and self.base_href is None and "href" in attributes:
            self.base_href = attributes["href"]
        elif tag == "form":
            self.actions.append(attributes.get("action", ""))
        elif tag in {"button", "input"}:
            if "formaction" in attributes:
                self.actions.append(attributes["formaction"])
            if tag == "input" and attributes.get("type", "").lower() == "password":
                self.password_input_count += 1


def _find_base_url(base_href: str | None, *, document_url: str) -> str:
    if not base_href:
        return document_url
    try:
        return urljoin(document_url, base_href)
    except ValueError:
        return document_url


def _find_action_domain_name(action: str, *, base_url: str, document_url: str) -> str | None:
    try:
        target = document_url if action == "" else urljoin(base_url, action)
        parts = urlsplit(target)
        hostname = parts.hostname
    except ValueError:
        return None
    if parts.scheme not in ALLOWED_SCHEMES or not hostname:
        return None
    try:
        host = parse_host(hostname)
    except InvalidUrlError:
        return None
    if not isinstance(host, str):
        return None
    return host if len(host) <= MAX_DOMAIN_NAME_LENGTH else None
