import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass, field
from html.parser import HTMLParser
from itertools import pairwise
from typing import Final, Self, override
from urllib.parse import urlsplit

from captures.capture_errors import InvalidValueError
from captures.page_code_sign import PageCodeSign
from captures.page_forms import MAX_HTML_CHARACTERS
from captures.site_builder import SiteBuilder

CHAT_APP_ADDRESSES: Final = (
    "api.telegram.org/bot",
    "discord.com/api/webhooks/",
    "discordapp.com/api/webhooks/",
)
SEARCH_ENGINE_ROBOT_NAMES: Final = frozenset({"robots", "googlebot"})
MAX_FIELD_ATTRIBUTE_CHARACTERS: Final = 1_000
GENERATOR_PREFIXES: Final = (
    ("wix.com", SiteBuilder.WIX),
    ("wordpress", SiteBuilder.WORDPRESS),
    ("webflow", SiteBuilder.WEBFLOW),
    ("framer", SiteBuilder.FRAMER),
    ("v0.dev", SiteBuilder.V0),
    ("v0.app", SiteBuilder.V0),
    ("tilda", SiteBuilder.TILDA),
    ("starfield technologies; go daddy website builder", SiteBuilder.GODADDY),
    ("go daddy website builder", SiteBuilder.GODADDY),
    ("lovable", SiteBuilder.LOVABLE),
)
LOVABLE_AUTHORS: Final = frozenset({"lovable", "gpt engineer"})
LOVABLE_BADGE_ID: Final = "lovable-badge"
SCRIPT_HOST_BUILDERS: Final = (
    ("gpteng.co", SiteBuilder.LOVABLE),
    ("parastorage.com", SiteBuilder.WIX),
    ("squarespace.com", SiteBuilder.SQUARESPACE),
    ("cdn.shopify.com", SiteBuilder.SHOPIFY),
    ("website-files.com", SiteBuilder.WEBFLOW),
    ("framerusercontent.com", SiteBuilder.FRAMER),
    ("tildacdn.com", SiteBuilder.TILDA),
    ("base44.app", SiteBuilder.BASE44),
    ("base44.com", SiteBuilder.BASE44),
)
REPLIT_HOST: Final = "replit.com"
REPLIT_BANNER_PATH_PREFIX: Final = "/public/js/"
BOLT_HOST: Final = "bolt.new"
MAX_MARK_ATTRIBUTE_CHARACTERS: Final = 2_000

_EVAL_OF_DECODED_CODE_PATTERN: Final = re.compile(
    r"\beval\s*\(\s*(?:window\s*\.\s*)?"
    r"(?:atob|unescape|decodeURIComponent|decodeURI|String\s*\.\s*fromCharCode)\s*\("
)
_PACKED_CODE_PATTERN: Final = re.compile(
    r"\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,"
)
_WRITE_OF_DECODED_CODE_PATTERN: Final = re.compile(
    r"\bdocument\s*\.\s*write\s*\(\s*(?:window\s*\.\s*)?(?:unescape|atob|decodeURIComponent)\s*\("
)
_CODE_HIDING_PATTERNS: Final = (
    _EVAL_OF_DECODED_CODE_PATTERN,
    _PACKED_CODE_PATTERN,
    _WRITE_OF_DECODED_CODE_PATTERN,
)
_WEBDRIVER_PATTERN: Final = re.compile(r"\bnavigator\s*(?:\.\s*webdriver\b|\[\s*[\"']webdriver[\"']\s*\])")
_RETURN_FALSE_PATTERN: Final = re.compile(r"\breturn\s+false\b")
_CAMEL_CASE_BOUNDARY_PATTERN: Final = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_WORD_PATTERN: Final = re.compile(r"[a-z0-9]+")
_AUTOCOMPLETE_TOKEN_PATTERN: Final = re.compile(r"[^\t\n\f\r ]+")
_URL_TRIMMED_CHARACTERS: Final = "".join(chr(code) for code in range(0x21))
_URL_DROPPED_CHARACTERS: Final = str.maketrans("", "", "\t\n\r")


@dataclass(frozen=True, slots=True, kw_only=True)
class _FieldKind:
    """A kind of input a page may ask for, and the attribute values that mark an input as one."""

    sign: PageCodeSign
    autocomplete_tokens: frozenset[str]
    name_words: frozenset[str]
    name_word_pairs: frozenset[tuple[str, str]]


_FIELD_KINDS: Final = (
    _FieldKind(
        sign=PageCodeSign.ASKS_FOR_CARD_NUMBER,
        autocomplete_tokens=frozenset({"cc-number", "cc-csc", "cc-exp"}),
        name_words=frozenset(
            {"cvv", "cvv2", "cvc", "cvc2", "ccnum", "ccnumber", "cardnumber", "creditcard", "cardno"}
        ),
        name_word_pairs=frozenset(
            {("card", "number"), ("cc", "number"), ("cc", "num"), ("credit", "card"), ("card", "no")}
        ),
    ),
    _FieldKind(
        sign=PageCodeSign.ASKS_FOR_ONE_TIME_CODE,
        autocomplete_tokens=frozenset({"one-time-code"}),
        name_words=frozenset({"otp", "totp", "2fa", "mfa"}),
        name_word_pairs=frozenset(
            {("sms", "code"), ("verification", "code"), ("auth", "code"), ("one", "time")}
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class PageCode:
    """The page code signs and site builder marks in one document's HTML, or in a page's and its frames'."""

    signs: tuple[PageCodeSign, ...]
    site_builders: tuple[SiteBuilder, ...] = field(default=())

    def __post_init__(self) -> None:
        if self.signs != _in_sign_order(self.signs):
            raise InvalidValueError("page code signs must be unique and in PageCodeSign order")
        if self.site_builders != _in_builder_order(self.site_builders):
            raise InvalidValueError("site builders must be unique and in SiteBuilder order")

    @classmethod
    def scan(cls, html: str) -> Self:
        text = html[:MAX_HTML_CHARACTERS]
        parser = _CodeParser()
        parser.feed(text)
        parser.close()
        signs = set(parser.signs)
        if _names_chat_app(text):
            signs.add(PageCodeSign.SENDS_TO_CHAT_APP)
        return cls(_in_sign_order(signs), _in_builder_order(parser.site_builders))

    def combined_with(self, other: Self) -> Self:
        return type(self)(
            _in_sign_order({*self.signs, *other.signs}),
            _in_builder_order({*self.site_builders, *other.site_builders}),
        )


class _CodeParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.signs: set[PageCodeSign] = set()
        self.site_builders: set[SiteBuilder] = set()
        self._script_parts: list[str] | None = None
        self._script_character_budget = MAX_HTML_CHARACTERS

    @override
    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes: dict[str, str] = {}
        for name, value in attrs:
            attributes.setdefault(name, value or "")
        menu_handler = attributes.get("oncontextmenu")
        if menu_handler is not None and _cancels_event(menu_handler.lower()):
            self.signs.add(PageCodeSign.BLOCKS_RIGHT_CLICK)
        if attributes.get("id", "").strip().lower() == LOVABLE_BADGE_ID:
            self.site_builders.add(SiteBuilder.LOVABLE)
        if tag == "input":
            self._read_input(attributes)
        elif tag == "meta":
            self._read_meta(attributes)
        elif tag == "script":
            self._open_script(attributes)
        elif tag == "a" and _host_of(attributes.get("href", "")) == BOLT_HOST:
            self.site_builders.add(SiteBuilder.BOLT)

    @override
    def handle_endtag(self, tag: str) -> None:
        if tag == "script":
            self._close_script()

    @override
    def handle_data(self, data: str) -> None:
        if self._script_parts is None or self._script_character_budget <= 0:
            return
        part = data[: self._script_character_budget]
        self._script_parts.append(part)
        self._script_character_budget -= len(part)

    @override
    def close(self) -> None:
        super().close()
        self._close_script()

    def _read_input(self, attributes: Mapping[str, str]) -> None:
        if attributes.get("type", "").lower() == "hidden":
            return
        autocomplete = attributes.get("autocomplete", "")[:MAX_FIELD_ATTRIBUTE_CHARACTERS].lower()
        autocomplete_tokens = set(_AUTOCOMPLETE_TOKEN_PATTERN.findall(autocomplete))
        word_lists = [
            _find_words(attributes.get(key, "")[:MAX_FIELD_ATTRIBUTE_CHARACTERS]) for key in ("name", "id")
        ]
        for kind in _FIELD_KINDS:
            if _is_field_of_kind(kind, autocomplete_tokens=autocomplete_tokens, word_lists=word_lists):
                self.signs.add(kind.sign)

    def _read_meta(self, attributes: Mapping[str, str]) -> None:
        name = attributes.get("name", "").strip().lower()
        content = attributes.get("content", "")[:MAX_MARK_ATTRIBUTE_CHARACTERS].strip().lower()
        if name in SEARCH_ENGINE_ROBOT_NAMES and "noindex" in content:
            self.signs.add(PageCodeSign.HIDES_FROM_SEARCH_ENGINES)
        elif name == "generator":
            self.site_builders.update(
                builder for prefix, builder in GENERATOR_PREFIXES if content.startswith(prefix)
            )
        elif name == "author" and content in LOVABLE_AUTHORS:
            self.site_builders.add(SiteBuilder.LOVABLE)

    def _open_script(self, attributes: Mapping[str, str]) -> None:
        if "src" not in attributes:
            self._script_parts = []
            return
        self._script_parts = None
        if _is_data_url(attributes["src"]):
            self.signs.add(PageCodeSign.HIDES_ITS_CODE)
        builder = _find_script_builder(attributes["src"])
        if builder is not None:
            self.site_builders.add(builder)

    def _close_script(self) -> None:
        if self._script_parts is not None:
            self.signs.update(_find_script_signs("".join(self._script_parts)))
            self._script_parts = None


def _find_script_signs(script: str) -> set[PageCodeSign]:
    signs: set[PageCodeSign] = set()
    lowered = script.lower()
    if "contextmenu" in lowered and _cancels_event(lowered):
        signs.add(PageCodeSign.BLOCKS_RIGHT_CLICK)
    if any(pattern.search(script) for pattern in _CODE_HIDING_PATTERNS):
        signs.add(PageCodeSign.HIDES_ITS_CODE)
    if _WEBDRIVER_PATTERN.search(script):
        signs.add(PageCodeSign.CHECKS_FOR_AUTOMATION)
    return signs


def _cancels_event(lowered_code: str) -> bool:
    return "preventdefault" in lowered_code or _RETURN_FALSE_PATTERN.search(lowered_code) is not None


def _names_chat_app(html: str) -> bool:
    text = html.lower().replace("\\/", "/")
    return any(address in text for address in CHAT_APP_ADDRESSES)


def _is_data_url(text: str) -> bool:
    url_text = text.strip(_URL_TRIMMED_CHARACTERS).translate(_URL_DROPPED_CHARACTERS)
    return url_text[:5].lower() == "data:"


def _find_words(name: str) -> list[str]:
    return _WORD_PATTERN.findall(_CAMEL_CASE_BOUNDARY_PATTERN.sub(" ", name).lower())


def _is_field_of_kind(
    kind: _FieldKind, *, autocomplete_tokens: set[str], word_lists: list[list[str]]
) -> bool:
    if not kind.autocomplete_tokens.isdisjoint(autocomplete_tokens):
        return True
    return any(
        not kind.name_words.isdisjoint(words) or not kind.name_word_pairs.isdisjoint(pairwise(words))
        for words in word_lists
    )


def _in_sign_order(signs: Collection[PageCodeSign]) -> tuple[PageCodeSign, ...]:
    return tuple(sign for sign in PageCodeSign if sign in signs)


def _in_builder_order(site_builders: Collection[SiteBuilder]) -> tuple[SiteBuilder, ...]:
    return tuple(builder for builder in SiteBuilder if builder in site_builders)


def _split_address(text: str) -> tuple[str, str] | None:
    url_text = text[:MAX_MARK_ATTRIBUTE_CHARACTERS].strip(_URL_TRIMMED_CHARACTERS)
    try:
        parts = urlsplit(url_text.translate(_URL_DROPPED_CHARACTERS))
        host = parts.hostname
    except ValueError:
        return None
    if parts.scheme not in {"", "http", "https"} or not host:
        return None
    return host.lower(), parts.path


def _host_of(text: str) -> str | None:
    address = _split_address(text)
    return None if address is None else address[0]


def _find_script_builder(source: str) -> SiteBuilder | None:
    address = _split_address(source)
    if address is None:
        return None
    host, path = address
    for builder_host, builder in SCRIPT_HOST_BUILDERS:
        if host == builder_host or host.endswith(f".{builder_host}"):
            return builder
    if host == REPLIT_HOST and path.startswith(REPLIT_BANNER_PATH_PREFIX):
        return SiteBuilder.REPLIT
    return None
