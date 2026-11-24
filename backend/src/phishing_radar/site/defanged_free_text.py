import re
import sys
import unicodedata
from functools import cache
from itertools import compress
from typing import Final

IPV4_LABEL_COUNT: Final = 4
_DEFANGED_DOT: Final = "[.]"
_SCHEME_PATTERN: Final = re.compile(r"\bhttp(s?)://", re.IGNORECASE)
_DOT_CHARACTERS: Final = ".\u2024\u3002\ufe52\uff0e\uff61"
_DOT_PATTERN: Final = re.compile(f"[{_DOT_CHARACTERS}]")
_JOINING_CATEGORIES: Final = frozenset({"Mn", "Mc", "Me", "Cf"})


def defang_free_text(text: str) -> str:
    """Text with ``http`` schemes made ``hxxp`` and the dots of every host name and IPv4 address bracketed."""
    without_schemes = _SCHEME_PATTERN.sub(_defang_scheme, text)
    return _dotted_token_pattern().sub(_defang_dotted_token, without_schemes)


def bracket_dots(text: str) -> str:
    """Every dot, in any of the forms IDNA reads as one, written ``[.]``: ``login[.]example[.]test``."""
    return _DOT_PATTERN.sub(_DEFANGED_DOT, text)


def defang_optional_free_text(text: str | None) -> str | None:
    """``defang_free_text`` for a value that may be missing."""
    return None if text is None else defang_free_text(text)


@cache
def _dotted_token_pattern() -> re.Pattern[str]:
    label_character = rf"[\w{_joining_character_ranges()}-]"
    return re.compile(rf"(?<!{label_character}){label_character}+(?:[{_DOT_CHARACTERS}]{label_character}+)+")


def _joining_character_ranges() -> str:
    code_points = range(sys.maxunicode + 1)
    is_joining = (
        category in _JOINING_CATEGORIES for category in map(unicodedata.category, map(chr, code_points))
    )
    ranges: list[tuple[int, int]] = []
    for code_point in compress(code_points, is_joining):
        if ranges and ranges[-1][1] == code_point - 1:
            ranges[-1] = (ranges[-1][0], code_point)
        else:
            ranges.append((code_point, code_point))
    return "".join(rf"\U{first:08x}-\U{last:08x}" for first, last in ranges)


def _defang_scheme(match: re.Match[str]) -> str:
    return f"hxxp{match.group(1)}://"


def _defang_dotted_token(match: re.Match[str]) -> str:
    token = match.group()
    labels = _DOT_PATTERN.split(token)
    is_plain_number = all(label.isdigit() for label in labels) and len(labels) != IPV4_LABEL_COUNT
    return token if is_plain_number else bracket_dots(token)
