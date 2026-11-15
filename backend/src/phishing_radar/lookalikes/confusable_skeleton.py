import importlib.resources
import unicodedata
from collections.abc import Mapping
from typing import Final, Self

from phishing_radar.common.models.errors import InvalidValueError

PACKAGED_TABLE_NAME: Final = "confusables.txt"
_PACKAGE: Final = "phishing_radar.lookalikes"
_BYTE_ORDER_MARK: Final = "\ufeff"
_COMMENT_START: Final = "#"
_FIELD_COUNT: Final = 3
_MAPPING_TYPE: Final = "MA"
_NONSPACING_MARK: Final = "Mn"

ASCII_LOOKALIKE_REPLACEMENTS: Final[tuple[tuple[str, str], ...]] = (
    ("0", "o"),
    ("1", "l"),
    ("rn", "m"),
    ("vv", "w"),
)

DEFAULT_IGNORABLE_RANGES: Final[tuple[tuple[int, int], ...]] = (
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
)


def fold_ascii_lookalikes(text: str) -> str:
    """Undo ASCII lookalikes in lowercase text: ``examp1e``, ``exarnple`` and ``g00gle`` read as letters."""
    folded = text
    for written, imitated in ASCII_LOOKALIKE_REPLACEMENTS:
        folded = folded.replace(written, imitated)
    return folded


class ConfusableSkeleton:
    """Maps text to its UTS #39 skeleton: two strings that look alike get the same skeleton."""

    def __init__(self, prototype_by_character: Mapping[str, str]) -> None:
        translation_table: dict[int, str | None] = {}
        characters_by_prototype: dict[str, set[str]] = {}
        for character, prototype in prototype_by_character.items():
            if len(character) != 1 or not prototype:
                raise InvalidValueError(f"a confusable maps one character to a prototype: {character!r}")
            translation_table[ord(character)] = prototype
            characters_by_prototype.setdefault(prototype, set()).add(character)
        for first_code_point, last_code_point in DEFAULT_IGNORABLE_RANGES:
            for code_point in range(first_code_point, last_code_point + 1):
                translation_table[code_point] = None
        self._translation_table = translation_table
        self._characters_by_prototype = {
            prototype: frozenset(characters) for prototype, characters in characters_by_prototype.items()
        }

    @classmethod
    def parse(cls, text: str) -> Self:
        prototype_by_character: dict[str, str] = {}
        for line_number, line in enumerate(text.removeprefix(_BYTE_ORDER_MARK).splitlines(), start=1):
            content = line.split(_COMMENT_START, 1)[0].strip()
            if content:
                character, prototype = _read_mapping(content, line_number)
                prototype_by_character[character] = prototype
        if not prototype_by_character:
            raise InvalidValueError("the confusables table has no mappings")
        return cls(prototype_by_character)

    @classmethod
    def load_packaged(cls) -> Self:
        resource = importlib.resources.files(_PACKAGE).joinpath(PACKAGED_TABLE_NAME)
        return cls.parse(resource.read_text(encoding="utf-8"))

    def to_skeleton(self, text: str) -> str:
        decomposed = unicodedata.normalize("NFD", text)
        return unicodedata.normalize("NFD", decomposed.translate(self._translation_table))

    def to_lookalike_form(self, text: str) -> str:
        if text.isascii():
            return fold_ascii_lookalikes(text.translate(self._translation_table).lower())
        skeleton = self.to_skeleton(text)
        unaccented = "".join(
            character for character in skeleton if unicodedata.category(character) != _NONSPACING_MARK
        )
        return fold_ascii_lookalikes(unaccented.lower())

    def find_characters_like(self, prototype: str) -> frozenset[str]:
        return self._characters_by_prototype.get(prototype, frozenset())


def _read_mapping(content: str, line_number: int) -> tuple[str, str]:
    fields = [field.strip() for field in content.split(";")]
    if len(fields) != _FIELD_COUNT or fields[2] != _MAPPING_TYPE:
        raise InvalidValueError(f"malformed confusables line {line_number}: {content[:40]!r}")
    try:
        source_code_points = [int(part, 16) for part in fields[0].split()]
        prototype = "".join(chr(int(part, 16)) for part in fields[1].split())
        if len(source_code_points) != 1 or not prototype:
            raise InvalidValueError(f"confusables line {line_number} must map one character")
        return chr(source_code_points[0]), prototype
    except ValueError as error:
        raise InvalidValueError(f"bad code point on confusables line {line_number}") from error
