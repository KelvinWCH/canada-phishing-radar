import unicodedata
from typing import Final

_CONTROL_CATEGORY_PREFIX: Final = "C"


def clean_display_text(raw: str | None, *, max_length: int) -> str | None:
    """Text with control and formatting characters made spaces, spaces collapsed, and cut to fit."""
    if raw is None:
        return None
    visible = "".join(
        " " if unicodedata.category(character).startswith(_CONTROL_CATEGORY_PREFIX) else character
        for character in raw
    )
    collapsed = " ".join(visible.split())[:max_length].strip()
    return collapsed or None
