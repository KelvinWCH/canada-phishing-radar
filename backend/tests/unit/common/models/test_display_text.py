import unicodedata

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.common.models.display_text import clean_display_text


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, None),
        ("", None),
        ("   \n\t ", None),
        ("  Example   Bank \n Sign In ", "Example Bank Sign In"),
        ("Example\u202eBank", "Example Bank"),
        ("Exam\u200bple", "Exam ple"),
        ("\x00\x1b[31mred", "[31mred"),
    ],
)
def test_clean_display_text_collapses_spaces_and_removes_hidden_characters(
    raw: str | None, expected: str | None
) -> None:
    assert clean_display_text(raw, max_length=100) == expected


def test_clean_display_text_cuts_to_the_maximum_length_without_trailing_spaces() -> None:
    assert clean_display_text("abcd efgh", max_length=5) == "abcd"


@given(st.text(), st.integers(min_value=1, max_value=50))
def test_clean_display_text_output_is_short_visible_and_stable(raw: str, max_length: int) -> None:
    cleaned = clean_display_text(raw, max_length=max_length)

    if cleaned is not None:
        assert 0 < len(cleaned) <= max_length
        assert cleaned == cleaned.strip()
        assert not any(unicodedata.category(character).startswith("C") for character in cleaned)
        assert clean_display_text(cleaned, max_length=max_length) == cleaned
