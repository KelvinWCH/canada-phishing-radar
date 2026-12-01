import unicodedata

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton, fold_ascii_lookalikes

CYRILLIC_SMALL_A = "\u0430"
CYRILLIC_CAPITAL_A = "\u0410"
ZERO_WIDTH_SPACE = "\u200b"
SOFT_HYPHEN = "\u00ad"


def test_skeleton_of_a_cyrillic_lookalike_equals_the_latin_skeleton(
    confusable_skeleton: ConfusableSkeleton,
) -> None:
    assert confusable_skeleton.to_skeleton(f"ex{CYRILLIC_SMALL_A}mple") == confusable_skeleton.to_skeleton(
        "example"
    )


def test_skeleton_follows_unicode_even_for_ascii_letters(
    confusable_skeleton: ConfusableSkeleton,
) -> None:
    assert confusable_skeleton.to_skeleton("example") == "exarnple"
    assert confusable_skeleton.to_skeleton("examp1e") == "exarnple"


@pytest.mark.parametrize(
    "text",
    [
        "example",
        f"ex{CYRILLIC_SMALL_A}mple",
        f"EX{CYRILLIC_CAPITAL_A}MPLE",
        "ex\u00e4mple",
        "\u00e9xample",
        "examp1e",
        "exarnple",
        "EXAMPLE",
        f"exa{ZERO_WIDTH_SPACE}mple",
        f"exa{SOFT_HYPHEN}mple",
    ],
)
def test_lookalike_forms_of_disguised_spellings_read_as_the_plain_word(
    text: str, confusable_skeleton: ConfusableSkeleton
) -> None:
    assert confusable_skeleton.to_lookalike_form(text) == "example"


@pytest.mark.parametrize(
    ("text", "expected"),
    [("l0gin", "login"), ("vvallet", "wallet"), ("rnaple", "maple"), ("1ogin", "login"), ("g00d", "good")],
)
def test_lookalike_form_folds_ascii_lookalikes(
    text: str, expected: str, confusable_skeleton: ConfusableSkeleton
) -> None:
    assert confusable_skeleton.to_lookalike_form(text) == expected


def test_fold_ascii_lookalikes_applies_each_documented_replacement() -> None:
    assert fold_ascii_lookalikes("0-1-l-rn-vv") == "o-l-l-m-w"


def test_default_ignorable_characters_are_dropped_from_the_skeleton(
    confusable_skeleton: ConfusableSkeleton,
) -> None:
    assert confusable_skeleton.to_skeleton(f"lo{ZERO_WIDTH_SPACE}gin") == confusable_skeleton.to_skeleton(
        "login"
    )


def test_find_characters_like_lists_confusable_letters(confusable_skeleton: ConfusableSkeleton) -> None:
    lookalikes = confusable_skeleton.find_characters_like("a")

    assert CYRILLIC_SMALL_A in lookalikes
    assert "a" not in lookalikes
    assert confusable_skeleton.find_characters_like("not a prototype") == frozenset()


@given(text=st.from_regex(r"[a-z0-9-]{0,30}", fullmatch=True))
def test_ascii_shortcut_gives_the_same_lookalike_form_as_the_full_path(
    text: str, confusable_skeleton: ConfusableSkeleton
) -> None:
    skeleton = confusable_skeleton.to_skeleton(text)
    unaccented = "".join(
        character
        for character in unicodedata.normalize("NFD", skeleton)
        if unicodedata.category(character) != "Mn"
    )

    assert confusable_skeleton.to_lookalike_form(text) == fold_ascii_lookalikes(unaccented.lower())


@given(text=st.text(alphabet=st.characters(codec="utf-8"), max_size=20))
def test_lookalike_form_is_lowercase_and_never_fails(
    text: str, confusable_skeleton: ConfusableSkeleton
) -> None:
    lookalike_form = confusable_skeleton.to_lookalike_form(text)

    assert lookalike_form == lookalike_form.lower()


def test_parse_reads_the_confusables_format() -> None:
    table_text = (
        "\ufeff# confusables.txt\n"
        "0430 ;\t0061 ;\tMA\t# CYRILLIC SMALL LETTER A -> LATIN SMALL LETTER A\n"
        "\n"
        "217F ;\t006D ;\tMA\t# SMALL ROMAN NUMERAL ONE THOUSAND -> LATIN SMALL LETTER M\n"
    )

    skeleton = ConfusableSkeleton.parse(table_text)

    assert skeleton.to_skeleton(f"ex{CYRILLIC_SMALL_A}\u217fple") == "example"
    assert skeleton.find_characters_like("m") == frozenset({"\u217f"})


@pytest.mark.parametrize(
    "table_text",
    [
        "0430 ; 0061\n",
        "0430 ; 0061 ; SL\n",
        "0430 0431 ; 0061 ; MA\n",
        "zz ; 0061 ; MA\n",
        "0430 ; ; MA\n",
        "# only a comment\n",
    ],
)
def test_parse_rejects_malformed_tables(table_text: str) -> None:
    with pytest.raises(InvalidValueError):
        ConfusableSkeleton.parse(table_text)


def test_constructor_rejects_mappings_from_more_than_one_character() -> None:
    with pytest.raises(InvalidValueError):
        ConfusableSkeleton({"ab": "x"})
