import re
import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.site.defanged_free_text import defang_free_text, defang_optional_free_text

_LABELS = st.from_regex(r"[a-z][a-z0-9-]{0,8}[a-z0-9]", fullmatch=True)
_HOST_NAMES = st.lists(_LABELS, min_size=2, max_size=4).map(".".join)
_LINK_PATTERN = re.compile(r"\bhttps?://", re.IGNORECASE)
_DOT_CHARACTERS = (
    ".\N{ONE DOT LEADER}\N{IDEOGRAPHIC FULL STOP}\N{SMALL FULL STOP}\N{FULLWIDTH FULL STOP}"
    "\N{HALFWIDTH IDEOGRAPHIC FULL STOP}"
)
_LETTERS = st.characters(categories=("Ll", "Lu", "Lo"))
_JOINING_CHARACTERS = st.characters(categories=("Mn", "Mc", "Me", "Cf"))
_JOINED_LABELS = st.builds(
    lambda first, rest: first + "".join(rest),
    _LETTERS,
    st.lists(st.one_of(_LETTERS, _JOINING_CHARACTERS), min_size=1, max_size=6),
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Sign in at https://login.example.test/x", "Sign in at hxxps://login[.]example[.]test/x"),
        ("HTTP://EXAMPLE.TEST", "hxxp://EXAMPLE[.]TEST"),
        ("Hosted on 192.0.2.10:8080", "Hosted on 192[.]0[.]2[.]10:8080"),
        ("m\N{CYRILLIC SMALL LETTER A}pleridgebank.test", "m\N{CYRILLIC SMALL LETTER A}pleridgebank[.]test"),
        ("login\N{IDEOGRAPHIC FULL STOP}example\N{FULLWIDTH FULL STOP}test", "login[.]example[.]test"),
        ("login\N{ONE DOT LEADER}example\N{SMALL FULL STOP}test", "login[.]example[.]test"),
        ("login\N{HALFWIDTH IDEOGRAPHIC FULL STOP}example.test", "login[.]example[.]test"),
        ("user@login.example.test.", "user@login[.]example[.]test."),
        ("Version 3.5, build 1.2.3, sentence ends.", "Version 3.5, build 1.2.3, sentence ends."),
        ("Example Registrar Inc.", "Example Registrar Inc."),
        ("hxxps://login[.]example[.]test", "hxxps://login[.]example[.]test"),
        ("", ""),
    ],
)
def test_defang_free_text(text: str, expected: str) -> None:
    assert defang_free_text(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "No registration date for examplebank\N{THAI CHARACTER DO DEK}\N{THAI CHARACTER SARA II}.test",
            "No registration date for examplebank\N{THAI CHARACTER DO DEK}\N{THAI CHARACTER SARA II}[.]test",
        ),
        (
            "Form sends to collect-\N{DEVANAGARI LETTER SA}\N{DEVANAGARI VOWEL SIGN E}"
            "\N{DEVANAGARI LETTER VA}\N{DEVANAGARI VOWEL SIGN AA}.test",
            "Form sends to collect-\N{DEVANAGARI LETTER SA}\N{DEVANAGARI VOWEL SIGN E}"
            "\N{DEVANAGARI LETTER VA}\N{DEVANAGARI VOWEL SIGN AA}[.]test",
        ),
        ("cafe\N{COMBINING ACUTE ACCENT}.test", "cafe\N{COMBINING ACUTE ACCENT}[.]test"),
        ("caf\N{LATIN SMALL LETTER E WITH ACUTE}.test", "caf\N{LATIN SMALL LETTER E WITH ACUTE}[.]test"),
        ("examplebank\N{SOFT HYPHEN}.test", "examplebank\N{SOFT HYPHEN}[.]test"),
        ("login.\N{SOFT HYPHEN}examplebank.test", "login[.]\N{SOFT HYPHEN}examplebank[.]test"),
        ("examplebank\N{WORD JOINER}.test", "examplebank\N{WORD JOINER}[.]test"),
        ("login.\N{ZERO WIDTH JOINER}example.test", "login[.]\N{ZERO WIDTH JOINER}example[.]test"),
        ("ring\N{COMBINING ENCLOSING CIRCLE}.test", "ring\N{COMBINING ENCLOSING CIRCLE}[.]test"),
    ],
)
def test_a_dot_beside_a_combining_mark_or_format_character_is_bracketed(text: str, expected: str) -> None:
    assert defang_free_text(text) == expected


@given(
    labels=st.lists(_JOINED_LABELS, min_size=2, max_size=4),
    dots=st.lists(st.sampled_from(_DOT_CHARACTERS), min_size=3, max_size=3),
)
def test_no_dot_is_left_raw_between_labels_with_combining_marks_or_format_characters(
    labels: list[str], dots: list[str]
) -> None:
    name = labels[0] + "".join(dot + label for dot, label in zip(dots, labels[1:], strict=False))

    defanged = defang_free_text(f"Sign in at {name} today")

    assert not any(dot in defanged.replace("[.]", "") for dot in _DOT_CHARACTERS)


@pytest.mark.parametrize(
    "text",
    [
        "a" * 200_000,
        "a" * 200_000 + ". The end.",
        "-" * 100_000 + "\N{COMBINING ACUTE ACCENT}" * 100_000,
        "1." + "2" * 200_000,
    ],
    ids=["letters", "letters then a sentence", "hyphens and marks", "a number"],
)
def test_a_long_run_of_label_characters_takes_linear_time(text: str) -> None:
    defang_free_text("login.example.test")
    started_at = time.perf_counter()

    defanged = defang_free_text(text)

    assert time.perf_counter() - started_at < 1.0
    assert defanged == text


def test_missing_text_stays_missing() -> None:
    assert defang_optional_free_text(None) is None
    assert defang_optional_free_text("a.example.test") == "a[.]example[.]test"


@given(host_name=_HOST_NAMES, prefix=st.text(max_size=12), suffix=st.text(max_size=12))
def test_no_host_name_survives_in_any_surrounding_text(host_name: str, prefix: str, suffix: str) -> None:
    defanged = defang_free_text(f"{prefix}{host_name}{suffix}")

    assert host_name not in defanged


@given(text=st.text(max_size=60))
def test_defanged_text_has_no_link_and_defanging_again_changes_nothing(text: str) -> None:
    defanged = defang_free_text(text)

    assert _LINK_PATTERN.search(defanged) is None
    assert defang_free_text(defanged) == defanged
