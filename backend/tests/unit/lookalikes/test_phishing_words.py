import re
from typing import Final

import pytest
from hypothesis import given
from hypothesis import strategies as st

from phishing_radar.lookalikes.phishing_words import (
    PHISHING_WORDS,
    SHORT_WORD_MAX_LENGTH,
    PhishingWordOccurrence,
    find_lure_prefix_ends,
    find_lure_suffix_starts,
    find_phishing_words,
    has_phishing_word,
    is_lure_token,
)

_WORDS: Final = st.sampled_from(sorted(PHISHING_WORDS))
_WORDS_OR_DIGITS: Final = st.one_of(_WORDS, st.from_regex(r"[0-9]{1,3}", fullmatch=True))


def test_word_list_holds_english_and_french_lures_in_plain_lowercase() -> None:
    assert {"login", "signin", "verify", "refund", "connexion", "securite", "remboursement"} <= PHISHING_WORDS
    assert all(re.fullmatch(r"[a-z0-9]+", word) for word in PHISHING_WORDS)


@pytest.mark.parametrize(
    "text",
    ["examplebank-login", "secureaccess", "loginverify", "mon-compte", "my-portal", "pay-ca", "x-2fa", "otp"],
)
def test_has_phishing_word_finds_long_words_anywhere_and_short_words_as_tokens(text: str) -> None:
    assert has_phishing_word(text)


@pytest.mark.parametrize("text", ["examples", "mypage", "capital", "payroll", "cart", "tidal-wave", ""])
def test_has_phishing_word_ignores_short_words_inside_other_words(text: str) -> None:
    assert not has_phishing_word(text)


def test_find_phishing_words_reports_positions_in_order() -> None:
    assert find_phishing_words("my-secure-login") == [
        PhishingWordOccurrence(word="my", start=0, end=2),
        PhishingWordOccurrence(word="secure", start=3, end=9),
        PhishingWordOccurrence(word="login", start=10, end=15),
    ]


def test_find_phishing_words_reports_only_the_longest_word_at_one_position() -> None:
    words = [occurrence.word for occurrence in find_phishing_words("accounts")]

    assert words == ["accounts"]


def test_find_phishing_words_sees_overlapping_words() -> None:
    words = [occurrence.word for occurrence in find_phishing_words("loginfo")]

    assert words == ["login", "info"]


def test_every_short_word_is_matched_only_as_a_whole_token() -> None:
    short_words = sorted(word for word in PHISHING_WORDS if len(word) <= SHORT_WORD_MAX_LENGTH)

    assert short_words
    for word in short_words:
        assert has_phishing_word(f"zz-{word}-zz")
        assert not has_phishing_word(f"zz{word}zz")


@pytest.mark.parametrize(
    "token", ["login", "securelogin", "verifyaccount", "refundonline", "login2", "2fa", "mylogin", "web"]
)
def test_is_lure_token_accepts_phishing_words_and_digits_glued_together(token: str) -> None:
    assert is_lure_token(token)


@pytest.mark.parametrize(
    "token", ["aiportal", "cgiallpayments", "aitrading", "logins", "payroll", "mystery", "12", ""]
)
def test_is_lure_token_rejects_tokens_with_anything_else_glued_on(token: str) -> None:
    assert not is_lure_token(token)


@pytest.mark.parametrize("token", ["login", "securelogin", "mylogin", "login2", "weblogin"])
def test_a_long_word_satisfies_requires_long_word(token: str) -> None:
    assert is_lure_token(token, requires_long_word=True)


@pytest.mark.parametrize("token", ["web", "web01", "myapp", "2fa", "my2"])
def test_short_words_alone_fail_requires_long_word(token: str) -> None:
    assert is_lure_token(token)
    assert not is_lure_token(token, requires_long_word=True)


@given(st.data())
def test_any_mix_of_words_and_digits_with_a_word_is_a_lure_token(data: st.DataObject) -> None:
    pieces = data.draw(st.lists(_WORDS_OR_DIGITS, max_size=4))
    pieces.insert(data.draw(st.integers(min_value=0, max_value=len(pieces))), data.draw(_WORDS))

    assert is_lure_token("".join(pieces))


@pytest.mark.parametrize(
    ("text", "ends"),
    [
        ("loginexample", [0, 5]),
        ("secure-login2example", [0, 6, 7, 12, 13]),
        ("my-example", [0, 2, 3]),
        ("myexample", [0]),
        ("example", [0]),
        ("", [0]),
    ],
)
def test_find_lure_prefix_ends_cuts_glued_long_words_and_whole_short_tokens(
    text: str, ends: list[int]
) -> None:
    assert find_lure_prefix_ends(text) == ends


@pytest.mark.parametrize(
    ("text", "starts"),
    [
        ("examplelogin", [12, 7]),
        ("example-ca", [10, 8, 7]),
        ("exampleca", [9]),
        ("example-verify2", [15, 14, 8, 7]),
        ("", [0]),
    ],
)
def test_find_lure_suffix_starts_mirrors_the_prefix_ends(text: str, starts: list[int]) -> None:
    assert find_lure_suffix_starts(text) == starts


_LONG_WORDS: Final = st.sampled_from(
    sorted(word for word in PHISHING_WORDS if len(word) > SHORT_WORD_MAX_LENGTH)
)
_SHORT_TOKENS: Final = st.sampled_from(
    sorted(f"-{word}-" for word in PHISHING_WORDS if len(word) <= SHORT_WORD_MAX_LENGTH)
)
_LURE_PIECES: Final = st.lists(
    st.one_of(_LONG_WORDS, _SHORT_TOKENS, st.from_regex(r"[0-9]{1,3}", fullmatch=True), st.just("-")),
    min_size=1,
    max_size=4,
)
_OTHER_TEXT: Final = st.from_regex(r"[a-z]{1,12}", fullmatch=True)


def _is_lure_run(text: str) -> bool:
    return all(not token or token.isdigit() or is_lure_token(token) for token in text.split("-"))


@given(pieces=_LURE_PIECES, rest=_OTHER_TEXT)
def test_a_lure_run_at_the_start_is_cut_where_it_ends_and_every_cut_leaves_only_lure_words_before_it(
    pieces: list[str], rest: str
) -> None:
    lure_run = "".join(pieces)
    text = lure_run + rest

    ends = find_lure_prefix_ends(text)

    assert len(lure_run) in ends
    assert all(_is_lure_run(text[:end]) for end in ends)


@given(pieces=_LURE_PIECES, rest=_OTHER_TEXT)
def test_a_lure_run_at_the_end_is_cut_where_it_starts_and_every_cut_leaves_only_lure_words_after_it(
    pieces: list[str], rest: str
) -> None:
    lure_run = "".join(pieces)
    text = rest + lure_run

    starts = find_lure_suffix_starts(text)

    assert len(rest) in starts
    assert all(_is_lure_run(text[start:]) for start in starts)
