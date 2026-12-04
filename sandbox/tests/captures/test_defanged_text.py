import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from captures.defanged_text import MAX_DEFANGED_LENGTH, defang_text, defang_url


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://login.example.test/", "hxxps://login[.]example[.]test/"),
        ("HTTP://Login.Example.test/a.php?b=c.d", "hxxp://Login[.]Example[.]test/a[.]php?b=c[.]d"),
        (
            "https://login.example.test/r?to=https://other.example.test/",
            "hxxps://login[.]example[.]test/r?to=hxxps://other[.]example[.]test/",
        ),
        ("xhttps://login.example.test/", "xhxxps://login[.]example[.]test/"),
        ("http://192.0.2.10:8080/", "hxxp://192[.]0[.]2[.]10:8080/"),
        ("ftp://files.example.test/", "ftp://files[.]example[.]test/"),
        ("not a url at login.example.test", "not a url at login[.]example[.]test"),
    ],
)
def test_defang_url_changes_the_scheme_and_host(url: str, expected: str) -> None:
    assert defang_url(url) == expected


def test_defang_text_defangs_addresses_inside_free_text() -> None:
    text = "redirected to https://login.example.test/x then http://other.example.test"

    assert (
        defang_text(text)
        == "redirected to hxxps://login[.]example[.]test/x then hxxp://other[.]example[.]test"
    )


def test_defang_text_leaves_sentences_alone() -> None:
    assert defang_text("Navigation failed. Try again.") == "Navigation failed. Try again."


def test_long_text_is_cut_to_the_limit() -> None:
    defanged = defang_url("https://login.example.test/" + "a" * 1000)

    assert len(defanged) == MAX_DEFANGED_LENGTH
    assert defanged.endswith("...")


@given(st.text(max_size=400))
def test_defanged_text_never_holds_a_clickable_address(text: str) -> None:
    for defanged in (defang_text(text), defang_url(text)):
        assert not re.search(r"https?://", defanged, re.IGNORECASE)
        assert len(defanged) <= MAX_DEFANGED_LENGTH
