from pathlib import Path
from typing import Final

import pytest
from hypothesis import given
from hypothesis import strategies as st

from captures.capture_errors import InvalidValueError
from captures.capture_result import MAX_DOMAIN_NAME_LENGTH, MAX_FORM_ACTION_DOMAIN_NAMES
from captures.page_forms import PageForms

FIXTURE_FOLDER: Final = Path(__file__).resolve().parent.parent / "fixtures"
DOCUMENT_URL: Final = "https://secure-login.example.test/account/index.html"


def _scan_fixture(name: str) -> PageForms:
    html = (FIXTURE_FOLDER / name).read_text(encoding="utf-8")
    return PageForms.scan(html, document_url=DOCUMENT_URL)


def test_password_input_marks_a_login_form_and_its_action_domain_is_kept() -> None:
    forms = _scan_fixture("login_absolute_action.html")

    assert forms.has_login_form
    assert forms.action_domain_names == ("login.example.com",)


def test_relative_actions_resolve_against_base_and_empty_actions_against_the_document() -> None:
    forms = _scan_fixture("relative_action_with_base.html")

    assert forms.has_login_form
    assert forms.action_domain_names == ("assets.example.net", "secure-login.example.test")


def test_password_input_outside_a_form_still_counts_and_formaction_is_read() -> None:
    forms = _scan_fixture("script_login_without_form.html")

    assert forms.has_login_form
    assert forms.action_domain_names == ("collector.example.org",)


def test_page_without_password_input_has_no_login_form() -> None:
    forms = _scan_fixture("no_login.html")

    assert not forms.has_login_form
    assert forms.action_domain_names == ("secure-login.example.test",)


def test_odd_actions_keep_only_web_domain_names_in_punycode() -> None:
    forms = _scan_fixture("odd_actions.html")

    assert forms.has_login_form
    assert forms.action_domain_names == ("first.example.com", "xn--bcher-kva.example")


def test_combined_with_joins_a_page_and_its_frame() -> None:
    page = PageForms(has_login_form=False, action_domain_names=("b.example.test",))
    frame = PageForms(has_login_form=True, action_domain_names=("a.example.test", "b.example.test"))

    combined = page.combined_with(frame)

    assert combined.has_login_form
    assert combined.action_domain_names == ("a.example.test", "b.example.test")


def test_scan_survives_broken_html() -> None:
    forms = PageForms.scan(
        '<form action="https://x.example.test/"<input type=password', document_url=DOCUMENT_URL
    )

    assert forms.action_domain_names in {(), ("x.example.test",)}


def test_too_many_action_domain_names_cannot_exist() -> None:
    with pytest.raises(InvalidValueError):
        PageForms(
            has_login_form=False, action_domain_names=tuple(f"d{index}.example.test" for index in range(51))
        )


def test_scan_keeps_at_most_fifty_action_domain_names() -> None:
    html = "".join(f'<form action="https://d{index:03}.example.test/"></form>' for index in range(80))

    assert len(PageForms.scan(html, document_url=DOCUMENT_URL).action_domain_names) == 50


def test_scan_leaves_out_action_hosts_longer_than_any_domain_name() -> None:
    longest_name = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
    padded_name = "x." + longest_name
    html = (
        f'<form action="https://{longest_name}/signin"></form>'
        f'<form action="https://{padded_name}/signin"></form>'
        f'<form action="https://{"e" * 5000}.example.test/signin"></form>'
        '<form action="https://login.example.com/signin"></form>'
    )

    forms = PageForms.scan(html, document_url="https://login.example.test/")

    assert len(longest_name) == 253
    assert forms.action_domain_names == (longest_name, "login.example.com")


_ACTION_TEXT = st.text(
    alphabet=st.sampled_from(
        "abcXYZ019.-_:/@?#%[] \\\N{LATIN SMALL LETTER E WITH ACUTE}\N{IDEOGRAPHIC FULL STOP}"
    ),
    max_size=40,
)


@given(
    actions=st.lists(
        st.tuples(st.sampled_from(["https://", "http://", "//", ""]), _ACTION_TEXT, st.integers(1, 400)),
        max_size=70,
    ),
    document_host=st.sampled_from(["login.example.test", "a" * 300 + ".example.test"]),
)
def test_whatever_a_page_puts_in_its_actions_a_result_can_hold_the_names(
    actions: list[tuple[str, str, int]], document_host: str
) -> None:
    html = "".join(f'<form action="{scheme}{text * repeats}"></form>' for scheme, text, repeats in actions)

    forms = PageForms.scan(html, document_url=f"https://{document_host}/")

    assert len(forms.action_domain_names) <= MAX_FORM_ACTION_DOMAIN_NAMES
    for domain_name in forms.action_domain_names:
        assert 0 < len(domain_name) <= MAX_DOMAIN_NAME_LENGTH
        assert domain_name.isascii()


@pytest.mark.parametrize("broken", ["https://[", "https://[]", "//[", "https://[::1"])
def test_action_or_base_the_url_functions_refuse_costs_only_that_name(broken: str) -> None:
    html = (
        f'<form action="{broken}"><input type="password"></form>'
        '<form action="https://login.example.com/session"></form>'
    )

    forms = PageForms.scan(html, document_url="https://login.example.test/")
    forms_with_broken_base = PageForms.scan(
        f'<base href="{broken}"><form action="/session"><input type="password"></form>',
        document_url="https://login.example.test/",
    )

    assert forms == PageForms(has_login_form=True, action_domain_names=("login.example.com",))
    assert forms_with_broken_base.has_login_form
    assert forms_with_broken_base.action_domain_names in {(), ("login.example.test",)}


@given(html=st.text(alphabet=st.sampled_from('<>="/ abfnoprstm:[].%\\?#@-'), max_size=200))
def test_scan_never_raises_whatever_the_html(html: str) -> None:
    forms = PageForms.scan(
        f'<base href="{html}"><form action="{html}"></form>{html}', document_url="https://login.example.test/"
    )

    assert len(forms.action_domain_names) <= MAX_FORM_ACTION_DOMAIN_NAMES
