import dataclasses
import json
from collections.abc import Callable
from datetime import timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st

from captures.capture_errors import InvalidValueError
from captures.capture_id import CandidateId, CaptureId
from captures.capture_result import (
    MAX_DOMAIN_NAME_LENGTH,
    MAX_ERROR_LENGTH,
    MAX_FORM_ACTION_DOMAIN_NAMES,
    MAX_LOADED_FROM_DOMAIN_NAMES,
    MAX_RESULT_BYTES,
    MAX_TITLE_LENGTH,
    CaptureResult,
    CaptureStatus,
    clean_title,
)
from captures.page_code_sign import PageCodeSign
from captures.redirect_steps import MAX_HOST_LENGTH, MAX_REDIRECT_STEPS, RedirectMethod, RedirectStep
from captures.site_builder import SiteBuilder
from captures.url import MAX_URL_LENGTH
from tests.fakes import START

RESULT = CaptureResult(
    capture_id=CaptureId("0123456789abcdef"),
    candidate_id=CandidateId("a1b2c3d4e5f6"),
    status=CaptureStatus.OK,
    error=None,
    requested_url="https://login.example.test/",
    final_url="https://login.example.test/signin",
    title="Maple Leaf Savings - Sign in",
    has_login_form=True,
    form_action_domain_names=("login.example.com",),
    page_code_signs=("asks_for_card_number", "hides_its_code"),
    site_builders=("lovable",),
    loaded_from_domain_names=("cdn.example.com", "login.example.test"),
    redirect_steps=(RedirectStep(host="login.example.test", method=RedirectMethod.HTTP, status=301),),
    html_sha256="a" * 64,
    perceptual_hash=None,
    screenshot_file="screenshot.png",
    started_at=START,
    finished_at=START + timedelta(seconds=4),
)


def test_to_json_object_lists_every_field_in_the_documented_order() -> None:
    assert list(RESULT.to_json_object()) == [
        "schema_version",
        "capture_id",
        "candidate_id",
        "status",
        "error",
        "requested_url",
        "final_url",
        "title",
        "has_login_form",
        "form_action_domain_names",
        "page_code_signs",
        "site_builders",
        "loaded_from_domain_names",
        "redirect_steps",
        "html_sha256",
        "perceptual_hash",
        "screenshot_file",
        "started_at",
        "finished_at",
    ]


def test_to_json_object_writes_utc_timestamps_with_z() -> None:
    json_object = RESULT.to_json_object()

    assert json_object["schema_version"] == 3
    assert json_object["status"] == "ok"
    assert json_object["started_at"] == "2026-12-09T06:00:00Z"
    assert json_object["finished_at"] == "2026-12-09T06:00:04Z"


@pytest.mark.parametrize(
    "build",
    [
        lambda: dataclasses.replace(RESULT, error="should not be here"),
        lambda: dataclasses.replace(RESULT, status=CaptureStatus.TIMEOUT),
        lambda: dataclasses.replace(RESULT, status=CaptureStatus.ERROR, error=""),
        lambda: dataclasses.replace(RESULT, status=CaptureStatus.ERROR, error="x" * 201),
        lambda: dataclasses.replace(RESULT, title=""),
        lambda: dataclasses.replace(RESULT, title="x" * (MAX_TITLE_LENGTH + 1)),
        lambda: dataclasses.replace(RESULT, html_sha256="A" * 64),
        lambda: dataclasses.replace(RESULT, perceptual_hash="0123"),
        lambda: dataclasses.replace(
            RESULT, form_action_domain_names=tuple(f"d{index}.example.test" for index in range(51))
        ),
        lambda: dataclasses.replace(RESULT, capture_id=CaptureId("0123456789abcdef0")),
        lambda: dataclasses.replace(RESULT, candidate_id=CandidateId("A1B2C3D4E5F6")),
        lambda: dataclasses.replace(RESULT, requested_url=""),
        lambda: dataclasses.replace(
            RESULT, requested_url="https://login.example.test/" + "a" * MAX_URL_LENGTH
        ),
        lambda: dataclasses.replace(RESULT, final_url=""),
        lambda: dataclasses.replace(RESULT, final_url="https://login.example.test/" + "a" * MAX_URL_LENGTH),
        lambda: dataclasses.replace(
            RESULT, final_url="https://login.example.test/caf\N{LATIN SMALL LETTER E WITH ACUTE}"
        ),
        lambda: dataclasses.replace(RESULT, form_action_domain_names=("",)),
        lambda: dataclasses.replace(
            RESULT, form_action_domain_names=("a" * MAX_DOMAIN_NAME_LENGTH + ".example.test",)
        ),
        lambda: dataclasses.replace(
            RESULT, form_action_domain_names=("caf\N{LATIN SMALL LETTER E WITH ACUTE}.example.test",)
        ),
        lambda: dataclasses.replace(RESULT, page_code_signs=("hides_its_code", "asks_for_card_number")),
        lambda: dataclasses.replace(RESULT, page_code_signs=("hides_its_code", "hides_its_code")),
        lambda: dataclasses.replace(RESULT, page_code_signs=("looks_harmless",)),
        lambda: dataclasses.replace(RESULT, page_code_signs=("Hides_Its_Code",)),
        lambda: dataclasses.replace(RESULT, site_builders=("wix", "lovable")),
        lambda: dataclasses.replace(RESULT, site_builders=("dreamweaver",)),
        lambda: dataclasses.replace(
            RESULT,
            redirect_steps=tuple(
                RedirectStep(host="www.example.test", method=RedirectMethod.HTTP, status=302)
                for _ in range(MAX_REDIRECT_STEPS + 1)
            ),
        ),
        lambda: dataclasses.replace(
            RESULT, loaded_from_domain_names=tuple(f"d{index:02}.example.test" for index in range(51))
        ),
        lambda: dataclasses.replace(RESULT, loaded_from_domain_names=("",)),
        lambda: dataclasses.replace(
            RESULT, loaded_from_domain_names=("a" * MAX_DOMAIN_NAME_LENGTH + ".example.test",)
        ),
        lambda: dataclasses.replace(
            RESULT, loaded_from_domain_names=("caf\N{LATIN SMALL LETTER E WITH ACUTE}.example.test",)
        ),
        lambda: dataclasses.replace(RESULT, loaded_from_domain_names=("cdn.example.test", "cdn.example.com")),
        lambda: dataclasses.replace(RESULT, loaded_from_domain_names=("cdn.example.com", "cdn.example.com")),
        lambda: dataclasses.replace(RESULT, screenshot_file="../screenshot.png"),
        lambda: dataclasses.replace(RESULT, finished_at=START - timedelta(seconds=1)),
        lambda: dataclasses.replace(RESULT, started_at=START.astimezone(timezone(timedelta(hours=-5)))),
    ],
)
def test_results_that_break_the_format_cannot_exist(build: Callable[[], CaptureResult]) -> None:
    with pytest.raises(InvalidValueError):
        build()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("  Maple   Leaf\n\tSavings  ", "Maple Leaf Savings"),
        ("Sign\x00 in\x07", "Sign in"),
        ("Sign\N{NO-BREAK SPACE}in", "Sign in"),
        ("Sign\N{RIGHT-TO-LEFT OVERRIDE} in", "Sign in"),
        ("Sign\N{ZERO WIDTH SPACE}in\N{ZERO WIDTH NO-BREAK SPACE}", "Signin"),
        ("Sign in" + chr(0xE0041), "Sign in"),
        (
            "a\N{ZERO WIDTH JOINER}b\N{ZERO WIDTH NON-JOINER}c",
            "a\N{ZERO WIDTH JOINER}b\N{ZERO WIDTH NON-JOINER}c",
        ),
        ("   ", None),
        ("", None),
        ("x" * 400, "x" * MAX_TITLE_LENGTH),
    ],
)
def test_clean_title_collapses_whitespace_and_drops_control_and_invisible_characters(
    raw: str, expected: str | None
) -> None:
    assert clean_title(raw) == expected


def test_to_json_bytes_is_indented_ascii_json_of_the_same_fields() -> None:
    result = dataclasses.replace(RESULT, title="Sign in \N{LOCK}")

    encoded = result.to_json_bytes()

    assert encoded.isascii()
    assert encoded.endswith(b"\n}\n")
    assert json.loads(encoded) == json.loads(json.dumps(result.to_json_object()))


@pytest.mark.parametrize(
    ("page_code_signs", "expected"),
    [
        (None, None),
        ((), []),
        (
            ("sends_to_chat_app", "hides_from_search_engines"),
            ["sends_to_chat_app", "hides_from_search_engines"],
        ),
    ],
)
def test_page_code_signs_are_null_only_when_the_html_was_never_read(
    page_code_signs: tuple[str, ...] | None, expected: list[str] | None
) -> None:
    result = dataclasses.replace(RESULT, page_code_signs=page_code_signs, loaded_from_domain_names=())

    written = json.loads(result.to_json_bytes())

    assert written["page_code_signs"] == expected
    assert written["loaded_from_domain_names"] == []


def test_page_code_signs_accept_every_sign_in_declaration_order() -> None:
    every_sign = tuple(sign.value for sign in PageCodeSign)

    assert dataclasses.replace(RESULT, page_code_signs=every_sign).page_code_signs == every_sign


def test_redirect_steps_are_written_as_host_method_and_status_and_null_when_unknown() -> None:
    steps = (
        RedirectStep(host="www.example.test", method=RedirectMethod.HTTP, status=301),
        RedirectStep(host="bank.example.com", method=RedirectMethod.PAGE, status=None),
    )

    written = json.loads(dataclasses.replace(RESULT, redirect_steps=steps).to_json_bytes())
    unknown = json.loads(dataclasses.replace(RESULT, redirect_steps=None).to_json_bytes())

    assert written["redirect_steps"] == [
        {"host": "www.example.test", "method": "http", "status": 301},
        {"host": "bank.example.com", "method": "page", "status": None},
    ]
    assert unknown["redirect_steps"] is None


@pytest.mark.parametrize(
    "build",
    [
        lambda: RedirectStep(host="", method=RedirectMethod.HTTP, status=301),
        lambda: RedirectStep(host="a" * (MAX_HOST_LENGTH + 1), method=RedirectMethod.HTTP, status=301),
        lambda: RedirectStep(
            host="caf\N{LATIN SMALL LETTER E WITH ACUTE}.test", method=RedirectMethod.PAGE, status=None
        ),
        lambda: RedirectStep(host="www.example.test", method=RedirectMethod.HTTP, status=200),
        lambda: RedirectStep(host="www.example.test", method=RedirectMethod.HTTP, status=None),
        lambda: RedirectStep(host="www.example.test", method=RedirectMethod.PAGE, status=302),
    ],
)
def test_redirect_steps_that_break_the_format_cannot_exist(build: Callable[[], RedirectStep]) -> None:
    with pytest.raises(InvalidValueError):
        build()


_COSTLIEST_CHARACTER = "\N{LOCK}"


def _longest_domain_names(count: int) -> tuple[str, ...]:
    return tuple(f"{index:02d}" + "a" * (MAX_DOMAIN_NAME_LENGTH - 2) for index in range(count))


def test_largest_result_a_page_can_cause_fits_the_size_its_readers_accept() -> None:
    largest = dataclasses.replace(
        RESULT,
        status=CaptureStatus.TIMEOUT,
        error=_COSTLIEST_CHARACTER * MAX_ERROR_LENGTH,
        requested_url=_COSTLIEST_CHARACTER * MAX_URL_LENGTH,
        final_url="a" * MAX_URL_LENGTH,
        title=_COSTLIEST_CHARACTER * MAX_TITLE_LENGTH,
        form_action_domain_names=_longest_domain_names(MAX_FORM_ACTION_DOMAIN_NAMES),
        page_code_signs=tuple(sign.value for sign in PageCodeSign),
        site_builders=tuple(builder.value for builder in SiteBuilder),
        loaded_from_domain_names=_longest_domain_names(MAX_LOADED_FROM_DOMAIN_NAMES),
        redirect_steps=tuple(
            RedirectStep(host=host, method=RedirectMethod.HTTP, status=308)
            for host in _longest_domain_names(MAX_REDIRECT_STEPS)
        ),
        perceptual_hash="f" * 16,
    )

    assert len(largest.to_json_bytes()) <= MAX_RESULT_BYTES


@given(
    error=st.text(alphabet=st.characters(codec="utf-8"), min_size=1, max_size=MAX_ERROR_LENGTH),
    requested_url=st.none()
    | st.text(alphabet=st.characters(codec="utf-8"), min_size=1, max_size=MAX_URL_LENGTH),
    final_url=st.none() | st.text(alphabet=st.characters(codec="ascii"), min_size=1, max_size=MAX_URL_LENGTH),
    title=st.none() | st.text(alphabet=st.characters(codec="utf-8"), min_size=1, max_size=MAX_TITLE_LENGTH),
    domain_names=st.lists(
        st.text(alphabet=st.characters(codec="ascii"), min_size=1, max_size=MAX_DOMAIN_NAME_LENGTH),
        max_size=MAX_FORM_ACTION_DOMAIN_NAMES,
    ),
    page_code_signs=st.none()
    | st.sets(st.sampled_from(PageCodeSign)).map(
        lambda signs: tuple(sign.value for sign in PageCodeSign if sign in signs)
    ),
    loaded_from_domain_names=st.sets(
        st.text(alphabet=st.characters(codec="ascii"), min_size=1, max_size=MAX_DOMAIN_NAME_LENGTH),
        max_size=MAX_LOADED_FROM_DOMAIN_NAMES,
    ).map(sorted),
)
def test_every_result_that_can_exist_fits_the_size_its_readers_accept(  # noqa: PLR0913
    *,
    error: str,
    requested_url: str | None,
    final_url: str | None,
    title: str | None,
    domain_names: list[str],
    page_code_signs: tuple[str, ...] | None,
    loaded_from_domain_names: list[str],
) -> None:
    result = dataclasses.replace(
        RESULT,
        status=CaptureStatus.ERROR,
        error=error,
        requested_url=requested_url,
        final_url=final_url,
        title=title,
        form_action_domain_names=tuple(domain_names),
        page_code_signs=page_code_signs,
        loaded_from_domain_names=tuple(loaded_from_domain_names),
    )

    assert len(result.to_json_bytes()) <= MAX_RESULT_BYTES
