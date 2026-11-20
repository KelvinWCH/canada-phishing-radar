import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Final

import pytest

from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.captures.capture_result import CaptureResult, CaptureStatus
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.evidence.models.redirect_step import RedirectMethod, RedirectStep
from phishing_radar.evidence.models.site_builder import SiteBuilder
from tests.examples.sandbox_files import page_code_result_fields, page_visit_result_fields, result_fields

CAPTURE_ID: Final = "0123456789abcdef"
CANDIDATE_ID: Final = candidate_id_for(DomainName("examplebank-login.test"))

type FieldsChange = Callable[[dict[str, object]], None]


def _parse(fields: dict[str, object]) -> CaptureResult:
    return CaptureResult.parse_json(json.dumps(fields).encode())


def _fields() -> dict[str, object]:
    return result_fields(CAPTURE_ID, CANDIDATE_ID)


def _page_code_fields() -> dict[str, object]:
    return page_code_result_fields(CAPTURE_ID, CANDIDATE_ID)


def _page_visit_fields() -> dict[str, object]:
    return page_visit_result_fields(CAPTURE_ID, CANDIDATE_ID)


def test_parse_json_reads_every_field_of_a_valid_result() -> None:
    result = _parse(_fields())

    assert result.capture_id == CAPTURE_ID
    assert result.candidate_id == CANDIDATE_ID
    assert result.status is CaptureStatus.OK
    assert result.requested_url == Url.parse("https://examplebank-login.test/")
    assert result.final_url == Url.parse("https://examplebank-login.test/secure/login")
    assert result.title == "Example Bank | Sign In"
    assert result.has_login_form is True
    assert result.form_action_domain_names == {DomainName("collect.example.net")}
    assert result.html_sha256 == "ab" * 32
    assert result.perceptual_hash is None
    assert result.has_screenshot
    assert result.started_at == datetime(2026, 12, 9, 4, 0, tzinfo=UTC)
    assert result.finished_at == datetime(2026, 12, 9, 4, 0, 20, tzinfo=UTC)
    assert result.page_code_signs is None
    assert result.loaded_from_domain_names is None
    assert not result.has_page_code


def test_parse_json_reads_the_page_code_facts_of_a_schema_2_result() -> None:
    result = _parse(_page_code_fields())

    assert result.has_page_code
    assert result.page_code_signs == frozenset(
        {PageCodeSign.SENDS_TO_CHAT_APP, PageCodeSign.BLOCKS_RIGHT_CLICK}
    )
    assert result.loaded_from_domain_names == frozenset(
        {
            DomainName("cdn.example.net"),
            DomainName("examplebank-login.test"),
            DomainName("www.example.com"),
        }
    )
    assert result.title == "Example Bank | Sign In"


def test_parse_json_keeps_a_schema_2_result_whose_html_was_never_read() -> None:
    fields = _page_code_fields()
    fields["page_code_signs"] = None

    result = _parse(fields)

    assert result.has_page_code
    assert result.page_code_signs is None
    assert len(result.loaded_from_domain_names or ()) == 3


def test_parse_json_drops_page_code_signs_and_loaded_from_names_it_doesnt_know() -> None:
    fields = _page_code_fields()
    fields["page_code_signs"] = ["hides_its_code", "mines_coins", "HIDES_ITS_CODE"]
    fields["loaded_from_domain_names"] = ["192.0.2.7", "not a name", "cdn.example.net"]

    result = _parse(fields)

    assert result.page_code_signs == frozenset({PageCodeSign.HIDES_ITS_CODE})
    assert result.loaded_from_domain_names == frozenset({DomainName("cdn.example.net")})


def _set(name: str, value: object) -> FieldsChange:
    def change(fields: dict[str, object]) -> None:
        fields[name] = value

    return change


def _remove(name: str) -> FieldsChange:
    def change(fields: dict[str, object]) -> None:
        del fields[name]

    return change


@pytest.mark.parametrize(
    "change",
    [
        _set("schema_version", 3),
        _set("schema_version", value=True),
        _set("schema_version", "1"),
        _set("cookies", ["session=1"]),
        _remove("error"),
        _set("status", "OK"),
        _set("status", "done"),
        _set("has_login_form", "yes"),
        _set("has_login_form", 1),
        _set("title", 5),
        _set("form_action_domain_names", "collect.example.net"),
        _set("form_action_domain_names", [f"form{index}.example.net" for index in range(51)]),
        _set("error", "x" * 1001),
        _set("screenshot_file", "../../etc/passwd"),
        _set("screenshot_file", "/etc/passwd"),
        _set("screenshot_file", "screenshot.png/../../secrets"),
        _set("screenshot_file", "SCREENSHOT.PNG"),
        _set("screenshot_file", "screenshot.png\u0000"),
        _set("capture_id", "0123456789ABCDEF"),
        _set("capture_id", "../../../../tmp/x"),
        _set("candidate_id", "zz"),
        _set("requested_url", "javascript:alert(1)"),
        _set("requested_url", "file:///etc/passwd"),
        _set("final_url", "ftp://files.example.net/"),
        _set("html_sha256", "not-a-hash"),
        _set("perceptual_hash", "123"),
        _set("perceptual_hash", "0123456789ABCDEF"),
        _set("started_at", "yesterday"),
        _set("finished_at", "2026-12-09T04:00:20"),
        _set("finished_at", "2026-12-09T03:59:59Z"),
    ],
)
def test_parse_json_rejects_results_that_break_schema_1(change: FieldsChange) -> None:
    fields = _fields()
    change(fields)

    with pytest.raises(InvalidValueError):
        _parse(fields)


@pytest.mark.parametrize(
    "change",
    [
        _set("schema_version", 3),
        _set("schema_version", 1),
        _remove("page_code_signs"),
        _remove("loaded_from_domain_names"),
        _set("loaded_from_domain_names", None),
        _set("loaded_from_domain_names", "cdn.example.net"),
        _set("loaded_from_domain_names", [f"cdn{index}.example.net" for index in range(51)]),
        _set("page_code_signs", "hides_its_code"),
        _set("page_code_signs", [1]),
        _set("page_code_signs", ["hides_its_code"] * 33),
    ],
)
def test_parse_json_rejects_results_that_break_schema_2(change: FieldsChange) -> None:
    fields = _page_code_fields()
    change(fields)

    with pytest.raises(InvalidValueError):
        _parse(fields)


def test_parse_json_rejects_a_schema_1_result_with_page_code_fields() -> None:
    fields = _fields()
    fields["page_code_signs"] = []
    fields["loaded_from_domain_names"] = []

    with pytest.raises(InvalidValueError):
        _parse(fields)


@pytest.mark.parametrize("raw", [b"", b"{", b"null", b"[]", b'"result"', b"\xff\xfe"])
def test_parse_json_rejects_text_that_isnt_a_json_object(raw: bytes) -> None:
    with pytest.raises(InvalidValueError):
        CaptureResult.parse_json(raw)


@pytest.mark.parametrize(
    ("name", "hostile_value"),
    [
        ("requested_url", "javascript:alert('pwned')"),
        ("candidate_id", "pwned"),
        ("started_at", "pwned"),
        ("pwned-field", "x"),
    ],
)
def test_parse_json_errors_never_repeat_the_hostile_value(name: str, hostile_value: str) -> None:
    fields = _fields()
    fields[name] = hostile_value

    with pytest.raises(InvalidValueError) as raised:
        _parse(fields)

    assert "pwned" not in str(raised.value)


def test_parse_json_drops_form_actions_that_arent_domain_names() -> None:
    fields = _fields()
    fields["form_action_domain_names"] = [
        "192.0.2.1",
        "collect.example.net",
        "not a name",
        "COLLECT.example.net.",
    ]

    result = _parse(fields)

    assert result.form_action_domain_names == {DomainName("collect.example.net")}


def test_parse_json_cleans_and_shortens_titles() -> None:
    fields = _fields()
    fields["title"] = "Example\u202e  Bank\n" + "x" * 400

    result = _parse(fields)

    assert result.title is not None
    assert result.title.startswith("Example Bank x")
    assert len(result.title) == 300


@pytest.mark.parametrize("status", ["timeout", "error", "blocked"])
def test_parse_json_accepts_every_status_with_empty_page_facts(status: str) -> None:
    fields = _fields()
    fields.update(
        status=status,
        error="navigation timed out" if status != "ok" else None,
        final_url=None,
        title=None,
        has_login_form=None,
        form_action_domain_names=[],
        html_sha256=None,
        screenshot_file=None,
    )

    result = _parse(fields)

    assert result.status == status
    assert result.final_url is None
    assert not result.has_screenshot


def test_capture_result_requires_utc_times() -> None:
    result = _parse(_fields())

    with pytest.raises(InvalidValueError):
        CaptureResult(
            capture_id=result.capture_id,
            candidate_id=result.candidate_id,
            status=result.status,
            requested_url=result.requested_url,
            final_url=None,
            title=None,
            has_login_form=None,
            form_action_domain_names=frozenset(),
            page_code_signs=None,
            loaded_from_domain_names=None,
            html_sha256=None,
            perceptual_hash=None,
            has_screenshot=False,
            started_at=datetime(2026, 12, 9, 4, 0),  # noqa: DTZ001
            finished_at=result.finished_at,
        )


def test_parse_json_reads_the_redirects_and_site_builders_of_a_schema_3_result() -> None:
    result = _parse(_page_visit_fields())

    assert result.has_page_visit
    assert result.redirect_steps == (
        RedirectStep(
            domain_name=DomainName("www.examplebank-login.test"), method=RedirectMethod.HTTP, http_status=301
        ),
        RedirectStep(domain_name=DomainName("www.example.com"), method=RedirectMethod.PAGE, http_status=None),
    )
    assert result.site_builders == frozenset({SiteBuilder.LOVABLE, SiteBuilder.WIX})
    assert result.has_page_code


def test_parse_json_reads_older_results_as_saying_nothing_about_redirects_or_site_builders() -> None:
    for fields in (_fields(), _page_code_fields()):
        result = _parse(fields)

        assert not result.has_page_visit
        assert (result.redirect_steps, result.site_builders) == (None, None)


def test_parse_json_keeps_a_schema_3_result_that_couldnt_tell_its_redirects_or_builders() -> None:
    fields = _page_visit_fields()
    fields.update(redirect_steps=None, site_builders=None)

    result = _parse(fields)

    assert result.has_page_visit
    assert (result.redirect_steps, result.site_builders) == (None, None)


def test_parse_json_drops_redirect_hosts_that_arent_domain_names_and_builders_it_doesnt_know() -> None:
    fields = _page_visit_fields()
    fields["site_builders"] = ["dreamweaver", "wix"]
    fields["redirect_steps"] = [
        {"host": "192.0.2.10", "method": "http", "status": 302},
        {"host": "www.example.com", "method": "page", "status": None},
    ]

    result = _parse(fields)

    assert result.site_builders == frozenset({SiteBuilder.WIX})
    assert result.redirect_steps == (
        RedirectStep(domain_name=DomainName("www.example.com"), method=RedirectMethod.PAGE, http_status=None),
    )


@pytest.mark.parametrize(
    "change",
    [
        _set("schema_version", 2),
        _remove("site_builders"),
        _remove("redirect_steps"),
        _set("site_builders", "wix"),
        _set("site_builders", ["wix"] * 33),
        _set("redirect_steps", [{"host": "www.example.com", "method": "http", "status": 200}]),
        _set("redirect_steps", [{"host": "www.example.com", "method": "page", "status": 301}]),
        _set("redirect_steps", [{"host": "www.example.com", "method": "meta", "status": None}]),
        _set("redirect_steps", [{"host": "", "method": "page", "status": None}]),
        _set("redirect_steps", [{"host": "www.example.com", "method": "page"}]),
        _set("redirect_steps", [{"host": "www.example.com", "method": "page", "status": None, "url": "x"}]),
        _set(
            "redirect_steps",
            [{"host": f"hop{index}.example.com", "method": "page", "status": None} for index in range(11)],
        ),
    ],
)
def test_parse_json_rejects_results_that_break_schema_3(change: FieldsChange) -> None:
    fields = _page_visit_fields()
    change(fields)

    with pytest.raises(InvalidValueError):
        _parse(fields)


def test_parse_json_rejects_a_schema_2_result_with_page_visit_fields() -> None:
    fields = _page_code_fields()
    fields["site_builders"] = []
    fields["redirect_steps"] = []

    with pytest.raises(InvalidValueError):
        _parse(fields)
