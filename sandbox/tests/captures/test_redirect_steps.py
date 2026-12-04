from dataclasses import dataclass

from captures.redirect_steps import (
    MAX_REDIRECT_STEPS,
    NavigatedFrame,
    NavigationRecorder,
    RedirectMethod,
    RedirectStep,
)
from tests.fakes import make_navigation_response


@dataclass(frozen=True, slots=True, kw_only=True)
class _Frame:
    url: str
    parent_frame: NavigatedFrame | None = None


def _http(host: str, status: int) -> RedirectStep:
    return RedirectStep(host=host, method=RedirectMethod.HTTP, status=status)


def _page(host: str) -> RedirectStep:
    return RedirectStep(host=host, method=RedirectMethod.PAGE, status=None)


def test_server_redirects_become_http_steps_in_the_order_they_happened() -> None:
    recorder = NavigationRecorder()
    response = make_navigation_response(
        "https://www.bank.example.com/fr/",
        redirects=[("http://bank-login.test/", 301), ("https://bank-login.test/", 302)],
    )
    recorder.note_navigation(_Frame(url="https://www.bank.example.com/fr/"))

    steps = recorder.find_steps(response)

    assert steps == (_http("bank-login.test", 301), _http("www.bank.example.com", 302))


def test_new_hosts_the_main_frame_showed_after_the_first_are_page_steps() -> None:
    recorder = NavigationRecorder()
    for url in (
        "https://bank-login.test/",
        "https://bank-login.test/#loading",
        "https://www.bank.example.com/",
        "https://www.bank.example.com/en/",
    ):
        recorder.note_navigation(_Frame(url=url))

    steps = recorder.find_steps(make_navigation_response("https://bank-login.test/"))

    assert steps == (_page("www.bank.example.com"),)


def test_frames_inside_the_page_and_non_web_addresses_are_not_steps() -> None:
    recorder = NavigationRecorder()
    main_frame = _Frame(url="https://bank-login.test/")
    recorder.note_navigation(_Frame(url="about:blank"))
    recorder.note_navigation(main_frame)
    recorder.note_navigation(_Frame(url="https://ads.example.com/frame", parent_frame=main_frame))

    assert recorder.find_steps(make_navigation_response("https://bank-login.test/")) == ()


def test_steps_are_unknown_without_a_response_and_none_for_a_page_that_stayed() -> None:
    recorder = NavigationRecorder()
    recorder.note_navigation(_Frame(url="https://bank-login.test/"))

    assert recorder.find_steps(None) is None
    assert recorder.find_steps(make_navigation_response("https://bank-login.test/")) == ()


def test_a_long_chain_keeps_its_first_steps() -> None:
    redirects: list[tuple[str, int | None]] = [
        (f"https://hop{index}.example.test/", 302) for index in range(15)
    ]

    steps = NavigationRecorder().find_steps(
        make_navigation_response("https://end.example.test/", redirects=redirects)
    )

    assert steps is not None
    assert len(steps) == MAX_REDIRECT_STEPS
    assert steps[0] == _http("hop1.example.test", 302)


def test_a_redirect_without_a_redirect_status_is_left_out() -> None:
    redirects: list[tuple[str, int | None]] = [
        ("https://bank-login.test/", None),
        ("https://bank.test/", 200),
    ]

    steps = NavigationRecorder().find_steps(
        make_navigation_response("https://www.bank.example.com/", redirects=redirects)
    )

    assert steps == ()
