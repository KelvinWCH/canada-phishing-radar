import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Final

import pytest
from hypothesis import given
from hypothesis import strategies as st

from captures.capture_result import MAX_DOMAIN_NAME_LENGTH, MAX_LOADED_FROM_DOMAIN_NAMES
from captures.request_policy import BlockReason, CanaryOrigin, RequestPolicy
from captures.route_guard import SERVICE_WORKER_HEADER, RouteGuard
from tests.fakes import FakeClock, FakeRequest, FakeRoute, make_route, open_log_file

CANARY_PORT: Final = 41000


@contextmanager
def _open_guard(log_file: Path, *, policy: RequestPolicy | None = None) -> Iterator[RouteGuard]:
    with open_log_file(log_file, FakeClock()) as event_log:
        yield RouteGuard(policy=policy or RequestPolicy(), event_log=event_log)


def test_files_the_page_loads_record_their_domain_names_sorted_and_once(tmp_path: Path) -> None:
    routes = [
        make_route(url)
        for url in (
            "https://Static.Example.TEST/app.js",
            "https://cdn.example.com/logo.png",
            "https://cdn.example.com/style.css",
            "http://fonts.example.com.:8080/font.woff2",
            "https://bücher.example/cover.jpg",
        )
    ]
    with _open_guard(tmp_path / "log.jsonl") as guard:
        for route in routes:
            guard.handle(route)

    assert all(route.has_continued for route in routes)
    assert guard.loaded_from_domain_names == (
        "cdn.example.com",
        "fonts.example.com",
        "static.example.test",
        "xn--bcher-kva.example",
    )


@pytest.mark.parametrize(
    ("url", "headers", "reason"),
    [
        ("http://192.0.2.1/admin.png", {}, BlockReason.PRIVATE_ADDRESS),
        ("http://localhost/app.js", {}, BlockReason.LOCAL_NAME),
        ("ftp://files.example.com/app.js", {}, BlockReason.SCHEME_NOT_ALLOWED),
        ("https://[::1/app.js", {}, BlockReason.MALFORMED_ADDRESS),
        ("https://cdn.example.com:99999/app.js", {}, BlockReason.MALFORMED_ADDRESS),
        ("https://cdn.example.com\\@login.example.test/", {}, BlockReason.MALFORMED_ADDRESS),
        (
            "https://login.example.test/sw.js",
            {SERVICE_WORKER_HEADER: "script"},
            BlockReason.SERVICE_WORKER_SCRIPT,
        ),
    ],
)
def test_requests_the_policy_refuses_are_aborted_and_never_recorded(
    tmp_path: Path, url: str, headers: Mapping[str, str], reason: BlockReason
) -> None:
    route = make_route(url, headers=headers)
    with _open_guard(tmp_path / "log.jsonl") as guard:
        guard.handle(route)

    assert not route.has_continued
    assert route.abort_error_code == "blockedbyclient"
    assert [blocked.reason for blocked in guard.blocked_requests] == [reason]
    assert guard.loaded_from_domain_names == ()


def test_navigations_go_ahead_but_are_where_the_page_went_not_files_it_loaded(tmp_path: Path) -> None:
    route = make_route("https://login.example.test/next", is_navigation=True)
    with _open_guard(tmp_path / "log.jsonl") as guard:
        guard.handle(route)

    assert route.has_continued
    assert guard.loaded_from_domain_names == ()


@pytest.mark.parametrize(
    "url", ["http://192.0.3.1/pixel.gif", "http://3221226241/pixel.gif", "https://[2600::1]/app.js"]
)
def test_files_from_ip_addresses_go_ahead_but_are_not_domain_names(tmp_path: Path, url: str) -> None:
    route = make_route(url)
    with _open_guard(tmp_path / "log.jsonl") as guard:
        guard.handle(route)

    assert route.has_continued
    assert guard.loaded_from_domain_names == ()


def test_canary_pages_own_files_are_not_domain_names(tmp_path: Path) -> None:
    route = make_route(f"http://127.0.0.1:{CANARY_PORT}/pages/probe-worker.js")
    policy = RequestPolicy(canary_origin=CanaryOrigin(CANARY_PORT))
    with _open_guard(tmp_path / "log.jsonl", policy=policy) as guard:
        guard.handle(route)

    assert route.has_continued
    assert guard.loaded_from_domain_names == ()


def test_host_longer_than_any_domain_name_goes_ahead_but_is_not_recorded(tmp_path: Path) -> None:
    longest_name = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 56, "test"])
    routes = [make_route(f"https://{longest_name}/app.js"), make_route(f"https://x{longest_name}/app.js")]
    with _open_guard(tmp_path / "log.jsonl") as guard:
        for route in routes:
            guard.handle(route)

    assert len(longest_name) == MAX_DOMAIN_NAME_LENGTH
    assert all(route.has_continued for route in routes)
    assert guard.loaded_from_domain_names == (longest_name,)


def test_at_most_fifty_domain_names_are_kept_and_later_files_still_go_ahead(tmp_path: Path) -> None:
    routes = [make_route(f"https://cdn{index:02}.example.test/app.js") for index in range(60)]
    with _open_guard(tmp_path / "log.jsonl") as guard:
        for route in routes:
            guard.handle(route)
        guard.handle(make_route("https://cdn00.example.test/again.js"))

    assert all(route.has_continued for route in routes)
    assert guard.loaded_from_domain_names == tuple(
        f"cdn{index:02}.example.test" for index in range(MAX_LOADED_FROM_DOMAIN_NAMES)
    )


def test_file_whose_page_closed_before_it_went_ahead_is_not_recorded(tmp_path: Path) -> None:
    route = FakeRoute(FakeRequest(url="https://cdn.example.com/app.js"), has_page_closed=True)
    with _open_guard(tmp_path / "log.jsonl") as guard:
        guard.handle(route)

    assert not route.has_continued
    assert guard.loaded_from_domain_names == ()


_URL_TEXT = st.text(
    alphabet=st.sampled_from("abcXYZ019.-_:/@?#%[] \\\N{LATIN SMALL LETTER E WITH ACUTE}"), max_size=40
)


@given(
    requests=st.lists(
        st.tuples(st.sampled_from(["https://", "http://", "ftp://", "//", ""]), _URL_TEXT, st.booleans()),
        max_size=80,
    )
)
def test_noting_where_files_came_from_never_changes_which_requests_go_ahead(
    requests: list[tuple[str, str, bool]],
) -> None:
    policy = RequestPolicy()
    with _open_guard(Path(os.devnull), policy=policy) as guard:
        for scheme, text, is_navigation in requests:
            route = make_route(scheme + text, is_navigation=is_navigation)
            guard.handle(route)

            assert route.has_continued == (policy.find_block_reason_for_url(scheme + text) is None)
            assert route.has_continued != (route.abort_error_code is not None)

    domain_names = guard.loaded_from_domain_names
    assert len(domain_names) <= MAX_LOADED_FROM_DOMAIN_NAMES
    assert list(domain_names) == sorted(set(domain_names))
    assert all(0 < len(name) <= MAX_DOMAIN_NAME_LENGTH and name.isascii() for name in domain_names)
