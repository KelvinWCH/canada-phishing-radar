import dataclasses
from datetime import date

import pytest

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.campaigns.content_delivery_network_ranges import ContentDeliveryNetworkRanges
from phishing_radar.campaigns.models.campaign import SharedSignal, SignalKind
from phishing_radar.campaigns.shared_signal_finder import (
    HTML_HASH_PREFIX,
    SCREENSHOT_HASH_PREFIX,
    VALUE_SEPARATOR,
    SharedSignalFinder,
)
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from tests.unit.campaigns.example_candidates import (
    BRANDS,
    REGISTERED_ON,
    by_candidate_id,
    certificate_naming,
    combined,
    hosted_at,
    ids_of,
    make_candidate,
    make_candidates,
    registered_with,
    showing,
)

CONTENT_DELIVERY_NETWORK_RANGES = ContentDeliveryNetworkRanges.parse("192.0.2.0/24\n2001:db8:cd::/48\n")
CAP = 3
HTML_SHA256 = "a" * 64
DETAILED_PERCEPTUAL_HASH = "fff916969e989a00"
KIT_TITLE = "Example Bank | Sign In"


def _finder(max_shared_candidate_count: int = CAP) -> SharedSignalFinder:
    return SharedSignalFinder(
        CONTENT_DELIVERY_NETWORK_RANGES, brands=BRANDS, max_shared_candidate_count=max_shared_candidate_count
    )


def _same_page(candidate: Candidate, *, title: str | None, final_url: str | None = None) -> Evidence:
    return showing(
        candidate,
        title=title,
        html_sha256=HTML_SHA256,
        perceptual_hash=DETAILED_PERCEPTUAL_HASH,
        final_url=final_url,
    )


PARKING_PAGE = DefaultPage(kind=DefaultPageKind.PARKED, product_name="ParkLogic")


def _with_visual_default_page(evidence: Evidence) -> Evidence:
    assert evidence.page is not None
    return dataclasses.replace(
        evidence,
        page=dataclasses.replace(
            evidence.page,
            visual_default_page=DefaultPage(kind=DefaultPageKind.PARKED, product_name="ParkLogic"),
        ),
    )


def _signals_of_kind(signals: list[SharedSignal], kind: SignalKind) -> list[SharedSignal]:
    return [signal for signal in signals if signal.kind is kind]


def test_candidates_on_the_same_ip_share_an_ip_signal() -> None:
    first, second, other = make_candidates(3)
    evidence = [
        hosted_at(first, "203.0.113.10"),
        hosted_at(second, "203.0.113.10"),
        hosted_at(other, "203.0.113.99"),
    ]

    signals = _finder().find_shared_signals([first, second, other], by_candidate_id(evidence), [])

    assert signals == [
        SharedSignal(kind=SignalKind.IP, value="203.0.113.10", candidate_ids=ids_of([first, second]))
    ]


def test_ipv6_addresses_are_compared_in_canonical_form() -> None:
    first, second = make_candidates(2)
    evidence = [hosted_at(first, "2001:DB8:0:0::10"), hosted_at(second, "2001:db8::10")]

    signals = _finder().find_shared_signals([first, second], by_candidate_id(evidence), [])

    assert [(signal.kind, signal.value) for signal in signals] == [(SignalKind.IP, "2001:db8::10")]


@pytest.mark.parametrize(("sharing_count", "is_linked"), [(CAP, True), (CAP + 1, False)])
def test_a_value_shared_by_more_candidates_than_the_cap_is_dropped(
    sharing_count: int, is_linked: bool
) -> None:
    candidates = make_candidates(sharing_count)
    evidence = [hosted_at(candidate, "203.0.113.10") for candidate in candidates]

    signals = _finder().find_shared_signals(candidates, by_candidate_id(evidence), [])

    assert bool(_signals_of_kind(signals, SignalKind.IP)) is is_linked


def test_addresses_on_a_content_delivery_network_link_nothing() -> None:
    candidates = make_candidates(3)
    evidence = [
        hosted_at(candidates[0], "192.0.2.10", asn=64500, registered_on=REGISTERED_ON),
        hosted_at(candidates[1], "192.0.2.10", asn=64500, registered_on=REGISTERED_ON),
        hosted_at(candidates[2], "2001:db8:cd::10", asn=64500, registered_on=REGISTERED_ON),
    ]

    assert _finder().find_shared_signals(candidates, by_candidate_id(evidence), []) == []


@pytest.mark.parametrize(
    "ip",
    [
        "10.1.2.3",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.0.5",
        "172.16.5.5",
        "192.168.1.1",
        "0.0.0.0",  # noqa: S104
        "224.0.0.1",
        "240.0.0.1",
        "::1",
        "fd00::1",
        "fe80::1",
    ],
)
def test_private_and_special_addresses_link_nothing(ip: str) -> None:
    first, second = make_candidates(2)
    evidence = [
        hosted_at(first, ip, asn=64500, registered_on=REGISTERED_ON),
        hosted_at(second, ip, asn=64500, registered_on=REGISTERED_ON),
    ]

    assert _finder().find_shared_signals([first, second], by_candidate_id(evidence), []) == []


def test_same_network_and_registration_day_share_an_asn_day_signal() -> None:
    first, second, later = make_candidates(3)
    evidence = [
        hosted_at(first, "203.0.113.10", asn=64500, registered_on=REGISTERED_ON),
        hosted_at(second, "198.51.100.20", asn=64500, registered_on=REGISTERED_ON),
        hosted_at(later, "198.51.100.30", asn=64500, registered_on=date(2026, 12, 2)),
    ]

    signals = _finder().find_shared_signals([first, second, later], by_candidate_id(evidence), [])

    assert signals == [
        SharedSignal(
            kind=SignalKind.ASN_DAY,
            value=f"AS64500{VALUE_SEPARATOR}2026-12-01",
            candidate_ids=ids_of([first, second]),
        )
    ]


def test_asn_day_needs_a_registration_date() -> None:
    first, second = make_candidates(2)
    evidence = [hosted_at(first, "203.0.113.10", asn=64500), hosted_at(second, "198.51.100.20", asn=64500)]

    assert _finder().find_shared_signals([first, second], by_candidate_id(evidence), []) == []


def test_a_network_hosting_more_candidates_than_the_cap_links_nobody() -> None:
    candidates = make_candidates(CAP + 1)
    evidence = [
        hosted_at(candidates[0], "203.0.113.10", asn=64501, registered_on=REGISTERED_ON),
        hosted_at(candidates[1], "203.0.113.11", asn=64501, registered_on=REGISTERED_ON),
        hosted_at(candidates[2], "203.0.113.12", asn=64501, registered_on=date(2026, 11, 2)),
        hosted_at(candidates[3], "203.0.113.13", asn=64501, registered_on=date(2026, 11, 3)),
    ]

    assert _finder().find_shared_signals(candidates, by_candidate_id(evidence), []) == []


def test_page_titles_match_ignoring_case_and_spacing() -> None:
    first, second = make_candidates(2)
    evidence = [
        showing(first, title="Example Bank | Sign In"),
        showing(second, title="  example BANK |\tsign   in "),
    ]

    signals = _finder().find_shared_signals([first, second], by_candidate_id(evidence), [])

    assert [(signal.kind, signal.value) for signal in signals] == [
        (SignalKind.PAGE_TITLE, "example bank | sign in")
    ]


@pytest.mark.parametrize(
    "title",
    [
        "404 Not Found",
        "502 Bad Gateway",
        "Just a moment...",
        "Attention Required! | Cloudflare",
        "Index of /backup",
        "Error 1020",
        "Welcome to nginx!",
        "Domain for sale",
        "Sign In",
        "Login",
        "Bank",
    ],
)
def test_generic_and_short_titles_link_nothing(title: str) -> None:
    first, second = make_candidates(2)
    evidence = [showing(first, title=title), showing(second, title=title)]

    assert _finder().find_shared_signals([first, second], by_candidate_id(evidence), []) == []


@pytest.mark.parametrize(
    "title",
    [
        "Apache Tomcat",
        "Apache Tomcat/9.0.0",
        "Welcome to WildFly",
        "The install worked successfully! Congratulations!",
        "Suspected Phishing | Cloudflare",
        "Domain has been assigned",
        "403",
        "Index of /backup",
        "403 - Acesso negado",
        "examplebank-login0.test | 522: Connection timed out",
        "Accès refusé | Access denied | Example Bank",
        "Eclipse GlassFish 7.0.0",
        "examplebank-login0.test is available for purchase - parking.example",
        "examplebank-login0.test",
        "cPanel Login",
        "This website has been seized",
    ],
)
def test_a_page_many_unrelated_sites_serve_as_is_links_nothing_not_even_by_its_hashes(title: str) -> None:
    first, second = make_candidates(2)
    evidence = [
        showing(first, title=title, html_sha256=HTML_SHA256, perceptual_hash=DETAILED_PERCEPTUAL_HASH),
        showing(second, title=title, html_sha256=HTML_SHA256, perceptual_hash=DETAILED_PERCEPTUAL_HASH),
    ]

    assert _finder().find_shared_signals([first, second], by_candidate_id(evidence), []) == []


def test_a_generic_title_links_nothing_but_the_page_hashes_still_link() -> None:
    first, second = make_candidates(2)
    evidence = [
        showing(first, title="Sign In", html_sha256=HTML_SHA256),
        showing(second, title="Sign In", html_sha256=HTML_SHA256),
    ]

    signals = _finder().find_shared_signals([first, second], by_candidate_id(evidence), [])

    assert [(signal.kind, signal.value) for signal in signals] == [
        (SignalKind.PAGE_HASH, f"{HTML_HASH_PREFIX}{HTML_SHA256}")
    ]


@pytest.mark.parametrize(("brand_count", "is_linked"), [(2, True), (3, False)])
def test_a_title_shared_by_lookalikes_of_more_than_two_brands_links_nothing(
    brand_count: int, is_linked: bool
) -> None:
    brand_ids = [BrandId("example-bank"), BrandId("maple-trust"), BrandId("teal-dominion")][:brand_count]
    candidates = [
        make_candidate(f"portal-login{index}.test", brand_id=brand_id)
        for index, brand_id in enumerate(brand_ids)
    ]
    evidence = [showing(candidate, title="Headline News Portal") for candidate in candidates]

    signals = _finder().find_shared_signals(candidates, by_candidate_id(evidence), [])

    assert bool(_signals_of_kind(signals, SignalKind.PAGE_TITLE)) is is_linked


def test_two_brands_lookalikes_on_a_server_default_page_at_a_big_registrar_share_nothing() -> None:
    example_bank = make_candidate("examplebank-login.test")
    maple_trust = make_candidate("mapletrust-login.test", brand_id=BrandId("maple-trust"))
    evidence = [
        combined(
            showing(candidate, title="Apache Tomcat", perceptual_hash="003233300000000c"),
            registered_with(candidate, "GoDaddy.com, LLC"),
        )
        for candidate in (example_bank, maple_trust)
    ]

    assert _finder().find_shared_signals([example_bank, maple_trust], by_candidate_id(evidence), []) == []


def test_matching_html_and_screenshot_hashes_share_page_hash_signals() -> None:
    first, second = make_candidates(2)
    evidence = [_same_page(first, title="Sign In"), _same_page(second, title="Sign In")]

    signals = _finder().find_shared_signals([first, second], by_candidate_id(evidence), [])

    assert [(signal.kind, signal.value) for signal in signals] == [
        (SignalKind.PAGE_HASH, f"{SCREENSHOT_HASH_PREFIX}{DETAILED_PERCEPTUAL_HASH}"),
        (SignalKind.PAGE_HASH, f"{HTML_HASH_PREFIX}{HTML_SHA256}"),
    ]


@pytest.mark.parametrize(
    ("perceptual_hash", "is_linked"),
    [
        ("0000000000000000", False),
        ("8000000000000001", False),
        ("00000000000000ff", False),
        ("003233300000000c", False),
        ("0000000000007fff", False),
        ("000000000000ffff", True),
    ],
)
def test_near_blank_screenshots_link_nothing(perceptual_hash: str, is_linked: bool) -> None:
    first, second = make_candidates(2)
    evidence = [
        showing(first, title="Sign In", perceptual_hash=perceptual_hash),
        showing(second, title="Sign In", perceptual_hash=perceptual_hash),
    ]

    signals = _finder().find_shared_signals([first, second], by_candidate_id(evidence), [])

    assert bool(signals) is is_linked


def test_a_page_without_a_title_links_nothing_by_its_hashes() -> None:
    first, second = make_candidates(2)
    evidence = [_same_page(first, title=None), _same_page(second, title=None)]

    assert _finder().find_shared_signals([first, second], by_candidate_id(evidence), []) == []


def test_a_page_that_led_on_to_a_brands_own_site_links_nothing() -> None:
    first, second = make_candidates(2)
    evidence = [
        _same_page(candidate, title=KIT_TITLE, final_url="https://online.examplebank.test/en/")
        for candidate in (first, second)
    ]

    assert _finder().find_shared_signals([first, second], by_candidate_id(evidence), []) == []


def test_a_page_that_ended_on_a_site_no_brand_owns_still_links() -> None:
    first, second = make_candidates(2)
    evidence = [
        _same_page(candidate, title=KIT_TITLE, final_url="https://examplebank.landing.test/")
        for candidate in (first, second)
    ]

    signals = _finder().find_shared_signals([first, second], by_candidate_id(evidence), [])

    assert [signal.kind for signal in signals] == [
        SignalKind.PAGE_TITLE,
        SignalKind.PAGE_HASH,
        SignalKind.PAGE_HASH,
    ]


def test_a_default_page_on_one_candidate_leaves_the_others_linked() -> None:
    first, second, third = make_candidates(3)
    evidence = [
        _same_page(first, title=KIT_TITLE),
        _same_page(second, title=KIT_TITLE),
        _same_page(third, title="404 Not Found"),
    ]

    signals = _finder().find_shared_signals([first, second, third], by_candidate_id(evidence), [])

    assert {signal.candidate_ids for signal in signals} == {ids_of([first, second])}


def test_a_page_the_brand_matcher_saw_as_a_default_page_links_nothing() -> None:
    first, second = make_candidates(2)
    evidence = [
        _with_visual_default_page(_same_page(candidate, title="mapleridge-bank1 parked page"))
        for candidate in (first, second)
    ]

    assert _finder().find_shared_signals([first, second], by_candidate_id(evidence), []) == []


def test_same_registrar_brand_kind_and_top_level_domain_share_a_registrar_pattern() -> None:
    first, second = make_candidates(2)
    evidence = [
        registered_with(first, "Example Registrar, Inc."),
        registered_with(second, "EXAMPLE  Registrar, inc."),
    ]

    signals = _finder().find_shared_signals([first, second], by_candidate_id(evidence), [])

    expected_value = VALUE_SEPARATOR.join(["example registrar, inc.", "example-bank", "combo", ".test"])
    assert signals == [
        SharedSignal(
            kind=SignalKind.REGISTRAR_PATTERN, value=expected_value, candidate_ids=ids_of([first, second])
        )
    ]


@pytest.mark.parametrize(
    "registrar_name",
    ["GoDaddy.com, LLC", "NameCheap, Inc.", "Tucows Domains Inc.", "MarkMonitor Inc.", "Spaceship, Inc."],
)
def test_a_big_public_or_brand_protection_registrar_links_no_registrar_pattern(registrar_name: str) -> None:
    first, second = make_candidates(2)
    evidence = [registered_with(first, registrar_name), registered_with(second, registrar_name)]

    assert _finder().find_shared_signals([first, second], by_candidate_id(evidence), []) == []


@pytest.mark.parametrize(("registered_count", "is_linked"), [(CAP, True), (CAP + 1, False)])
def test_a_registrar_that_registered_more_candidates_than_the_cap_links_nobody(
    registered_count: int, is_linked: bool
) -> None:
    linked = make_candidates(2)
    others = [
        make_candidate(f"exampelbank{number}.test", match_kind=MatchKind.TYPO)
        for number in range(registered_count - len(linked))
    ]
    candidates = [*linked, *others]
    evidence = [registered_with(candidate, "Example Registrar, Inc.") for candidate in candidates]

    signals = _finder().find_shared_signals(candidates, by_candidate_id(evidence), [])

    assert bool(_signals_of_kind(signals, SignalKind.REGISTRAR_PATTERN)) is is_linked


def test_registrar_pattern_needs_the_same_match_kind_and_top_level_domain() -> None:
    combo = make_candidate("examplebank-login.test")
    typo = make_candidate("exampelbank.test", match_kind=MatchKind.TYPO)
    other_top_level_domain = make_candidate("examplebank-login.example")
    candidates = [combo, typo, other_top_level_domain]
    evidence = [registered_with(candidate, "Example Registrar, Inc.") for candidate in candidates]

    assert _finder().find_shared_signals(candidates, by_candidate_id(evidence), []) == []


def test_a_certificate_naming_several_candidates_links_them_even_beyond_the_cap() -> None:
    candidates = make_candidates(CAP + 2)
    unrelated = make_candidate("unrelated-name.test")
    certificate = certificate_naming(candidates)
    single = certificate_naming([unrelated], label="single")

    signals = _finder().find_shared_signals([*candidates, unrelated], {}, [certificate, single])

    assert signals == [
        SharedSignal(
            kind=SignalKind.CERTIFICATE, value=certificate.fingerprint, candidate_ids=ids_of(candidates)
        )
    ]


def test_a_certificate_in_evidence_links_its_holder_and_the_candidates_it_names() -> None:
    holder, named, other_holder = make_candidates(3)
    certificate = certificate_naming([named], label="shared")
    evidence = [
        Evidence(candidate_id=holder.candidate_id, certificate=certificate),
        Evidence(candidate_id=other_holder.candidate_id, certificate=certificate),
    ]

    signals = _finder().find_shared_signals([holder, named, other_holder], by_candidate_id(evidence), [])

    assert signals == [
        SharedSignal(
            kind=SignalKind.CERTIFICATE,
            value=certificate.fingerprint,
            candidate_ids=ids_of([holder, named, other_holder]),
        )
    ]


def test_evidence_and_certificates_of_unknown_candidates_are_ignored() -> None:
    known = make_candidate("examplebank-login.test")
    unknown = make_candidate("examplebank-secure.test")
    evidence = [hosted_at(known, "203.0.113.10"), hosted_at(unknown, "203.0.113.10")]

    signals = _finder().find_shared_signals(
        [known], by_candidate_id(evidence), [certificate_naming([known, unknown])]
    )

    assert signals == []


def test_signals_come_in_kind_order_then_value_order_whatever_the_input_order() -> None:
    candidates = make_candidates(4)
    evidence = [
        combined(
            hosted_at(candidate, f"203.0.113.{10 + index // 2}"),
            showing(candidate, title=f"Example Bank portal {index % 2}"),
        )
        for index, candidate in enumerate(candidates)
    ]
    certificates = [
        certificate_naming(candidates[:2], label="b"),
        certificate_naming(candidates[2:], label="a"),
    ]
    expected = _finder().find_shared_signals(candidates, by_candidate_id(evidence), certificates)

    reordered_candidates = [*candidates[1::2], *candidates[::2]]
    reordered = _finder().find_shared_signals(
        reordered_candidates, by_candidate_id(reversed(evidence)), list(reversed(certificates))
    )

    assert reordered == expected
    assert [signal.kind for signal in expected] == [
        SignalKind.CERTIFICATE,
        SignalKind.CERTIFICATE,
        SignalKind.IP,
        SignalKind.IP,
        SignalKind.PAGE_TITLE,
        SignalKind.PAGE_TITLE,
    ]
    assert [signal.value for signal in expected[:2]] == sorted(signal.value for signal in expected[:2])


def test_a_cap_below_two_is_a_configuration_error() -> None:
    with pytest.raises(ConfigurationError):
        _finder(max_shared_candidate_count=1)
