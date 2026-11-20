import dataclasses
import hashlib
import ipaddress
from datetime import UTC, date, datetime, timedelta

from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.jobs.evidence_assembler import (
    EvidenceAssembler,
    EvidenceRecords,
    find_newest_checks,
)
from phishing_radar.evidence.models.evidence import (
    CaptureId,
    HostingRecord,
    PageCodeRecord,
    PageRecord,
    PageVisitRecord,
    RegistrationRecord,
    VisualBrandMatch,
)
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from tests.examples.candidate_examples import make_candidate
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder
from tests.fakes.visual_closeness_examples import PARKING_PAGE, closeness_at

START = datetime(2026, 12, 9, 5, 0, tzinfo=UTC)


def _certificate(seen_at: datetime, *names: str) -> Certificate:
    return Certificate(
        fingerprint=hashlib.sha256(f"{names}{seen_at}".encode()).hexdigest(),
        domain_names=frozenset(DomainName.parse(name) for name in names),
        issuer_name="Example CA",
        not_before=None,
        not_after=None,
        seen_at=seen_at,
    )


def _hosting(candidate_name: str, last_octet: int, checked_at: datetime) -> HostingRecord:
    return HostingRecord(
        candidate_id=make_candidate(candidate_name, last_seen_at=START).candidate_id,
        ip=ipaddress.IPv4Address(f"192.0.2.{last_octet}"),
        asn=64500,
        asn_name="Example Hosting",
        country_code="CA",
        checked_at=checked_at,
    )


def test_registration_is_found_by_the_registrable_name_and_the_newest_record_wins() -> None:
    candidate = make_candidate("login.examplebank-help.test", last_seen_at=START)
    old = RegistrationRecord(
        domain_name=DomainName.parse("examplebank-help.test"),
        registered_on=None,
        registrar_name=None,
        checked_at=START - timedelta(days=8),
    )
    new = RegistrationRecord(
        domain_name=DomainName.parse("examplebank-help.test"),
        registered_on=date(2026, 12, 1),
        registrar_name="Example Registrar",
        checked_at=START,
    )
    records = EvidenceRecords(registrations=[new, old], hostings=[], pages=[], certificates=[])

    evidence = EvidenceAssembler(FakeRegistrableDomainNameFinder()).assemble([candidate], records)

    assert evidence[candidate.candidate_id].registration == new


def test_hosting_page_and_certificate_are_the_newest_for_the_candidate() -> None:
    candidate = make_candidate("examplebank-pay.test", last_seen_at=START)
    other = make_candidate("examplebank-other.test", last_seen_at=START)
    newer_hosting = _hosting("examplebank-pay.test", 11, START)
    page = PageRecord(
        candidate_id=candidate.candidate_id,
        captured_at=START - timedelta(days=2),
        title="Sign in",
        final_url=None,
        has_login_form=None,
    )
    newer_certificate = _certificate(START, "examplebank-pay.test", "www.examplebank-pay.test")
    records = EvidenceRecords(
        registrations=[],
        hostings=[newer_hosting, _hosting("examplebank-pay.test", 10, START - timedelta(hours=1))],
        pages=[page],
        certificates=[_certificate(START - timedelta(days=1), "examplebank-pay.test"), newer_certificate],
    )

    evidence = EvidenceAssembler(FakeRegistrableDomainNameFinder()).assemble([candidate, other], records)

    assert evidence[candidate.candidate_id].hosting == newer_hosting
    assert evidence[candidate.candidate_id].page == page
    assert evidence[candidate.candidate_id].certificate == newer_certificate
    other_evidence = evidence[other.candidate_id]
    assert (other_evidence.registration, other_evidence.hosting, other_evidence.page) == (None, None, None)
    assert other_evidence.certificate is None


PAGE_CANDIDATE = make_candidate("examplebank-pay.test", last_seen_at=START)


def _sandbox_page(captured_at: datetime, capture_id: str | None) -> PageRecord:
    return PageRecord(
        candidate_id=PAGE_CANDIDATE.candidate_id,
        captured_at=captured_at,
        title="Sandbox sign in",
        final_url=None,
        has_login_form=True,
        capture_id=None if capture_id is None else CaptureId(capture_id),
    )


def _urlscan_page(captured_at: datetime, result_number: int) -> PageRecord:
    return PageRecord(
        candidate_id=PAGE_CANDIDATE.candidate_id,
        captured_at=captured_at,
        title="urlscan sign in",
        final_url=None,
        has_login_form=False,
        urlscan_result_url=Url.parse(
            f"https://urlscan.io/result/00000000-0000-4000-8000-0000000000{result_number:02d}/"
        ),
    )


def _assemble_page(pages: list[PageRecord], checks: tuple[VisualBrandCheck, ...] = ()) -> PageRecord | None:
    records = EvidenceRecords(
        registrations=[], hostings=[], pages=pages, certificates=[], visual_brand_checks=checks
    )
    evidence = EvidenceAssembler(FakeRegistrableDomainNameFinder()).assemble([PAGE_CANDIDATE], records)
    return evidence[PAGE_CANDIDATE.candidate_id].page


def test_the_newest_sandbox_screenshot_wins_over_newer_urlscan_facts_and_keeps_the_newest_link() -> None:
    older_screenshot = _sandbox_page(START - timedelta(days=3), "00000000000000aa")
    screenshot = _sandbox_page(START - timedelta(days=2), "00000000000000bb")
    older_scan = _urlscan_page(START - timedelta(days=4), 1)
    newer_scan = _urlscan_page(START, 2)

    page = _assemble_page([newer_scan, screenshot, older_scan, older_screenshot])

    assert page == PageRecord(
        candidate_id=PAGE_CANDIDATE.candidate_id,
        captured_at=START - timedelta(days=2),
        title="Sandbox sign in",
        final_url=None,
        has_login_form=True,
        capture_id=CaptureId("00000000000000bb"),
        urlscan_result_url=newer_scan.urlscan_result_url,
    )


def test_a_sandbox_screenshot_without_any_urlscan_scan_is_the_page_as_it_is() -> None:
    screenshot = _sandbox_page(START - timedelta(days=1), "00000000000000bb")

    assert _assemble_page([screenshot, _sandbox_page(START, None)]) == screenshot


def test_without_a_sandbox_screenshot_the_newest_page_wins_whichever_kind_it_is() -> None:
    sandbox_without_screenshot = _sandbox_page(START - timedelta(days=1), None)
    newer_scan = _urlscan_page(START, 2)
    older_scan = _urlscan_page(START - timedelta(days=2), 1)

    assert _assemble_page([newer_scan, sandbox_without_screenshot]) == newer_scan
    assert _assemble_page([sandbox_without_screenshot, older_scan]) == sandbox_without_screenshot


def _check(capture_id: str, checked_at: datetime, match: VisualBrandMatch | None) -> VisualBrandCheck:
    return VisualBrandCheck(
        capture_id=CaptureId(capture_id),
        candidate_id=PAGE_CANDIDATE.candidate_id,
        checked_at=checked_at,
        matcher_version="clip-b32-000000000001",
        closeness=closeness_at(0.6)
        if match is None
        else closeness_at(match.similarity_ratio, brand_id=match.brand_id),
    )


LOOKS_LIKE_EXAMPLE_BANK = VisualBrandMatch(brand_id=BrandId("examplebank"), similarity_ratio=0.83)


def test_the_newest_check_of_each_capture_is_found_and_a_later_save_wins_a_tie() -> None:
    older = _check("00000000000000aa", START - timedelta(hours=1), LOOKS_LIKE_EXAMPLE_BANK)
    newer = _check("00000000000000aa", START, None)
    tied = _check("00000000000000aa", START, LOOKS_LIKE_EXAMPLE_BANK)
    other = _check("00000000000000bb", START, None)

    assert find_newest_checks([older, newer, other]) == {
        CaptureId("00000000000000aa"): newer,
        other.capture_id: other,
    }
    assert find_newest_checks([newer, tied])[CaptureId("00000000000000aa")] == tied


def test_the_screenshot_page_takes_the_newest_check_of_its_own_screenshot() -> None:
    older_screenshot = _sandbox_page(START - timedelta(days=3), "00000000000000aa")
    screenshot = _sandbox_page(START - timedelta(days=2), "00000000000000bb")
    checks = (
        _check("00000000000000aa", START, LOOKS_LIKE_EXAMPLE_BANK),
        _check("00000000000000bb", START - timedelta(hours=2), None),
        _check("00000000000000bb", START - timedelta(hours=1), LOOKS_LIKE_EXAMPLE_BANK),
    )

    page = _assemble_page([screenshot, older_screenshot], checks)

    assert page is not None
    assert page.capture_id == CaptureId("00000000000000bb")
    assert page.visual_brand_match == LOOKS_LIKE_EXAMPLE_BANK


def test_a_newer_check_without_a_match_replaces_an_older_match() -> None:
    screenshot = _sandbox_page(START - timedelta(days=2), "00000000000000bb")
    checks = (
        _check("00000000000000bb", START - timedelta(hours=2), LOOKS_LIKE_EXAMPLE_BANK),
        _check("00000000000000bb", START - timedelta(hours=1), None),
    )

    page = _assemble_page([screenshot], checks)

    assert page is not None
    assert page.visual_brand_match is None


def test_the_screenshot_page_takes_the_default_page_its_check_saw() -> None:
    screenshot = _sandbox_page(START - timedelta(days=2), "00000000000000bb")
    looks_parked = dataclasses.replace(
        _check("00000000000000bb", START - timedelta(hours=1), None),
        closeness=closeness_at(0.6, default_page_similarity_ratio=0.97),
    )
    near_a_parking_page = dataclasses.replace(
        _check("00000000000000bb", START, None),
        closeness=closeness_at(0.6, default_page_similarity_ratio=0.7),
    )

    looking_parked = _assemble_page([screenshot], (looks_parked,))
    near_parked = _assemble_page([screenshot], (looks_parked, near_a_parking_page))

    assert looking_parked is not None
    assert looking_parked.visual_default_page == PARKING_PAGE
    assert looking_parked.visual_brand_match is None
    assert near_parked is not None
    assert near_parked.visual_default_page is None


def test_a_check_of_an_older_screenshot_does_not_carry_over_to_a_newer_one() -> None:
    older_screenshot = _sandbox_page(START - timedelta(days=3), "00000000000000aa")
    screenshot = _sandbox_page(START - timedelta(days=2), "00000000000000bb")

    page = _assemble_page(
        [screenshot, older_screenshot], (_check("00000000000000aa", START, LOOKS_LIKE_EXAMPLE_BANK),)
    )

    assert page == screenshot


def _page_code(captured_at: datetime, capture_id: str) -> PageCodeRecord:
    return PageCodeRecord(
        candidate_id=PAGE_CANDIDATE.candidate_id,
        capture_id=CaptureId(capture_id),
        captured_at=captured_at,
        signs=frozenset({PageCodeSign.BLOCKS_RIGHT_CLICK}),
        loaded_from_domain_names=frozenset({DomainName("cdn.example.com")}),
    )


def _assemble_page_code(pages: list[PageRecord], page_codes: list[PageCodeRecord]) -> PageCodeRecord | None:
    records = EvidenceRecords(
        registrations=[], hostings=[], pages=pages, certificates=[], page_codes=page_codes
    )
    evidence = EvidenceAssembler(FakeRegistrableDomainNameFinder()).assemble([PAGE_CANDIDATE], records)
    return evidence[PAGE_CANDIDATE.candidate_id].page_code


def test_the_page_code_comes_from_the_same_capture_as_the_chosen_page() -> None:
    older_screenshot = _sandbox_page(START - timedelta(days=3), "00000000000000aa")
    screenshot = _sandbox_page(START - timedelta(days=2), "00000000000000bb")
    newer_scan = _urlscan_page(START, 2)
    older_code = _page_code(older_screenshot.captured_at, "00000000000000aa")
    code = _page_code(screenshot.captured_at, "00000000000000bb")

    page_code = _assemble_page_code([older_screenshot, screenshot, newer_scan], [code, older_code])

    assert page_code == code


def test_a_page_without_code_from_its_own_capture_has_no_page_code() -> None:
    screenshot = _sandbox_page(START - timedelta(days=2), "00000000000000bb")
    older_code = _page_code(START - timedelta(days=3), "00000000000000aa")

    assert _assemble_page_code([screenshot], [older_code]) is None
    assert _assemble_page_code([], [older_code]) is None


def test_the_page_visit_comes_from_the_same_capture_as_the_chosen_page() -> None:
    screenshot = _sandbox_page(START - timedelta(days=2), "00000000000000bb")
    visits = [
        PageVisitRecord(
            candidate_id=PAGE_CANDIDATE.candidate_id,
            capture_id=CaptureId(capture_id),
            captured_at=captured_at,
            redirect_steps=(),
            site_builders=None,
        )
        for captured_at, capture_id in (
            (START - timedelta(days=3), "00000000000000aa"),
            (screenshot.captured_at, "00000000000000bb"),
        )
    ]
    records = EvidenceRecords(
        registrations=[], hostings=[], pages=[screenshot], certificates=[], page_visits=visits
    )

    evidence = EvidenceAssembler(FakeRegistrableDomainNameFinder()).assemble([PAGE_CANDIDATE], records)

    assert evidence[PAGE_CANDIDATE.candidate_id].page_visit == visits[1]
