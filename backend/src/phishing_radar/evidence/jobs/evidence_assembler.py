import dataclasses
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime

from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import (
    CaptureId,
    Evidence,
    HostingRecord,
    PageCodeRecord,
    PageRecord,
    PageVisitRecord,
    RegistrationRecord,
)
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder


@dataclass(frozen=True, slots=True, kw_only=True)
class EvidenceRecords:
    """Stored evidence records of every kind, in any order and with repeats."""

    registrations: Sequence[RegistrationRecord]
    hostings: Sequence[HostingRecord]
    pages: Sequence[PageRecord]
    certificates: Sequence[Certificate]
    visual_brand_checks: Sequence[VisualBrandCheck] = ()
    page_codes: Sequence[PageCodeRecord] = ()
    page_visits: Sequence[PageVisitRecord] = ()


class EvidenceAssembler:
    """Builds one ``Evidence`` per candidate from the newest record of each kind."""

    def __init__(self, registrable_name_finder: RegistrableDomainNameFinder) -> None:
        self._registrable_name_finder = registrable_name_finder

    def assemble(
        self, candidates: Sequence[Candidate], records: EvidenceRecords
    ) -> dict[CandidateId, Evidence]:
        registration_by_domain_name = _find_newest(
            records.registrations,
            key=lambda record: record.domain_name,
            moment=lambda record: record.checked_at,
        )
        hosting_by_candidate_id = _find_newest(
            records.hostings, key=lambda record: record.candidate_id, moment=lambda record: record.checked_at
        )
        page_by_candidate_id = _choose_pages(records.pages, find_newest_checks(records.visual_brand_checks))
        page_code_by_key = {
            (record.candidate_id, record.captured_at): record for record in records.page_codes
        }
        page_visit_by_key = {
            (record.candidate_id, record.captured_at): record for record in records.page_visits
        }
        certificate_by_domain_name = _find_newest_certificates(records.certificates)
        evidence_by_candidate_id: dict[CandidateId, Evidence] = {}
        for candidate in candidates:
            candidate_id = candidate.candidate_id
            registrable_name = self._registrable_name_finder.find_registrable_domain_name(
                candidate.domain_name
            )
            page = page_by_candidate_id.get(candidate_id)
            evidence_by_candidate_id[candidate_id] = Evidence(
                candidate_id=candidate_id,
                registration=(
                    None if registrable_name is None else registration_by_domain_name.get(registrable_name)
                ),
                hosting=hosting_by_candidate_id.get(candidate_id),
                page=page,
                page_code=None if page is None else page_code_by_key.get((candidate_id, page.captured_at)),
                certificate=certificate_by_domain_name.get(candidate.domain_name),
                page_visit=None if page is None else page_visit_by_key.get((candidate_id, page.captured_at)),
            )
        return evidence_by_candidate_id


def _find_newest[K, R](
    records: Iterable[R], *, key: Callable[[R], K], moment: Callable[[R], datetime]
) -> dict[K, R]:
    newest_by_key: dict[K, R] = {}
    for record in records:
        record_key = key(record)
        current = newest_by_key.get(record_key)
        if current is None or moment(record) >= moment(current):
            newest_by_key[record_key] = record
    return newest_by_key


def find_newest_checks(checks: Iterable[VisualBrandCheck]) -> dict[CaptureId, VisualBrandCheck]:
    """Each capture's newest visual brand check; of two equally new checks, the one saved later wins."""
    return _find_newest(checks, key=lambda check: check.capture_id, moment=lambda check: check.checked_at)


def _choose_pages(
    pages: Sequence[PageRecord], check_by_capture_id: dict[CaptureId, VisualBrandCheck]
) -> dict[CandidateId, PageRecord]:
    newest_by_candidate_id = _find_newest_pages(pages)
    screenshot_page_by_candidate_id = {
        candidate_id: _with_visual_match(page, check_by_capture_id)
        for candidate_id, page in _find_newest_pages(
            [page for page in pages if page.capture_id is not None]
        ).items()
    }
    urlscan_page_by_candidate_id = _find_newest_pages(
        [page for page in pages if page.urlscan_result_url is not None]
    )
    chosen_by_candidate_id: dict[CandidateId, PageRecord] = {}
    for candidate_id, newest_page in newest_by_candidate_id.items():
        screenshot_page = screenshot_page_by_candidate_id.get(candidate_id)
        urlscan_page = urlscan_page_by_candidate_id.get(candidate_id)
        if screenshot_page is None:
            chosen_by_candidate_id[candidate_id] = newest_page
        elif urlscan_page is None:
            chosen_by_candidate_id[candidate_id] = screenshot_page
        else:
            chosen_by_candidate_id[candidate_id] = dataclasses.replace(
                screenshot_page, urlscan_result_url=urlscan_page.urlscan_result_url
            )
    return chosen_by_candidate_id


def _with_visual_match(
    page: PageRecord, check_by_capture_id: dict[CaptureId, VisualBrandCheck]
) -> PageRecord:
    check = None if page.capture_id is None else check_by_capture_id.get(page.capture_id)
    if check is None:
        return page
    default_page = check.visual_default_page
    return dataclasses.replace(
        page,
        visual_brand_match=check.visual_brand_match,
        visual_default_page=None if default_page is None else default_page.default_page,
    )


def _find_newest_pages(pages: Iterable[PageRecord]) -> dict[CandidateId, PageRecord]:
    return _find_newest(pages, key=lambda page: page.candidate_id, moment=lambda page: page.captured_at)


def _find_newest_certificates(certificates: Iterable[Certificate]) -> dict[DomainName, Certificate]:
    newest_by_domain_name: dict[DomainName, Certificate] = {}
    for certificate in certificates:
        for domain_name in certificate.domain_names:
            current = newest_by_domain_name.get(domain_name)
            if current is None or certificate.seen_at >= current.seen_at:
                newest_by_domain_name[domain_name] = certificate
    return newest_by_domain_name
