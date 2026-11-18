import ipaddress
from collections.abc import Mapping
from datetime import datetime
from typing import override

from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import PhishingRadarError
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.interfaces.page_scan_search import PageScanSearch
from phishing_radar.evidence.models.evidence import Evidence, HostingRecord, PageRecord

FAKE_RESULT_URL = "https://urlscan.io/result/00000000-0000-4000-8000-000000000000/"


class FakePageScanSearch(PageScanSearch):
    """Finds a scan, dated ``scanned_at``, for each name in ``titles_by_domain_name``; raises given errors."""

    def __init__(
        self,
        *,
        scanned_at: datetime,
        title_by_domain_name: Mapping[str, str] | None = None,
        error_by_domain_name: Mapping[str, PhishingRadarError] | None = None,
    ) -> None:
        self._scanned_at = scanned_at
        self._title_by_domain_name = dict(title_by_domain_name or {})
        self._error_by_domain_name = dict(error_by_domain_name or {})
        self.asked_domain_names: list[str] = []

    @override
    def find_page_scan(self, candidate_id: CandidateId, domain_name: DomainName) -> Evidence | None:
        self.asked_domain_names.append(str(domain_name))
        error = self._error_by_domain_name.get(str(domain_name))
        if error is not None:
            raise error
        title = self._title_by_domain_name.get(str(domain_name))
        if title is None:
            return None
        return Evidence(
            candidate_id=candidate_id,
            page=PageRecord(
                candidate_id=candidate_id,
                captured_at=self._scanned_at,
                title=title,
                final_url=None,
                has_login_form=None,
                urlscan_result_url=Url.parse(FAKE_RESULT_URL),
            ),
            hosting=HostingRecord(
                candidate_id=candidate_id,
                ip=ipaddress.IPv4Address("192.0.2.10"),
                asn=64500,
                asn_name="Example Hosting",
                country_code="CA",
                checked_at=self._scanned_at,
            ),
        )
