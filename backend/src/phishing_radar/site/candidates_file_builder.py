from collections.abc import Mapping, Sequence
from typing import Final

from phishing_radar.campaigns.models.campaign import CampaignId
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import CaptureId, Evidence, PageRecord
from phishing_radar.scoring.models.risk_score import ScoreReason
from phishing_radar.site import contract
from phishing_radar.site.defanged_assessment import defang_assessment
from phishing_radar.site.defanged_combined_score import defang_combined_score
from phishing_radar.site.defanged_free_text import defang_free_text
from phishing_radar.site.defanged_text import defang_domain_name, defang_url
from phishing_radar.site.evidence_facts import (
    build_certificate_facts,
    build_hosting_facts,
    build_page_code_facts,
    build_page_facts,
    build_registration_facts,
)
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.site.newest_certificate_finder import NewestCertificateFinder
from phishing_radar.site.page_destination_finder import PageDestinationFinder
from phishing_radar.site.published_candidate import PublishedCandidate
from phishing_radar.site.publishing_window import PublishingWindow
from phishing_radar.site.regulator_warning_links import RegulatorWarningLinks
from phishing_radar.site.reported_url_index import ReportedUrlIndex
from phishing_radar.site.screenshot_collector import screenshot_path
from phishing_radar.site.sighting_day_counter import SightingDayCounter
from phishing_radar.site.site_builder_finder import SiteBuilderFinder

CONTRIBUTION_DECIMALS: Final = 4


class CandidatesFileBuilder:
    """Turns published candidates into candidate records, keeping their highest-score-first order."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        snapshot: SiteSnapshot,
        reported_urls: ReportedUrlIndex,
        campaign_id_by_candidate_id: Mapping[CandidateId, CampaignId],
        warning_links: RegulatorWarningLinks,
        published_capture_ids: frozenset[CaptureId],
        destination_finder: PageDestinationFinder,
    ) -> None:
        window = PublishingWindow(snapshot.generated_at)
        self._generated_at = snapshot.generated_at
        self._today = window.end_date
        self._sighting_days = SightingDayCounter(snapshot.sightings, window)
        self._certificates = NewestCertificateFinder(snapshot.certificates)
        self._reported_urls = reported_urls
        self._campaign_id_by_candidate_id = campaign_id_by_candidate_id
        self._warning_links = warning_links
        self._published_capture_ids = published_capture_ids
        self._destination_finder = destination_finder
        self._site_builder_finder = SiteBuilderFinder()

    def build(self, candidates: Sequence[PublishedCandidate]) -> contract.CandidatesFile:
        return contract.CandidatesFile(
            generated_at=self._generated_at,
            candidates=[self._record(candidate) for candidate in candidates],
        )

    def _record(self, published: PublishedCandidate) -> contract.CandidateRecord:
        candidate = published.candidate
        domain_name = candidate.domain_name
        match = candidate.lookalike_match
        evidence = published.evidence or Evidence(candidate_id=published.candidate_id)
        return contract.CandidateRecord(
            candidate_id=published.candidate_id,
            display_domain_name=defang_domain_name(domain_name),
            is_internationalized=domain_name.is_internationalized,
            brand_id=published.brand.id,
            brand_display_name=published.brand.display_name,
            match_kind=match.match_kind,
            matched_text=defang_free_text(match.matched_text),
            risk_score=published.risk_score,
            risk_level=published.risk_level,
            reasons=[_reason_record(reason) for reason in published.reasons],
            assessment=defang_assessment(published.assessment),
            first_seen_at=candidate.first_seen_at,
            last_seen_at=candidate.last_seen_at,
            sources=[source for source in SightingSource if source in candidate.sources],
            sighting_count=candidate.sighting_count,
            reported_url_count=self._reported_urls.count_for(domain_name),
            example_urls=self._example_urls(domain_name),
            sightings_by_day=self._sighting_days.count_by_day(domain_name),
            campaign_id=self._campaign_id_by_candidate_id.get(published.candidate_id),
            registration=build_registration_facts(evidence.registration, self._today),
            hosting=build_hosting_facts(evidence.hosting),
            certificate=build_certificate_facts(
                self._certificates.find_newest(domain_name, evidence.certificate)
            ),
            page=self._page_facts(published, evidence),
            regulator_warning_ids=self._warning_links.find_warning_ids(published.candidate_id),
            combined_score=None
            if published.combined_score is None
            else defang_combined_score(published.combined_score, published.name_level),
            registrable_domain_name=None
            if published.registrable_domain_name is None
            else defang_domain_name(published.registrable_domain_name),
        )

    def _example_urls(self, domain_name: DomainName) -> list[str]:
        urls = self._reported_urls.find_newest_for(domain_name, contract.MAX_EXAMPLE_URLS)
        return [defang_url(url) for url in urls]

    def _page_facts(self, published: PublishedCandidate, evidence: Evidence) -> contract.PageFacts | None:
        page = evidence.page
        if page is None:
            return None
        domain_name, brand = published.candidate.domain_name, published.brand
        finder = self._destination_finder
        page_code = evidence.page_code
        destination = finder.find(domain_name, brand, page)
        page_visit = evidence.page_visit
        return build_page_facts(
            page,
            self._screenshot_path(page),
            destination,
            form_targets=finder.find_sites(domain_name, brand, page.form_action_domain_names),
            code=build_page_code_facts(
                page_code,
                []
                if page_code is None
                else finder.find_sites(domain_name, brand, page_code.loaded_from_domain_names),
            ),
            site_builders=self._site_builder_finder.find(evidence, destination),
            redirects=finder.find_redirects(
                domain_name, brand, None if page_visit is None else page_visit.redirect_steps
            ),
        )

    def _screenshot_path(self, page: PageRecord | None) -> str | None:
        if page is None or page.capture_id is None or page.capture_id not in self._published_capture_ids:
            return None
        return screenshot_path(page.capture_id)


def _reason_record(reason: ScoreReason) -> contract.ScoreReasonRecord:
    return contract.ScoreReasonRecord(
        feature=reason.feature,
        label=defang_free_text(reason.label),
        contribution=round(reason.contribution, CONTRIBUTION_DECIMALS),
    )
