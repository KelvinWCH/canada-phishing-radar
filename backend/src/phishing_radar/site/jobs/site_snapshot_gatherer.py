from collections.abc import Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Final

from phishing_radar.brand_matching.models.brand_reference import BrandReference
from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.brands.models.brand import Brand
from phishing_radar.campaigns.interfaces.campaign_builder import CampaignBuilder
from phishing_radar.candidates.interfaces.candidate_store import CandidateStore
from phishing_radar.candidates.models.sighting import Sighting
from phishing_radar.captures.interfaces.capture_queue import CaptureQueue
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.job_run import JobRun, SourceFetch
from phishing_radar.device.interfaces.memory_meter import MemoryMeter
from phishing_radar.evidence.jobs.evidence_assembler import (
    EvidenceAssembler,
    EvidenceRecords,
    find_newest_checks,
)
from phishing_radar.evidence.models.evidence import (
    HostingRecord,
    PageCodeRecord,
    PageRecord,
    PageVisitRecord,
    RegistrationRecord,
)
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning
from phishing_radar.scoring.jobs.latest_risk_scores import find_latest_risk_scores, find_risk_score_histories
from phishing_radar.scoring.models.risk_score import RiskScore
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.storage.interfaces.record_store import RecordStore
from phishing_radar.storage.interfaces.storage_meter import StorageMeter
from phishing_radar.vpn.interfaces.preflight_report_store import PreflightReportStore
from phishing_radar.vpn.jobs.tunnel_rate_meter import TunnelRateMeter

SITE_WINDOW_DAYS: Final = 30
CAPTURE_COUNT_HOURS: Final = 24


@dataclass(frozen=True, slots=True, kw_only=True)
class SiteRecordStores:
    """The stores the site's records are read from."""

    candidates: CandidateStore
    sightings: RecordStore[Sighting]
    reported_urls: RecordStore[ReportedUrl]
    certificates: RecordStore[Certificate]
    registrations: RecordStore[RegistrationRecord]
    hostings: RecordStore[HostingRecord]
    pages: RecordStore[PageRecord]
    page_codes: RecordStore[PageCodeRecord]
    page_visits: RecordStore[PageVisitRecord]
    risk_scores: RecordStore[RiskScore]
    regulator_warnings: RecordStore[RegulatorWarning]
    job_runs: RecordStore[JobRun]
    source_fetches: RecordStore[SourceFetch]
    stream_minutes: RecordStore[CertificateStreamMinute]
    visual_brand_checks: RecordStore[VisualBrandCheck]


@dataclass(frozen=True, slots=True, kw_only=True)
class HealthReaders:
    """Where the health page's facts come from: preflight reports, sandbox captures, bandwidth, disk, memory.

    ``device_name`` is the machine's name as the settings give it, or ``None``.
    """

    vpn_reports: PreflightReportStore
    sandbox_reports: PreflightReportStore
    captures: CaptureQueue
    tunnel_rate: TunnelRateMeter
    storage: StorageMeter
    memory: MemoryMeter
    device_name: str | None = None


class SiteSnapshotGatherer:
    """Reads every store once and puts the site's snapshot together, campaigns included."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        stores: SiteRecordStores,
        health: HealthReaders,
        brands: Sequence[Brand],
        evidence_assembler: EvidenceAssembler,
        campaign_builder: CampaignBuilder,
        clock: Clock,
        brand_references: Sequence[BrandReference] = (),
    ) -> None:
        self._stores = stores
        self._health = health
        self._brands = tuple(brands)
        self._brand_references = tuple(brand_references)
        self._evidence_assembler = evidence_assembler
        self._campaign_builder = campaign_builder
        self._clock = clock

    def gather(self) -> SiteSnapshot:
        now = self._clock.now()
        window_start = now - timedelta(days=SITE_WINDOW_DAYS)
        stores = self._stores
        candidates = stores.candidates.find_all()
        certificates = stores.certificates.find_since(window_start)
        risk_scores = stores.risk_scores.find_all()
        visual_brand_checks = stores.visual_brand_checks.find_all()
        evidence_by_candidate_id = self._evidence_assembler.assemble(
            candidates,
            EvidenceRecords(
                registrations=stores.registrations.find_all(),
                hostings=stores.hostings.find_all(),
                pages=stores.pages.find_all(),
                page_codes=stores.page_codes.find_all(),
                page_visits=stores.page_visits.find_all(),
                certificates=certificates,
                visual_brand_checks=visual_brand_checks,
            ),
        )
        campaigns = self._campaign_builder.build_campaigns(candidates, evidence_by_candidate_id, certificates)
        return SiteSnapshot(
            generated_at=now,
            brands=self._brands,
            candidates=tuple(candidates),
            sightings=tuple(stores.sightings.find_since(window_start)),
            reported_urls=tuple(stores.reported_urls.find_since(window_start)),
            certificates=tuple(certificates),
            evidence_by_candidate_id=evidence_by_candidate_id,
            risk_score_by_candidate_id=find_latest_risk_scores(risk_scores),
            risk_score_history_by_candidate_id=find_risk_score_histories(risk_scores),
            campaigns=tuple(campaigns),
            regulator_warnings=tuple(stores.regulator_warnings.find_all()),
            job_runs=tuple(stores.job_runs.find_since(window_start)),
            source_fetches=tuple(stores.source_fetches.find_since(window_start)),
            stream_minutes=tuple(stores.stream_minutes.find_since(window_start)),
            vpn_preflight=self._health.vpn_reports.find_latest(),
            sandbox_preflight=self._health.sandbox_reports.find_latest(),
            sandbox_capture_count_24h=self._health.captures.count_finished_since(
                now - timedelta(hours=CAPTURE_COUNT_HOURS)
            ),
            stream_bandwidth_mbps=self._health.tunnel_rate.measure_mbps(now),
            data_bytes=self._health.storage.measure_data_bytes(),
            disk_free_bytes=self._health.storage.measure_free_bytes(),
            device_memory=self._health.memory.measure(),
            device_name=self._health.device_name,
            visual_brand_check_by_capture_id=find_newest_checks(visual_brand_checks),
            brand_references=self._brand_references,
        )
