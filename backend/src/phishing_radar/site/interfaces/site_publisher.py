from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime

from phishing_radar.brand_matching.models.brand_reference import BrandReference
from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.brands.models.brand import Brand
from phishing_radar.campaigns.models.campaign import Campaign
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.candidates.models.sighting import Sighting
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.common.models.job_run import JobRun, SourceFetch
from phishing_radar.common.models.validation import require_utc
from phishing_radar.device.models.device_memory import DeviceMemory
from phishing_radar.evidence.models.evidence import CaptureId, Evidence
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning
from phishing_radar.scoring.models.risk_score import RiskScore
from phishing_radar.vpn.models.preflight_report import PreflightReport


@dataclass(frozen=True, slots=True, kw_only=True)
class SiteSnapshot:
    """Everything the site shows, gathered from the stores at one moment."""

    generated_at: datetime
    brands: tuple[Brand, ...]
    candidates: tuple[Candidate, ...]
    sightings: tuple[Sighting, ...]
    reported_urls: tuple[ReportedUrl, ...]
    certificates: tuple[Certificate, ...]
    evidence_by_candidate_id: Mapping[CandidateId, Evidence]
    risk_score_by_candidate_id: Mapping[CandidateId, RiskScore]
    campaigns: tuple[Campaign, ...]
    regulator_warnings: tuple[RegulatorWarning, ...]
    job_runs: tuple[JobRun, ...]
    source_fetches: tuple[SourceFetch, ...]
    stream_minutes: tuple[CertificateStreamMinute, ...]
    vpn_preflight: PreflightReport | None
    sandbox_preflight: PreflightReport | None
    sandbox_capture_count_24h: int = 0
    stream_bandwidth_mbps: float | None = None
    data_bytes: int = 0
    disk_free_bytes: int = 0
    device_memory: DeviceMemory | None = None
    device_name: str | None = None
    notes: tuple[str, ...] = field(default_factory=tuple)
    risk_score_history_by_candidate_id: Mapping[CandidateId, tuple[RiskScore, ...]] = field(
        default_factory=dict
    )
    visual_brand_check_by_capture_id: Mapping[CaptureId, VisualBrandCheck] = field(default_factory=dict)
    brand_references: tuple[BrandReference, ...] = ()

    def __post_init__(self) -> None:
        require_utc(self.generated_at, field_name="generated_at")


class SitePublisher(ABC):
    """Turns a snapshot into the site's JSON files (see docs/DATA_CONTRACT.md) and writes them atomically."""

    @abstractmethod
    def publish(self, snapshot: SiteSnapshot) -> list[str]: ...
