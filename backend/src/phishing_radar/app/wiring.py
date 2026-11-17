import importlib.metadata
import logging
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Final

from pydantic import ValidationError

from phishing_radar.app.settings import Settings
from phishing_radar.app.system_clock import SystemClock
from phishing_radar.assessments.rule_based_candidate_assessor import RuleBasedCandidateAssessor
from phishing_radar.brand_matching.brand_reference_list import BrandReferenceList
from phishing_radar.brand_matching.clip_brand_reference_builder import (
    BrandReferenceReport,
    ClipBrandReferenceBuilder,
    DefaultPageScreenshot,
    ReferenceScreenshot,
    UnbrandedScreenshot,
)
from phishing_radar.brand_matching.clip_screenshot_embedder import ClipScreenshotEmbedder
from phishing_radar.brand_matching.jobs.match_screenshots_job import (
    MatchScreenshotsJob,
    ScreenshotMatchingStores,
)
from phishing_radar.brand_matching.models.brand_reference import CAPTURE_SOURCE_PREFIX
from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.brand_matching.onnx_clip_brand_matcher import OnnxClipBrandMatcher
from phishing_radar.brands.toml_brand_catalog import TomlBrandCatalog
from phishing_radar.campaigns.content_delivery_network_ranges import ContentDeliveryNetworkRanges
from phishing_radar.campaigns.force_graph_layout import ForceGraphLayout
from phishing_radar.campaigns.signal_graph_campaign_builder import SignalGraphCampaignBuilder
from phishing_radar.candidates.interfaces.candidate_store import CandidateStore
from phishing_radar.candidates.models.sighting import Sighting
from phishing_radar.captures.folder_capture_queue import FolderCaptureQueue
from phishing_radar.captures.jobs.collect_captures_job import CollectCapturesJob
from phishing_radar.captures.jobs.queue_captures_job import CaptureQueueingStores, QueueCapturesJob
from phishing_radar.certificates.certstream_client import CertstreamClient
from phishing_radar.certificates.jobs.backfill_certificates_job import (
    BackfillCertificatesJob,
    CertificateBackfillPlan,
    CertificateBackfillStores,
)
from phishing_radar.certificates.jobs.watch_certificates_job import (
    CertificateWatchStores,
    WatchCertificatesJob,
)
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_name_sample import CertificateNameSample
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.certificates.static_ct_certificate_log import StaticCtCertificateLog
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.jobs.run_schedule_job import RunScheduleJob, ScheduledJob
from phishing_radar.common.models.errors import ConfigurationError, SourceUnavailableError
from phishing_radar.common.models.job_run import JobRun, SourceFetch
from phishing_radar.common.models.url import Url
from phishing_radar.device.proc_memory_meter import ProcMemoryMeter
from phishing_radar.evidence.jobs.enrich_candidates_job import (
    CandidateLookups,
    EnrichCandidatesJob,
    EnrichmentStores,
)
from phishing_radar.evidence.jobs.evidence_assembler import EvidenceAssembler
from phishing_radar.evidence.models.evidence import (
    HostingRecord,
    PageCodeRecord,
    PageRecord,
    PageVisitRecord,
    RegistrationRecord,
)
from phishing_radar.evidence.rdap_lookup import RdapLookup
from phishing_radar.evidence.request_pacer import RequestPacer
from phishing_radar.evidence.urlscan_screenshot_download import UrlscanScreenshotDownload
from phishing_radar.evidence.urlscan_search import UrlscanSearch
from phishing_radar.feeds.jobs.collect_feeds_job import CollectFeedsJob, ScheduledFeed
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.feeds.openphish_feed import OPENPHISH_FEED_URL, OpenPhishFeed
from phishing_radar.feeds.phishing_database_feed import PhishingDatabaseFeed
from phishing_radar.feeds.phishtank_feed import (
    PHISHTANK_FEED_URL,
    PHISHTANK_MIN_FETCH_INTERVAL_SECONDS,
    PhishTankFeed,
)
from phishing_radar.feeds.phishunt_feed import PhishuntFeed
from phishing_radar.http.httpx_client import HttpxClient
from phishing_radar.http.interfaces.http_client import HttpClient
from phishing_radar.http.request_policy import DEFAULT_USER_AGENT, RequestPolicy
from phishing_radar.lookalikes.brand_lookalike_detector import BrandLookalikeDetector
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.jobs.find_lookalikes_job import FindLookalikesJob
from phishing_radar.lookalikes.jobs.rechecked_candidate_store import RecheckedCandidateStore
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.public_site.folder_public_site_files import FolderPublicSiteFiles
from phishing_radar.public_site.interfaces.public_bucket import PublicBucket
from phishing_radar.public_site.jobs.live_activity_upload import LiveActivityUpload
from phishing_radar.public_site.jobs.public_site_upload_loop import PublicSiteUploadLoop
from phishing_radar.public_site.jobs.upload_public_site_job import UploadPublicSiteJob
from phishing_radar.public_site.models.public_bucket_limit import PublicBucketLimit
from phishing_radar.public_site.private_detail_scanner import PrivateDetailScanner
from phishing_radar.public_site.public_site_redactor import PublicSiteRedactor
from phishing_radar.public_site.r2_credentials import R2Credentials
from phishing_radar.public_site.r2_public_bucket import R2PublicBucket
from phishing_radar.public_site.webp_screenshot_encoder import WebpScreenshotEncoder
from phishing_radar.regulators.interfaces.regulator_warning_feed import RegulatorWarningFeed
from phishing_radar.regulators.jobs.collect_regulator_warnings_job import CollectRegulatorWarningsJob
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning, RegulatorWarningKind
from phishing_radar.regulators.osc_rss_feed import OscRssFeed
from phishing_radar.scoring.interfaces.name_variant_maker import NameVariantMaker
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.jobs.score_candidates_job import ScoreCandidatesJob, ScoringStores
from phishing_radar.scoring.lightgbm_risk_model import (
    METADATA_FILE_NAME,
    RISK_MODEL_VERSION,
    LightgbmRiskModel,
)
from phishing_radar.scoring.models.risk_score import RiskScore, RiskThresholds
from phishing_radar.scoring.risk_feature_name_variant_maker import RiskFeatureNameVariantMaker
from phishing_radar.scoring.risk_features import RiskFeatures
from phishing_radar.scoring.risk_model_metadata import RiskModelMetadata
from phishing_radar.scoring.rule_based_risk_model import RULE_THRESHOLDS, RuleBasedRiskModel
from phishing_radar.scoring.rule_based_score_combiner import RuleBasedScoreCombiner
from phishing_radar.site.contract import (
    CandidatesFile,
    LiveModelComparison,
    ModelFile,
    ReviewsFineTuning,
    TestSplitInsights,
)
from phishing_radar.site.defanged_text import defang_domain_name
from phishing_radar.site.demo_site_data import DEMO_PUBLIC_SUFFIX_LIST_TEXT
from phishing_radar.site.jobs.publish_site_data_job import PublishSiteDataJob
from phishing_radar.site.jobs.site_snapshot_gatherer import (
    HealthReaders,
    SiteRecordStores,
    SiteSnapshotGatherer,
)
from phishing_radar.site.json_live_activity_publisher import JsonLiveActivityPublisher
from phishing_radar.site.json_site_publisher import JsonSitePublisher
from phishing_radar.site.review_report import ReviewReport, ReviewReportBuilder
from phishing_radar.site.reviews_file_builder import ReviewsFileBuilder
from phishing_radar.site.site_file_writer import SCREENSHOT_FOLDER_NAME
from phishing_radar.site.site_files_builder import CANDIDATES_FILE_NAME
from phishing_radar.site.source_catalog import (
    OSC_INVESTOR_ALERTS_SOURCE_ID,
    OSC_INVESTOR_WARNINGS_SOURCE_ID,
)
from phishing_radar.storage.certificate_codec import CertificateCodec
from phishing_radar.storage.certificate_name_sample_codec import CertificateNameSampleCodec
from phishing_radar.storage.certificate_stream_minute_codec import CertificateStreamMinuteCodec
from phishing_radar.storage.folder_storage_meter import FolderStorageMeter
from phishing_radar.storage.hosting_record_codec import HostingRecordCodec
from phishing_radar.storage.interfaces.compactable_store import CompactableStore
from phishing_radar.storage.job_run_codec import JobRunCodec
from phishing_radar.storage.jobs.compact_storage_job import CompactStorageJob
from phishing_radar.storage.json_preflight_report_file import JsonPreflightReportFile
from phishing_radar.storage.page_code_record_codec import PageCodeRecordCodec
from phishing_radar.storage.page_record_codec import PageRecordCodec
from phishing_radar.storage.page_visit_record_codec import PageVisitRecordCodec
from phishing_radar.storage.parquet_candidate_store import ParquetCandidateStore
from phishing_radar.storage.parquet_record_store import ParquetRecordStore
from phishing_radar.storage.registration_record_codec import RegistrationRecordCodec
from phishing_radar.storage.regulator_warning_codec import RegulatorWarningCodec
from phishing_radar.storage.reported_url_codec import ReportedUrlCodec
from phishing_radar.storage.risk_score_codec import RiskScoreCodec
from phishing_radar.storage.sighting_codec import SightingCodec
from phishing_radar.storage.source_fetch_codec import SourceFetchCodec
from phishing_radar.storage.toml_candidate_review_log import TomlCandidateReviewLog
from phishing_radar.storage.visual_brand_check_codec import VisualBrandCheckCodec
from phishing_radar.training.risk_model_describer import RiskModelDescriber
from phishing_radar.training.risk_model_fine_tuner import LiveTrainingNames, RiskModelFineTuner
from phishing_radar.training.risk_model_insights import INSIGHTS_FILE_NAME, RiskModelInsights
from phishing_radar.training.risk_model_trainer import RiskModelTrainer, RiskModelTrainingSettings
from phishing_radar.training.tranco_popular_domain_list import TrancoPopularDomainList
from phishing_radar.vpn.folder_tunnel_control import FolderTunnelControl
from phishing_radar.vpn.jobs.tunnel_rate_meter import TunnelRateMeter
from phishing_radar.vpn.jobs.vpn_preflight import VpnPreflight, VpnPreflightSettings
from phishing_radar.vpn.system_network_probe import SystemNetworkProbe
from phishing_radar.vpn.system_tunnel_meter import SystemTunnelMeter

VPN_REPORT_FILE_NAME: Final = "vpn.json"
HOST_REPORT_FILE_NAME: Final = "host.json"
HOUR_SECONDS: Final = 3600.0
FEEDS_INTERVAL_SECONDS: Final = HOUR_SECONDS
REGULATOR_WARNINGS_INTERVAL_SECONDS: Final = 6 * HOUR_SECONDS
LOOKALIKES_INTERVAL_SECONDS: Final = 15 * 60.0
COMPACTION_INTERVAL_SECONDS: Final = 24 * HOUR_SECONDS
ENRICHMENT_INTERVAL_SECONDS: Final = 15 * 60.0
PUBLISHING_INTERVAL_SECONDS: Final = 15 * 60.0
SANDBOX_REPORT_FILE_NAME: Final = "sandbox.json"
PACKAGE_NAME: Final = "phishing-radar"
SCORING_INTERVAL_SECONDS: Final = 15 * 60.0
CAPTURES_INTERVAL_SECONDS: Final = 15 * 60.0
FEED_REDIRECT_HOST_NAMES_BY_HOST: Final = MappingProxyType(
    {
        str(PHISHTANK_FEED_URL.host): frozenset({"cdn.phishtank.com"}),
        str(OPENPHISH_FEED_URL.host): frozenset({"raw.githubusercontent.com"}),
    }
)

logger = logging.getLogger(__name__)
RETRY_SECONDS: Final = 15 * 60.0
REFERENCE_DOWNLOAD_INTERVAL_SECONDS: Final = 2.0


@dataclass(frozen=True, slots=True, kw_only=True)
class RecordStores:
    """The Parquet stores the jobs share, one per record type."""

    reported_urls: ParquetRecordStore[ReportedUrl]
    sightings: ParquetRecordStore[Sighting]
    certificates: ParquetRecordStore[Certificate]
    regulator_warnings: ParquetRecordStore[RegulatorWarning]
    job_runs: ParquetRecordStore[JobRun]
    source_fetches: ParquetRecordStore[SourceFetch]
    certificate_stream_minutes: ParquetRecordStore[CertificateStreamMinute]
    certificate_name_samples: ParquetRecordStore[CertificateNameSample]
    registration_records: ParquetRecordStore[RegistrationRecord]
    hosting_records: ParquetRecordStore[HostingRecord]
    page_records: ParquetRecordStore[PageRecord]
    page_code_records: ParquetRecordStore[PageCodeRecord]
    page_visit_records: ParquetRecordStore[PageVisitRecord]
    risk_scores: ParquetRecordStore[RiskScore]
    visual_brand_checks: ParquetRecordStore[VisualBrandCheck]
    candidates: ParquetCandidateStore

    def find_compactable_stores(self) -> list[CompactableStore]:
        return [
            self.reported_urls,
            self.sightings,
            self.certificates,
            self.regulator_warnings,
            self.job_runs,
            self.source_fetches,
            self.certificate_stream_minutes,
            self.certificate_name_samples,
            self.registration_records,
            self.hosting_records,
            self.page_records,
            self.page_code_records,
            self.page_visit_records,
            self.risk_scores,
            self.visual_brand_checks,
            self.candidates,
        ]


@dataclass(frozen=True, slots=True, kw_only=True)
class PipelineJobs:
    """The scheduled pipeline's jobs, built once and shared by the CLI's one-off commands."""

    collect_feeds: CollectFeedsJob
    collect_regulator_warnings: CollectRegulatorWarningsJob
    find_lookalikes: FindLookalikesJob
    enrich_candidates: EnrichCandidatesJob
    collect_captures: CollectCapturesJob
    match_screenshots: MatchScreenshotsJob
    score_candidates: ScoreCandidatesJob
    queue_captures: QueueCapturesJob
    publish_site_data: PublishSiteDataJob
    compact_storage: CompactStorageJob


@dataclass(frozen=True, slots=True, kw_only=True)
class RiskModelChoice:
    """The model the pipeline scores with, the thresholds behind its levels, and its summary for the site."""

    risk_model: RiskModel
    thresholds: RiskThresholds
    model_file: ModelFile | None
    name_variant_maker: NameVariantMaker
    test_split_insights: TestSplitInsights | None = None
    reviews_fine_tuning: ReviewsFineTuning | None = None


def build_record_stores(settings: Settings, clock: Clock) -> RecordStores:
    """One store per record type, all under the settings' Parquet folder."""
    folder = settings.parquet_folder
    return RecordStores(
        reported_urls=ParquetRecordStore(ReportedUrlCodec(), data_folder=folder, clock=clock),
        sightings=ParquetRecordStore(SightingCodec(), data_folder=folder, clock=clock),
        certificates=ParquetRecordStore(CertificateCodec(), data_folder=folder, clock=clock),
        regulator_warnings=ParquetRecordStore(RegulatorWarningCodec(), data_folder=folder, clock=clock),
        job_runs=ParquetRecordStore(JobRunCodec(), data_folder=folder, clock=clock),
        source_fetches=ParquetRecordStore(SourceFetchCodec(), data_folder=folder, clock=clock),
        certificate_stream_minutes=ParquetRecordStore(
            CertificateStreamMinuteCodec(), data_folder=folder, clock=clock
        ),
        certificate_name_samples=ParquetRecordStore(
            CertificateNameSampleCodec(), data_folder=folder, clock=clock
        ),
        registration_records=ParquetRecordStore(RegistrationRecordCodec(), data_folder=folder, clock=clock),
        hosting_records=ParquetRecordStore(HostingRecordCodec(), data_folder=folder, clock=clock),
        page_records=ParquetRecordStore(PageRecordCodec(), data_folder=folder, clock=clock),
        page_code_records=ParquetRecordStore(PageCodeRecordCodec(), data_folder=folder, clock=clock),
        page_visit_records=ParquetRecordStore(PageVisitRecordCodec(), data_folder=folder, clock=clock),
        risk_scores=ParquetRecordStore(RiskScoreCodec(), data_folder=folder, clock=clock),
        visual_brand_checks=ParquetRecordStore(VisualBrandCheckCodec(), data_folder=folder, clock=clock),
        candidates=ParquetCandidateStore(data_folder=folder, clock=clock),
    )


def build_http_client(settings: Settings, clock: Clock) -> HttpxClient:
    """The HTTP client every source and lookup shares: retries, 429 backoff, size limits, ETag cache."""
    policy = RequestPolicy(redirect_host_names_by_host=FEED_REDIRECT_HOST_NAMES_BY_HOST)
    return HttpxClient(cache_folder=settings.http_cache_folder, clock=clock, policy=policy)


def build_scheduled_feeds(http_client: HttpClient, clock: Clock) -> list[ScheduledFeed]:
    """The public phishing feeds in docs/SOURCES.md, with PhishTank held to its fetch limit."""
    return [
        ScheduledFeed(feed=PhishuntFeed(http_client=http_client, clock=clock)),
        ScheduledFeed(feed=OpenPhishFeed(http_client=http_client, clock=clock)),
        ScheduledFeed(
            feed=PhishTankFeed(http_client=http_client, clock=clock),
            min_interval_seconds=PHISHTANK_MIN_FETCH_INTERVAL_SECONDS,
        ),
        ScheduledFeed(feed=PhishingDatabaseFeed(http_client=http_client, clock=clock)),
    ]


def build_regulator_warning_feeds(http_client: HttpClient) -> dict[str, RegulatorWarningFeed]:
    """The OSC's two RSS feeds, keyed by the source id their fetches are recorded under."""
    return {
        OSC_INVESTOR_WARNINGS_SOURCE_ID: OscRssFeed(
            http_client=http_client, kind=RegulatorWarningKind.INVESTOR_WARNING
        ),
        OSC_INVESTOR_ALERTS_SOURCE_ID: OscRssFeed(
            http_client=http_client, kind=RegulatorWarningKind.INVESTOR_ALERT
        ),
    }


def build_lookalike_detector(settings: Settings) -> BrandLookalikeDetector:
    """The lookalike filter, loaded with the brand catalog and the packaged reference files."""
    brands = TomlBrandCatalog.load(settings.brand_catalog_path).find_all()
    return BrandLookalikeDetector(
        brands,
        PublicSuffixList.load_packaged(),
        ConfusableSkeleton.load_packaged(),
        TrancoPopularDomainList(settings.popular_domain_list_path).load(),
    )


def build_pipeline_jobs(settings: Settings, clock: Clock, stores: RecordStores) -> PipelineJobs:
    """Every scheduled job, wired to the shared stores and one HTTP client."""
    http_client = build_http_client(settings, clock)
    public_suffix_list = PublicSuffixList.load_packaged()
    evidence_assembler = EvidenceAssembler(public_suffix_list)
    capture_queue = build_capture_queue(settings, clock)
    risk_model_choice = build_risk_model_choice(settings, clock)
    detector = build_lookalike_detector(settings)
    candidates = RecheckedCandidateStore(stores.candidates, detector)
    return PipelineJobs(
        collect_feeds=CollectFeedsJob(
            scheduled_feeds=build_scheduled_feeds(http_client, clock),
            reported_url_store=stores.reported_urls,
            source_fetch_store=stores.source_fetches,
            clock=clock,
        ),
        collect_regulator_warnings=CollectRegulatorWarningsJob(
            feed_by_source_id=build_regulator_warning_feeds(http_client),
            regulator_warning_store=stores.regulator_warnings,
            source_fetch_store=stores.source_fetches,
            clock=clock,
        ),
        find_lookalikes=FindLookalikesJob(
            reported_url_store=stores.reported_urls,
            detector=detector,
            candidate_store=stores.candidates,
            sighting_store=stores.sightings,
            clock=clock,
        ),
        enrich_candidates=EnrichCandidatesJob(
            stores=EnrichmentStores(
                candidates=candidates,
                registrations=stores.registration_records,
                hostings=stores.hosting_records,
                pages=stores.page_records,
                source_fetches=stores.source_fetches,
            ),
            lookups=CandidateLookups(
                registrations=RdapLookup(http_client, clock),
                page_scans=UrlscanSearch(http_client, clock),
                registrable_name_finder=public_suffix_list,
            ),
            clock=clock,
        ),
        collect_captures=CollectCapturesJob(
            capture_queue=capture_queue,
            pages=stores.page_records,
            page_codes=stores.page_code_records,
            page_visits=stores.page_visit_records,
        ),
        match_screenshots=MatchScreenshotsJob(
            stores=ScreenshotMatchingStores(pages=stores.page_records, checks=stores.visual_brand_checks),
            capture_queue=capture_queue,
            matcher=OnnxClipBrandMatcher(settings.clip_model_folder),
            clock=clock,
        ),
        score_candidates=ScoreCandidatesJob(
            stores=ScoringStores(
                candidates=candidates,
                registrations=stores.registration_records,
                hostings=stores.hosting_records,
                pages=stores.page_records,
                certificates=stores.certificates,
                risk_scores=stores.risk_scores,
            ),
            evidence_assembler=evidence_assembler,
            risk_model=risk_model_choice.risk_model,
            clock=clock,
        ),
        queue_captures=QueueCapturesJob(
            stores=CaptureQueueingStores(
                candidates=candidates, pages=stores.page_records, risk_scores=stores.risk_scores
            ),
            capture_queue=capture_queue,
            clock=clock,
        ),
        publish_site_data=PublishSiteDataJob(
            gatherer=build_site_snapshot_gatherer(
                settings,
                clock,
                build_site_record_stores(stores, candidates),
                evidence_assembler,
                capture_queue,
            ),
            publisher=build_site_publisher(settings, capture_queue, risk_model_choice),
        ),
        compact_storage=CompactStorageJob(stores.find_compactable_stores()),
    )


def build_capture_queue(settings: Settings, clock: Clock) -> FolderCaptureQueue:
    """The folders the pipeline and the sandbox share for capture jobs and their results."""
    return FolderCaptureQueue(
        settings.capture_queue_folder,
        settings.capture_results_folder,
        clock,
        published_screenshots_folder=settings.site_data_folder / SCREENSHOT_FOLDER_NAME,
    )


def build_site_record_stores(stores: RecordStores, candidates: CandidateStore) -> SiteRecordStores:
    """The stores the site's snapshot reads, with candidates read through ``candidates``."""
    return SiteRecordStores(
        candidates=candidates,
        sightings=stores.sightings,
        reported_urls=stores.reported_urls,
        certificates=stores.certificates,
        registrations=stores.registration_records,
        hostings=stores.hosting_records,
        pages=stores.page_records,
        page_codes=stores.page_code_records,
        page_visits=stores.page_visit_records,
        risk_scores=stores.risk_scores,
        regulator_warnings=stores.regulator_warnings,
        job_runs=stores.job_runs,
        source_fetches=stores.source_fetches,
        stream_minutes=stores.certificate_stream_minutes,
        visual_brand_checks=stores.visual_brand_checks,
    )


def build_site_snapshot_gatherer(
    settings: Settings,
    clock: Clock,
    site_stores: SiteRecordStores,
    evidence_assembler: EvidenceAssembler,
    capture_queue: FolderCaptureQueue,
) -> SiteSnapshotGatherer:
    """Gathers the site's snapshot from the stores, with campaigns and the health page's facts."""
    brands = TomlBrandCatalog.load(settings.brand_catalog_path).find_all()
    return SiteSnapshotGatherer(
        stores=site_stores,
        health=HealthReaders(
            vpn_reports=build_vpn_report_store(settings),
            sandbox_reports=JsonPreflightReportFile(settings.preflight_folder / SANDBOX_REPORT_FILE_NAME),
            captures=capture_queue,
            tunnel_rate=TunnelRateMeter(
                SystemTunnelMeter(
                    interfaces_folder=settings.interfaces_folder,
                    tunnel_interface_name=settings.tunnel_interface_name,
                )
            ),
            storage=FolderStorageMeter(settings.data_folder),
            memory=ProcMemoryMeter(),
            device_name=settings.device_name,
        ),
        brands=brands,
        evidence_assembler=evidence_assembler,
        campaign_builder=SignalGraphCampaignBuilder(
            ContentDeliveryNetworkRanges.load_cloudflare(), brands=brands
        ),
        clock=clock,
        brand_references=BrandReferenceList.load(settings.brand_reference_list_path, brands).references,
    )


def build_risk_model_choice(settings: Settings, clock: Clock) -> RiskModelChoice:
    """The trained LightGBM model when its metadata is readable; otherwise the rule-based model."""
    brands = TomlBrandCatalog.load(settings.brand_catalog_path).find_all()
    public_suffix_list = PublicSuffixList.load_packaged()
    risk_features = RiskFeatures(brands, public_suffix_list, ConfusableSkeleton.load_packaged())
    name_variant_maker = RiskFeatureNameVariantMaker(risk_features, public_suffix_list)
    model_folder = settings.trained_models_folder / RISK_MODEL_VERSION
    try:
        metadata = RiskModelMetadata.model_validate_json(
            (model_folder / METADATA_FILE_NAME).read_text(encoding="utf-8")
        )
    except (OSError, ValidationError):
        logger.warning("no readable trained risk model in %s; scoring with the rules instead", model_folder)
        return RiskModelChoice(
            risk_model=RuleBasedRiskModel(risk_features, clock),
            thresholds=RULE_THRESHOLDS,
            model_file=None,
            name_variant_maker=name_variant_maker,
        )
    return RiskModelChoice(
        risk_model=LightgbmRiskModel(model_folder, risk_features, clock),
        thresholds=RiskThresholds(high=metadata.thresholds.high, medium=metadata.thresholds.medium),
        model_file=ModelFile.model_validate_json(metadata.site.model_dump_json()),
        name_variant_maker=name_variant_maker,
        test_split_insights=_read_test_split_insights(model_folder, metadata),
        reviews_fine_tuning=_to_reviews_fine_tuning(metadata),
    )


def _to_reviews_fine_tuning(metadata: RiskModelMetadata) -> ReviewsFineTuning | None:
    record = metadata.fine_tuning
    if record is None:
        return None
    return ReviewsFineTuning(
        base_model_version=record.base_model_version,
        model_version=metadata.model_version,
        reviewed_names=record.reviewed_names,
        left_out_names=record.left_out_names,
        left_out_findings=record.parameters.left_out_findings,
        real_lookalike_names=record.real_lookalike_names,
        ordinary_names=record.ordinary_names,
        replay_rows=record.replay_rows,
        boosting_rounds=record.parameters.boosting_rounds,
        fold_count=record.parameters.fold_count,
        out_of_fold=LiveModelComparison.model_validate_json(record.out_of_fold.model_dump_json()),
        holdout=(
            None
            if record.holdout is None
            else LiveModelComparison.model_validate_json(record.holdout.model_dump_json())
        ),
    )


def _read_test_split_insights(model_folder: Path, metadata: RiskModelMetadata) -> TestSplitInsights | None:
    insights_path = model_folder / INSIGHTS_FILE_NAME
    if not insights_path.is_file():
        logger.info("%s has no %s yet; model-insights.json is left out", model_folder, INSIGHTS_FILE_NAME)
        return None
    try:
        insights = RiskModelInsights.model_validate_json(insights_path.read_text(encoding="utf-8"))
        test_split = TestSplitInsights.model_validate_json(insights.site.model_dump_json())
    except (OSError, ValidationError) as error:
        logger.warning(
            "can't read %s (%s); model-insights.json is left out", insights_path, type(error).__name__
        )
        return None
    stale_reason = _find_stale_reason(insights, metadata)
    if stale_reason is not None:
        logger.warning("%s %s; model-insights.json is left out", insights_path, stale_reason)
        return None
    return test_split


def _find_stale_reason(insights: RiskModelInsights, metadata: RiskModelMetadata) -> str | None:
    if insights.model_version != metadata.model_version:
        return f"describes {insights.model_version}, not {metadata.model_version}"
    if insights.described_at < metadata.trained_at:
        return "was written before the model was last trained"
    if insights.input_files != metadata.input_files:
        return "describes other training files"
    site_thresholds = (insights.site.high_threshold, insights.site.medium_threshold)
    if site_thresholds != (metadata.thresholds.high, metadata.thresholds.medium):
        return "has other cut-offs than the model"
    return None


def build_risk_model_trainer(settings: Settings, *, seed: int) -> RiskModelTrainer:
    """Trains the risk model with the same features the scoring job computes."""
    brands = TomlBrandCatalog.load(settings.brand_catalog_path).find_all()
    public_suffix_list = PublicSuffixList.load_packaged()
    risk_features = RiskFeatures(brands, public_suffix_list, ConfusableSkeleton.load_packaged())
    return RiskModelTrainer(
        brands, risk_features, public_suffix_list, SystemClock(), RiskModelTrainingSettings(seed=seed)
    )


def build_risk_model_fine_tuner(settings: Settings) -> RiskModelFineTuner:
    """Fine-tunes a trained risk model with the same features the scoring job computes."""
    brands = TomlBrandCatalog.load(settings.brand_catalog_path).find_all()
    public_suffix_list = PublicSuffixList.load_packaged()
    risk_features = RiskFeatures(brands, public_suffix_list, ConfusableSkeleton.load_packaged())
    return RiskModelFineTuner(
        brands,
        risk_features,
        public_suffix_list,
        SystemClock(),
        lookalike_detector=build_lookalike_detector(settings),
    )


def build_live_training_names(settings: Settings) -> LiveTrainingNames:
    """The review log, with the backfill's reviews held out, and the watcher's sampled certificate names."""
    stores = build_record_stores(settings, SystemClock())
    return LiveTrainingNames.hold_out_backfill(
        TomlCandidateReviewLog.load(settings.candidate_review_log_path).find_all(),
        stores.candidates.find_all(),
        [sample.domain_name for sample in stores.certificate_name_samples.find_all()],
    )


def build_risk_model_describer(settings: Settings) -> RiskModelDescriber:
    """Describes a trained model on its test split, writing every name defanged as the site does."""
    brands = TomlBrandCatalog.load(settings.brand_catalog_path).find_all()
    public_suffix_list = PublicSuffixList.load_packaged()
    risk_features = RiskFeatures(brands, public_suffix_list, ConfusableSkeleton.load_packaged())
    return RiskModelDescriber(
        brands, risk_features, public_suffix_list, SystemClock(), display_name=defang_domain_name
    )


def build_site_publisher(
    settings: Settings, capture_queue: FolderCaptureQueue, risk_model_choice: RiskModelChoice
) -> JsonSitePublisher:
    """Writes the site's files into the folder the site container serves."""
    return JsonSitePublisher(
        site_data_folder=settings.site_data_folder,
        thresholds=risk_model_choice.thresholds,
        model_file=risk_model_choice.model_file,
        graph_layout=ForceGraphLayout(),
        read_screenshot_png=capture_queue.read_screenshot,
        pipeline_version=importlib.metadata.version(PACKAGE_NAME),
        candidate_assessor=build_candidate_assessor(),
        registrable_name_finder=PublicSuffixList.load_packaged(),
        score_combiner=build_score_combiner(),
        risk_model=risk_model_choice.risk_model,
        name_variant_maker=risk_model_choice.name_variant_maker,
        test_split_insights=risk_model_choice.test_split_insights,
        reviews_file_builder=_build_reviews_file_builder(settings, risk_model_choice),
    )


def _build_reviews_file_builder(
    settings: Settings, risk_model_choice: RiskModelChoice
) -> ReviewsFileBuilder | None:
    try:
        review_log = TomlCandidateReviewLog.load(settings.candidate_review_log_path)
    except ConfigurationError as error:
        logger.warning("reviews.json is left out: %s", error)
        return None
    return ReviewsFileBuilder(
        review_log=review_log,
        registrable_domain_name_finder=PublicSuffixList.load_packaged(),
        fine_tuning=risk_model_choice.reviews_fine_tuning,
    )


def build_review_report(settings: Settings) -> ReviewReport:
    """Sets the candidate review log beside the published ``candidates.json``."""
    reviews = TomlCandidateReviewLog.load(settings.candidate_review_log_path).find_all()
    candidates_path = settings.site_data_folder / CANDIDATES_FILE_NAME
    try:
        candidates_file = CandidatesFile.model_validate_json(candidates_path.read_text(encoding="utf-8"))
    except (OSError, ValidationError) as error:
        raise ConfigurationError(f"cannot read the published candidates in {candidates_path}") from error
    return ReviewReportBuilder(PublicSuffixList.load_packaged()).build(reviews, candidates_file)


def build_candidate_assessor() -> RuleBasedCandidateAssessor:
    """The assessment rules, reading names with the packaged Public Suffix List."""
    return RuleBasedCandidateAssessor(PublicSuffixList.load_packaged(), ConfusableSkeleton.load_packaged())


def build_score_combiner() -> RuleBasedScoreCombiner:
    """The combined score's rules, reading names with the packaged Public Suffix List."""
    return RuleBasedScoreCombiner(PublicSuffixList.load_packaged())


def build_demo_candidate_assessor() -> RuleBasedCandidateAssessor:
    """The same rules for the demo dataset, whose names use only the reserved suffixes the demo lists."""
    return RuleBasedCandidateAssessor(
        PublicSuffixList.parse(DEMO_PUBLIC_SUFFIX_LIST_TEXT), ConfusableSkeleton.load_packaged()
    )


def build_demo_score_combiner() -> RuleBasedScoreCombiner:
    """The same score rules for the demo dataset's reserved suffixes."""
    return RuleBasedScoreCombiner(build_demo_registrable_name_finder())


def build_demo_registrable_name_finder() -> PublicSuffixList:
    """Splits the demo dataset's names at the reserved suffixes the demo lists."""
    return PublicSuffixList.parse(DEMO_PUBLIC_SUFFIX_LIST_TEXT)


def build_brand_reference_file(settings: Settings) -> BrandReferenceReport:
    """Build ``brand-references.json`` in the CLIP model folder from the hand-picked list."""
    clock = SystemClock()
    brands = TomlBrandCatalog.load(settings.brand_catalog_path).find_all()
    reference_list = BrandReferenceList.load(settings.brand_reference_list_path, brands)
    download = UrlscanScreenshotDownload(
        build_http_client(settings, clock),
        RequestPacer(clock, time.sleep, min_interval_seconds=REFERENCE_DOWNLOAD_INTERVAL_SECONDS),
    )
    references: list[ReferenceScreenshot] = []
    for reference in reference_list.references:
        try:
            png_bytes = download.fetch_screenshot(reference.urlscan_scan_id)
        except SourceUnavailableError as error:
            logger.warning("left out reference %s: %s", reference.source, error)
            continue
        references.append(
            ReferenceScreenshot(brand_id=reference.brand_id, source=reference.source, png_bytes=png_bytes)
        )
    capture_queue = build_capture_queue(settings, clock)
    unbranded: list[UnbrandedScreenshot] = []
    for capture_id in reference_list.unbranded_capture_ids:
        screenshot = capture_queue.read_screenshot(capture_id)
        if screenshot is None:
            logger.warning("left out unbranded capture %s: no usable screenshot", capture_id)
            continue
        unbranded.append(
            UnbrandedScreenshot(source=f"{CAPTURE_SOURCE_PREFIX}{capture_id}", png_bytes=screenshot)
        )
    default_pages: list[DefaultPageScreenshot] = []
    for default_page in reference_list.default_pages:
        screenshot = capture_queue.read_screenshot(default_page.capture_id)
        if screenshot is None:
            logger.warning("left out default page %s: no usable screenshot", default_page.source)
            continue
        default_pages.append(
            DefaultPageScreenshot(
                source=default_page.source, default_page=default_page.default_page, png_bytes=screenshot
            )
        )
    builder = ClipBrandReferenceBuilder(ClipScreenshotEmbedder(settings.clip_model_folder), clock)
    reference_file = builder.build(references, unbranded, default_pages, reference_list.thresholds)
    reference_file.write(settings.clip_model_folder)
    return builder.check(reference_file)


def build_scheduled_jobs(jobs: PipelineJobs) -> list[ScheduledJob]:
    """The jobs in pipeline order, each with how often it runs and how soon a failure is retried."""
    return [
        ScheduledJob(
            job=jobs.collect_feeds, interval_seconds=FEEDS_INTERVAL_SECONDS, retry_seconds=RETRY_SECONDS
        ),
        ScheduledJob(
            job=jobs.collect_regulator_warnings,
            interval_seconds=REGULATOR_WARNINGS_INTERVAL_SECONDS,
            retry_seconds=HOUR_SECONDS,
        ),
        ScheduledJob(
            job=jobs.find_lookalikes,
            interval_seconds=LOOKALIKES_INTERVAL_SECONDS,
            retry_seconds=RETRY_SECONDS,
        ),
        ScheduledJob(
            job=jobs.enrich_candidates,
            interval_seconds=ENRICHMENT_INTERVAL_SECONDS,
            retry_seconds=RETRY_SECONDS,
        ),
        ScheduledJob(
            job=jobs.collect_captures,
            interval_seconds=CAPTURES_INTERVAL_SECONDS,
            retry_seconds=RETRY_SECONDS,
        ),
        ScheduledJob(
            job=jobs.match_screenshots,
            interval_seconds=CAPTURES_INTERVAL_SECONDS,
            retry_seconds=RETRY_SECONDS,
        ),
        ScheduledJob(
            job=jobs.score_candidates,
            interval_seconds=SCORING_INTERVAL_SECONDS,
            retry_seconds=RETRY_SECONDS,
        ),
        ScheduledJob(
            job=jobs.queue_captures,
            interval_seconds=CAPTURES_INTERVAL_SECONDS,
            retry_seconds=RETRY_SECONDS,
        ),
        ScheduledJob(
            job=jobs.publish_site_data,
            interval_seconds=PUBLISHING_INTERVAL_SECONDS,
            retry_seconds=RETRY_SECONDS,
        ),
        ScheduledJob(
            job=jobs.compact_storage, interval_seconds=COMPACTION_INTERVAL_SECONDS, retry_seconds=HOUR_SECONDS
        ),
    ]


def build_schedule(settings: Settings, *, sleep: Callable[[float], None] = time.sleep) -> RunScheduleJob:
    """The pipeline's main loop with every scheduled job; ``sleep`` waits between passes."""
    clock = SystemClock()
    stores = build_record_stores(settings, clock)
    jobs = build_pipeline_jobs(settings, clock, stores)
    return RunScheduleJob(
        scheduled_jobs=build_scheduled_jobs(jobs), job_run_store=stores.job_runs, clock=clock, sleep=sleep
    )


def build_certificate_watcher(settings: Settings) -> WatchCertificatesJob:
    """The certificate stream watcher, reading the certstream server that shares the VPN namespace."""
    clock = SystemClock()
    stores = build_record_stores(settings, clock)
    return WatchCertificatesJob(
        stream=CertstreamClient(clock=clock, stream_url=settings.certstream_url),
        detector=build_lookalike_detector(settings),
        registrable_name_finder=PublicSuffixList.load_packaged(),
        stores=CertificateWatchStores(
            certificates=stores.certificates,
            sightings=stores.sightings,
            candidates=stores.candidates,
            stream_minutes=stores.certificate_stream_minutes,
            source_fetches=stores.source_fetches,
            certificate_name_samples=stores.certificate_name_samples,
        ),
        live_activity_publisher=JsonLiveActivityPublisher(
            live_activity_folder=settings.live_activity_folder,
            brands=TomlBrandCatalog.load(settings.brand_catalog_path).find_all(),
        ),
        risk_model=build_risk_model_choice(settings, clock).risk_model,
        clock=clock,
    )


BACKFILL_LOG_NAME_BY_URL: Final = {
    "https://storage.googleapis.com/plumbersarms2026h2.prod.certificate.transparency.goog/": (
        "Google PlumbersArms2026h2"
    ),
    "https://storage.googleapis.com/plumbersarms2027h1.prod.certificate.transparency.goog/": (
        "Google PlumbersArms2027h1"
    ),
    "https://storage.googleapis.com/plumbersarms2027h2.prod.certificate.transparency.goog/": (
        "Google PlumbersArms2027h2"
    ),
}


def build_certificate_backfill(settings: Settings, plan: CertificateBackfillPlan) -> BackfillCertificatesJob:
    """The backfill: a sample of past tiles from the logs the certificate stream reads, into the stores."""
    clock = SystemClock()
    stores = build_record_stores(settings, clock)
    http_client = build_http_client(settings, clock)
    return BackfillCertificatesJob(
        logs=[
            StaticCtCertificateLog(log_url=Url.parse(log_url), log_name=log_name, http_client=http_client)
            for log_url, log_name in BACKFILL_LOG_NAME_BY_URL.items()
        ],
        plan=plan,
        detector=build_lookalike_detector(settings),
        registrable_name_finder=PublicSuffixList.load_packaged(),
        stores=CertificateBackfillStores(
            certificates=stores.certificates,
            sightings=stores.sightings,
            candidates=stores.candidates,
            certificate_name_samples=stores.certificate_name_samples,
            source_fetches=stores.source_fetches,
        ),
        clock=clock,
    )


def build_public_site_files(
    settings: Settings, *, secret_values: Sequence[str] = ()
) -> FolderPublicSiteFiles:
    """The public copy of the LAN site's files, scanned for the LAN's addresses and ``secret_values``."""
    return FolderPublicSiteFiles(
        site_data_folder=settings.site_data_folder,
        live_activity_folder=settings.live_activity_folder,
        redactor=PublicSiteRedactor(),
        scanner=PrivateDetailScanner(
            private_addresses=[address.ip for address in settings.parse_forbidden_addresses()],
            secret_values=secret_values,
        ),
        screenshot_policy=settings.public_screenshots,
        screenshot_encoder=WebpScreenshotEncoder(),
    )


def build_upload_public_site_job(
    settings: Settings, *, files: FolderPublicSiteFiles, bucket: PublicBucket
) -> UploadPublicSiteJob:
    """The upload of each publish into ``bucket``, pruning the oldest screenshots to stay within its limit."""
    limit = PublicBucketLimit(
        max_bytes=settings.max_public_bucket_bytes,
        max_screenshot_count=settings.max_public_screenshot_count,
    )
    return UploadPublicSiteJob(files=files, bucket=bucket, limit=limit)


def build_public_copy_uploads(
    settings: Settings, bucket: PublicBucket
) -> tuple[UploadPublicSiteJob, LiveActivityUpload]:
    """The public copy's two uploads into ``bucket``, run once and unrecorded (a dry run into a folder)."""
    files = build_public_site_files(settings)
    return (
        build_upload_public_site_job(settings, files=files, bucket=bucket),
        LiveActivityUpload(files=files, bucket=bucket),
    )


def build_r2_public_bucket(settings: Settings, clock: Clock) -> tuple[R2PublicBucket, R2Credentials]:
    """The public bucket on R2, with the API token read from the settings' credentials file."""
    credentials = R2Credentials.read(settings.r2_credentials_file)
    bucket = R2PublicBucket(credentials=credentials, clock=clock, user_agent=DEFAULT_USER_AGENT)
    return bucket, credentials


def build_public_site_upload_loop(
    settings: Settings, *, bucket: PublicBucket, secret_values: Sequence[str], sleep: Callable[[float], None]
) -> PublicSiteUploadLoop:
    """The loop that keeps ``bucket`` level with the site data, recording its uploads for the health page."""
    clock = SystemClock()
    files = build_public_site_files(settings, secret_values=secret_values)
    return PublicSiteUploadLoop(
        files=files,
        upload_job=build_upload_public_site_job(settings, files=files, bucket=bucket),
        live_activity_upload=LiveActivityUpload(files=files, bucket=bucket),
        job_run_store=ParquetRecordStore(JobRunCodec(), data_folder=settings.parquet_folder, clock=clock),
        clock=clock,
        sleep=sleep,
        tick_seconds=settings.public_upload_tick_seconds,
    )


def build_network_probe(settings: Settings) -> SystemNetworkProbe:
    """The view of this process's network namespace."""
    return SystemNetworkProbe(interfaces_folder=settings.interfaces_folder)


def build_vpn_preflight(settings: Settings) -> VpnPreflight:
    """The in-namespace VPN preflight, wired to the real network and the sidecar's control folder."""
    return VpnPreflight(
        probe=build_network_probe(settings),
        tunnel_control=FolderTunnelControl(settings.vpn_control_folder),
        clock=SystemClock(),
        settings=VpnPreflightSettings(
            tunnel_interface_name=settings.tunnel_interface_name,
            forbidden_addresses=settings.parse_forbidden_addresses(),
        ),
    )


def build_vpn_report_store(settings: Settings) -> JsonPreflightReportFile:
    """Where the in-namespace VPN preflight keeps its latest report."""
    return JsonPreflightReportFile(settings.preflight_folder / VPN_REPORT_FILE_NAME)


def build_host_report_store(settings: Settings) -> JsonPreflightReportFile:
    """Where the host-side deploy checks keep theirs (deploy/jetson/scripts/check_deployment.py writes it)."""
    return JsonPreflightReportFile(settings.preflight_folder / HOST_REPORT_FILE_NAME)
