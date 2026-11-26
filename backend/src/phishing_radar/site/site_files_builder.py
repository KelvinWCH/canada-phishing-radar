from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from phishing_radar.assessments.interfaces.candidate_assessor import CandidateAssessor
from phishing_radar.campaigns.interfaces.graph_layout import GraphLayout
from phishing_radar.evidence.models.evidence import CaptureId
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.scoring.interfaces.name_variant_maker import NameVariantMaker
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.interfaces.score_combiner import ScoreCombiner
from phishing_radar.scoring.models.risk_score import RiskThresholds
from phishing_radar.site import contract
from phishing_radar.site.brands_file_builder import BrandsFileBuilder
from phishing_radar.site.campaigns_file_builder import CampaignsFileBuilder
from phishing_radar.site.candidate_details_file_builder import CandidateDetailsFileBuilder
from phishing_radar.site.candidate_details_files import split_candidate_details
from phishing_radar.site.candidate_timeline_builder import CandidateTimelineBuilder
from phishing_radar.site.candidates_file_builder import CandidatesFileBuilder
from phishing_radar.site.certificate_stream_statistics import CertificateStreamStatistics
from phishing_radar.site.combined_score_file_builder import CombinedScoreFileBuilder
from phishing_radar.site.graph_file_builder import GraphFileBuilder
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.site.model_insights_file_builder import ModelInsightsFileBuilder
from phishing_radar.site.newest_certificate_finder import NewestCertificateFinder
from phishing_radar.site.overview_file_builder import OverviewFileBuilder
from phishing_radar.site.page_destination_finder import PageDestinationFinder
from phishing_radar.site.pipeline_health_file_builder import PipelineHealthFileBuilder
from phishing_radar.site.published_campaign import (
    PublishedCampaign,
    build_campaign_id_by_candidate_id,
    select_published_campaigns,
)
from phishing_radar.site.published_candidate import PublishedCandidate, PublishedCandidateSelector
from phishing_radar.site.publishing_window import PublishingWindow
from phishing_radar.site.regulator_warning_links import RegulatorWarningLinks
from phishing_radar.site.regulator_warnings_file_builder import RegulatorWarningsFileBuilder
from phishing_radar.site.reported_url_index import ReportedUrlIndex
from phishing_radar.site.reviews_file_builder import ReviewsFileBuilder
from phishing_radar.site.screenshot_collector import (
    ScreenshotCollector,
    ScreenshotReader,
    ScreenshotWriter,
    screenshot_file_name,
)
from phishing_radar.site.site_file_writer import (
    COMBINED_SCORE_FILE_NAME,
    LIVE_ACTIVITY_FILE_NAME,
    MANIFEST_FILE_NAME,
    MODEL_FILE_NAME,
    MODEL_INSIGHTS_FILE_NAME,
    REVIEWS_FILE_NAME,
)
from phishing_radar.site.site_manifest_builder import SiteManifestBuilder
from phishing_radar.site.visual_check_record_builder import VisualCheckRecordBuilder

OVERVIEW_FILE_NAME: Final = "overview.json"
CANDIDATES_FILE_NAME: Final = "candidates.json"
CAMPAIGNS_FILE_NAME: Final = "campaigns.json"
GRAPH_FILE_NAME: Final = "graph.json"
BRANDS_FILE_NAME: Final = "brands.json"
REGULATOR_WARNINGS_FILE_NAME: Final = "regulator-warnings.json"
PIPELINE_HEALTH_FILE_NAME: Final = "pipeline-health.json"
NO_MODEL_VERSION: Final = "none"


@dataclass(frozen=True, slots=True, kw_only=True)
class SiteFiles:
    """Every contract file by name, manifest included, and the file names of the screenshots they show."""

    model_by_file_name: dict[str, contract.ContractModel]
    screenshot_file_names: frozenset[str]


class SiteFilesBuilder:
    """Builds every contract file from a snapshot, each one validated by its contract model."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        thresholds: RiskThresholds,
        model_file: contract.ModelFile | None,
        graph_layout: GraphLayout,
        read_screenshot_png: ScreenshotReader,
        pipeline_version: str,
        candidate_assessor: CandidateAssessor,
        registrable_name_finder: RegistrableDomainNameFinder,
        score_combiner: ScoreCombiner | None = None,
        risk_model: RiskModel | None = None,
        name_variant_maker: NameVariantMaker | None = None,
        test_split_insights: contract.TestSplitInsights | None = None,
        reviews_file_builder: ReviewsFileBuilder | None = None,
    ) -> None:
        self._thresholds = thresholds
        self._published_thresholds = thresholds if score_combiner is None else score_combiner.thresholds
        self._reviews_file_builder = reviews_file_builder
        self._test_split_insights = test_split_insights
        self._risk_model = risk_model
        self._name_variant_maker = name_variant_maker
        self._score_combiner = score_combiner
        self._destination_finder = PageDestinationFinder(registrable_name_finder)
        self._candidate_selector = PublishedCandidateSelector(
            thresholds, candidate_assessor, score_combiner, registrable_name_finder
        )
        self._model_file = model_file
        self._graph_layout = graph_layout
        self._screenshot_collector = ScreenshotCollector(read_screenshot_png)
        self._manifest_builder = SiteManifestBuilder(pipeline_version)

    def build(
        self,
        snapshot: SiteSnapshot,
        *,
        published_screenshot_file_names: frozenset[str],
        write_screenshot_png: ScreenshotWriter,
    ) -> SiteFiles:
        candidates = self._candidate_selector.select(snapshot)
        campaigns = select_published_campaigns(snapshot.campaigns, candidates, self._published_thresholds)
        published_capture_ids = self._screenshot_collector.collect(
            candidates,
            published_file_names=published_screenshot_file_names,
            write_screenshot_png=write_screenshot_png,
        )
        model_by_file_name = self._data_files(snapshot, candidates, campaigns, published_capture_ids)
        data_file_names = [*model_by_file_name, LIVE_ACTIVITY_FILE_NAME]
        model_by_file_name[MANIFEST_FILE_NAME] = self._manifest_builder.build(
            generated_at=snapshot.generated_at,
            model_version=self._model_version(snapshot),
            file_names=data_file_names,
            source_fetches=snapshot.source_fetches,
        )
        return SiteFiles(
            model_by_file_name=model_by_file_name,
            screenshot_file_names=frozenset(
                screenshot_file_name(capture_id) for capture_id in published_capture_ids
            ),
        )

    def _data_files(
        self,
        snapshot: SiteSnapshot,
        candidates: Sequence[PublishedCandidate],
        campaigns: Sequence[PublishedCampaign],
        published_capture_ids: frozenset[CaptureId],
    ) -> dict[str, contract.ContractModel]:
        generated_at = snapshot.generated_at
        window = PublishingWindow(generated_at)
        reported_urls = ReportedUrlIndex(snapshot.reported_urls)
        stream = CertificateStreamStatistics(
            stream_minutes=snapshot.stream_minutes,
            certificates=snapshot.certificates,
            generated_at=generated_at,
        )
        warning_links = RegulatorWarningLinks(
            snapshot.regulator_warnings, (published.candidate for published in candidates)
        )
        overview_builder = OverviewFileBuilder(
            window=window, brands=snapshot.brands, reported_urls=reported_urls, stream=stream
        )
        candidates_builder = CandidatesFileBuilder(
            snapshot=snapshot,
            reported_urls=reported_urls,
            campaign_id_by_candidate_id=build_campaign_id_by_candidate_id(campaigns),
            warning_links=warning_links,
            published_capture_ids=published_capture_ids,
            destination_finder=self._destination_finder,
        )
        details_builder = CandidateDetailsFileBuilder(
            generated_at=generated_at,
            brands=snapshot.brands,
            thresholds=self._thresholds,
            stored_score_by_candidate_id=snapshot.risk_score_by_candidate_id,
            risk_model=self._risk_model,
            name_variant_maker=self._name_variant_maker,
            timeline_builder=CandidateTimelineBuilder(
                snapshot=snapshot,
                warning_links=warning_links,
                certificates=NewestCertificateFinder(snapshot.certificates),
            ),
            visual_check_builder=VisualCheckRecordBuilder(
                check_by_capture_id=snapshot.visual_brand_check_by_capture_id,
                brand_references=snapshot.brand_references,
            ),
        )
        outcome_by_candidate_id = {
            published.candidate_id: published.assessment.outcome for published in candidates
        }
        graph_builder = GraphFileBuilder(graph_layout=self._graph_layout, generated_at=generated_at)
        model_by_file_name: dict[str, contract.ContractModel] = {
            OVERVIEW_FILE_NAME: overview_builder.build(candidates, len(campaigns), outcome_by_candidate_id),
            CANDIDATES_FILE_NAME: candidates_builder.build(candidates),
            **split_candidate_details(details_builder.build(candidates)),
            CAMPAIGNS_FILE_NAME: CampaignsFileBuilder(generated_at).build(campaigns),
            GRAPH_FILE_NAME: graph_builder.build(campaigns),
            BRANDS_FILE_NAME: BrandsFileBuilder(window).build(snapshot.brands, candidates),
            REGULATOR_WARNINGS_FILE_NAME: RegulatorWarningsFileBuilder(generated_at).build(warning_links),
        }
        if self._model_file is not None:
            model_by_file_name[MODEL_FILE_NAME] = self._model_file
        model_insights_file = self._model_insights_file(snapshot, candidates)
        if model_insights_file is not None:
            model_by_file_name[MODEL_INSIGHTS_FILE_NAME] = model_insights_file
        if self._score_combiner is not None:
            combined_score_builder = CombinedScoreFileBuilder(generated_at, self._score_combiner)
            model_by_file_name[COMBINED_SCORE_FILE_NAME] = combined_score_builder.build(
                published.combined_score for published in candidates if published.combined_score is not None
            )
        if self._reviews_file_builder is not None:
            reviews_file = self._reviews_file_builder.build(candidates, window, self._model_version(snapshot))
            if reviews_file is not None:
                model_by_file_name[REVIEWS_FILE_NAME] = reviews_file
        model_by_file_name[PIPELINE_HEALTH_FILE_NAME] = PipelineHealthFileBuilder(stream).build(snapshot)
        return model_by_file_name

    def _model_insights_file(
        self, snapshot: SiteSnapshot, candidates: Sequence[PublishedCandidate]
    ) -> contract.ModelInsightsFile | None:
        if self._test_split_insights is None or self._risk_model is None or self._name_variant_maker is None:
            return None
        return ModelInsightsFileBuilder(
            generated_at=snapshot.generated_at,
            test_split=self._test_split_insights,
            thresholds=self._thresholds,
            stored_score_by_candidate_id=snapshot.risk_score_by_candidate_id,
            risk_model=self._risk_model,
            name_variant_maker=self._name_variant_maker,
            brands=snapshot.brands,
        ).build(candidates)

    def _model_version(self, snapshot: SiteSnapshot) -> str:
        if self._model_file is not None:
            return self._model_file.model_version
        newest_score = max(
            snapshot.risk_score_by_candidate_id.values(),
            key=lambda risk_score: (risk_score.scored_at, risk_score.model_version),
            default=None,
        )
        return NO_MODEL_VERSION if newest_score is None else newest_score.model_version
