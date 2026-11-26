from collections.abc import Callable
from pathlib import Path
from typing import override

from phishing_radar.assessments.interfaces.candidate_assessor import CandidateAssessor
from phishing_radar.campaigns.interfaces.graph_layout import GraphLayout
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.evidence.models.evidence import CaptureId
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.scoring.interfaces.name_variant_maker import NameVariantMaker
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.interfaces.score_combiner import ScoreCombiner
from phishing_radar.scoring.models.risk_score import RiskThresholds
from phishing_radar.site import contract
from phishing_radar.site.interfaces.site_publisher import SitePublisher, SiteSnapshot
from phishing_radar.site.reviews_file_builder import ReviewsFileBuilder
from phishing_radar.site.site_file_writer import SCREENSHOT_FOLDER_NAME, SiteFileWriter
from phishing_radar.site.site_files_builder import SiteFilesBuilder


class JsonSitePublisher(SitePublisher):
    """Turns a snapshot into every contract file and writes them atomically, manifest last."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        site_data_folder: Path,
        thresholds: RiskThresholds,
        model_file: contract.ModelFile | None,
        graph_layout: GraphLayout,
        read_screenshot_png: Callable[[CaptureId], bytes | None],
        pipeline_version: str,
        candidate_assessor: CandidateAssessor,
        registrable_name_finder: RegistrableDomainNameFinder,
        score_combiner: ScoreCombiner | None = None,
        risk_model: RiskModel | None = None,
        name_variant_maker: NameVariantMaker | None = None,
        test_split_insights: contract.TestSplitInsights | None = None,
        reviews_file_builder: ReviewsFileBuilder | None = None,
    ) -> None:
        if not pipeline_version.strip():
            raise ConfigurationError("the site publisher needs a pipeline version")
        self._files_builder = SiteFilesBuilder(
            thresholds=thresholds,
            model_file=model_file,
            graph_layout=graph_layout,
            read_screenshot_png=read_screenshot_png,
            pipeline_version=pipeline_version,
            candidate_assessor=candidate_assessor,
            registrable_name_finder=registrable_name_finder,
            score_combiner=score_combiner,
            risk_model=risk_model,
            name_variant_maker=name_variant_maker,
            test_split_insights=test_split_insights,
            reviews_file_builder=reviews_file_builder,
        )
        self._writer = SiteFileWriter(site_data_folder)

    @override
    def publish(self, snapshot: SiteSnapshot) -> list[str]:
        published_screenshot_file_names = self._writer.find_screenshot_file_names()
        site_files = self._files_builder.build(
            snapshot,
            published_screenshot_file_names=published_screenshot_file_names,
            write_screenshot_png=self._writer.write_screenshot,
        )
        written = self._writer.write(site_files.model_by_file_name, {})
        self._writer.remove_screenshots_except(site_files.screenshot_file_names)
        new_screenshot_file_names = site_files.screenshot_file_names - published_screenshot_file_names
        return [*(f"{SCREENSHOT_FOLDER_NAME}/{name}" for name in sorted(new_screenshot_file_names)), *written]
