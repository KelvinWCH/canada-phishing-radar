from datetime import datetime
from typing import Final, override

from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.models.job_run import JobOutcome
from phishing_radar.site.interfaces.site_publisher import SitePublisher
from phishing_radar.site.jobs.site_snapshot_gatherer import SiteSnapshotGatherer

PUBLISH_SITE_DATA_JOB_NAME: Final = "publish-site-data"


class PublishSiteDataJob(Job):
    """Gathers a snapshot and writes every site file from it; a failed publish leaves the old files."""

    def __init__(self, *, gatherer: SiteSnapshotGatherer, publisher: SitePublisher) -> None:
        self._gatherer = gatherer
        self._publisher = publisher

    @property
    @override
    def name(self) -> str:
        return PUBLISH_SITE_DATA_JOB_NAME

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        snapshot = self._gatherer.gather()
        written = self._publisher.publish(snapshot)
        return JobOutcome(
            item_count=len(written),
            message=(
                f"{len(snapshot.candidates)} candidates, {len(snapshot.risk_score_by_candidate_id)} scored, "
                f"{len(snapshot.campaigns)} campaigns"
            ),
        )
