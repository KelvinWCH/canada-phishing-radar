import ipaddress
from datetime import timedelta
from typing import override

import pytest

from phishing_radar.brand_matching.models.visual_brand_check import VisualBrandCheck
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.common.models.job_run import JobRun, SourceFetch
from phishing_radar.device.models.device_memory import DeviceMemory
from phishing_radar.evidence.jobs.evidence_assembler import EvidenceAssembler
from phishing_radar.evidence.models.evidence import (
    CaptureId,
    HostingRecord,
    PageCodeRecord,
    PageRecord,
    PageVisitRecord,
    RegistrationRecord,
)
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning
from phishing_radar.scoring.jobs.latest_risk_scores import find_risk_score_histories
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore
from phishing_radar.site.interfaces.site_publisher import SitePublisher, SiteSnapshot
from phishing_radar.site.jobs.publish_site_data_job import PublishSiteDataJob
from phishing_radar.site.jobs.site_snapshot_gatherer import (
    SITE_WINDOW_DAYS,
    HealthReaders,
    SiteRecordStores,
    SiteSnapshotGatherer,
)
from phishing_radar.vpn.jobs.tunnel_rate_meter import TunnelRateMeter
from tests.examples.candidate_examples import make_candidate
from tests.fakes.fake_campaign_builder import FakeCampaignBuilder
from tests.fakes.fake_capture_queue import FakeCaptureQueue
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_memory_meter import FakeMemoryMeter
from tests.fakes.fake_meters import FakeStorageMeter, FakeTunnelMeter
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder
from tests.fakes.in_memory_candidate_store import InMemoryCandidateStore
from tests.fakes.in_memory_preflight_report_store import InMemoryPreflightReportStore
from tests.fakes.in_memory_record_store import InMemoryRecordStore
from tests.fakes.time_of_regulator_warning import time_of_regulator_warning
from tests.fakes.visual_closeness_examples import OWN_PAGE_REFERENCE, closeness_at


class _RecordingPublisher(SitePublisher):
    def __init__(self) -> None:
        self.snapshots: list[SiteSnapshot] = []

    @override
    def publish(self, snapshot: SiteSnapshot) -> list[str]:
        self.snapshots.append(snapshot)
        return ["overview.json", "manifest.json"]


class _Setup:
    def __init__(self) -> None:
        self.clock = FakeClock()
        self.stores = SiteRecordStores(
            candidates=InMemoryCandidateStore(),
            sightings=InMemoryRecordStore[Sighting](lambda record: record.seen_at),
            reported_urls=InMemoryRecordStore[ReportedUrl](lambda record: record.seen_at),
            certificates=InMemoryRecordStore[Certificate](lambda record: record.seen_at),
            registrations=InMemoryRecordStore[RegistrationRecord](lambda record: record.checked_at),
            hostings=InMemoryRecordStore[HostingRecord](lambda record: record.checked_at),
            pages=InMemoryRecordStore[PageRecord](lambda record: record.captured_at),
            page_codes=InMemoryRecordStore[PageCodeRecord](lambda record: record.captured_at),
            page_visits=InMemoryRecordStore[PageVisitRecord](lambda record: record.captured_at),
            risk_scores=InMemoryRecordStore[RiskScore](lambda record: record.scored_at),
            regulator_warnings=InMemoryRecordStore[RegulatorWarning](time_of_regulator_warning),
            job_runs=InMemoryRecordStore[JobRun](lambda record: record.started_at),
            source_fetches=InMemoryRecordStore[SourceFetch](lambda record: record.fetched_at),
            stream_minutes=InMemoryRecordStore[CertificateStreamMinute](lambda record: record.minute_start),
            visual_brand_checks=InMemoryRecordStore[VisualBrandCheck](lambda record: record.checked_at),
        )
        self.campaign_builder = FakeCampaignBuilder()
        self.capture_queue = FakeCaptureQueue(finished_count=3)
        self.gatherer = SiteSnapshotGatherer(
            stores=self.stores,
            health=HealthReaders(
                vpn_reports=InMemoryPreflightReportStore(),
                sandbox_reports=InMemoryPreflightReportStore(),
                captures=self.capture_queue,
                tunnel_rate=TunnelRateMeter(FakeTunnelMeter([0, 37_500_000])),
                storage=FakeStorageMeter(data_bytes=1_000, free_bytes=9_000),
                memory=FakeMemoryMeter(DeviceMemory(total_bytes=8_000, available_bytes=3_000)),
                device_name="Example board",
            ),
            brands=(),
            evidence_assembler=EvidenceAssembler(FakeRegistrableDomainNameFinder()),
            campaign_builder=self.campaign_builder,
            clock=self.clock,
            brand_references=(OWN_PAGE_REFERENCE,),
        )

    def host(self, name: str, ip: str) -> None:
        candidate = make_candidate(name, last_seen_at=self.clock.now())
        self.stores.candidates.save([candidate])
        self.stores.hostings.save(
            [
                HostingRecord(
                    candidate_id=candidate.candidate_id,
                    ip=ipaddress.IPv4Address(ip),
                    asn=64500,
                    asn_name="Example Hosting",
                    country_code="CA",
                    checked_at=self.clock.now(),
                )
            ]
        )

    def score(self, name: str, value: float) -> None:
        candidate = make_candidate(name, last_seen_at=self.clock.now())
        self.stores.risk_scores.save(
            [
                RiskScore(
                    candidate_id=candidate.candidate_id,
                    value=value,
                    level=RiskLevel.MEDIUM,
                    reasons=(),
                    model_version="fake-model-v1",
                    scored_at=self.clock.now(),
                )
            ]
        )


def test_the_snapshot_holds_evidence_campaigns_and_each_candidates_latest_score() -> None:
    setup = _Setup()
    setup.host("examplebank-a.test", "192.0.2.10")
    setup.host("examplebank-b.test", "192.0.2.10")
    setup.score("examplebank-a.test", 0.5)
    setup.clock.advance(60)
    setup.score("examplebank-a.test", 0.7)

    snapshot = setup.gatherer.gather()

    assert len(snapshot.candidates) == 2
    assert all(evidence.hosting is not None for evidence in snapshot.evidence_by_candidate_id.values())
    assert len(snapshot.campaigns) == 1
    assert [risk_score.value for risk_score in snapshot.risk_score_by_candidate_id.values()] == [0.7]
    assert snapshot.generated_at == setup.clock.now()


def test_the_snapshot_holds_each_captures_newest_visual_check_and_the_brand_references() -> None:
    setup = _Setup()
    candidate = make_candidate("examplebank-a.test", last_seen_at=setup.clock.now())
    checks = [
        VisualBrandCheck(
            capture_id=CaptureId("00000000000000aa"),
            candidate_id=candidate.candidate_id,
            checked_at=setup.clock.now() - timedelta(hours=hours_ago),
            matcher_version="clip-b32-000000000001",
            closeness=closeness_at(similarity),
        )
        for hours_ago, similarity in ((2, 0.6), (1, 0.8))
    ]
    setup.stores.visual_brand_checks.save(checks)

    snapshot = setup.gatherer.gather()

    assert snapshot.visual_brand_check_by_capture_id == {CaptureId("00000000000000aa"): checks[1]}
    assert snapshot.brand_references == (OWN_PAGE_REFERENCE,)


def test_window_records_are_limited_to_the_last_thirty_days() -> None:
    setup = _Setup()
    now = setup.clock.now()
    old = make_candidate("examplebank-old.test", last_seen_at=now - timedelta(days=SITE_WINDOW_DAYS + 1))
    new = make_candidate("examplebank-new.test", last_seen_at=now)
    setup.stores.sightings.save(
        [
            Sighting(
                domain_name=old.domain_name,
                source=SightingSource.CERTIFICATE_STREAM,
                seen_at=old.last_seen_at,
            ),
            Sighting(
                domain_name=new.domain_name,
                source=SightingSource.CERTIFICATE_STREAM,
                seen_at=new.last_seen_at,
            ),
        ]
    )

    snapshot = setup.gatherer.gather()

    assert [sighting.domain_name for sighting in snapshot.sightings] == [new.domain_name]


def test_health_facts_come_from_the_meters_and_the_capture_queue() -> None:
    setup = _Setup()
    setup.gatherer.gather()
    setup.clock.advance(60)

    snapshot = setup.gatherer.gather()

    assert snapshot.stream_bandwidth_mbps == pytest.approx(5.0)
    assert (snapshot.data_bytes, snapshot.disk_free_bytes) == (1_000, 9_000)
    assert snapshot.device_memory == DeviceMemory(total_bytes=8_000, available_bytes=3_000)
    assert snapshot.device_name == "Example board"
    assert snapshot.sandbox_capture_count_24h == 3
    assert setup.capture_queue.counted_since[-1] == setup.clock.now() - timedelta(hours=24)
    assert snapshot.vpn_preflight is None


def test_the_publish_job_publishes_the_gathered_snapshot() -> None:
    setup = _Setup()
    setup.host("examplebank-a.test", "192.0.2.10")
    publisher = _RecordingPublisher()
    job = PublishSiteDataJob(gatherer=setup.gatherer, publisher=publisher)

    outcome = job.run(last_success_at=None)

    assert job.name == "publish-site-data"
    assert outcome.item_count == 2
    assert outcome.message == "1 candidates, 0 scored, 0 campaigns"
    assert len(publisher.snapshots) == 1


def _history_score(*, hours_ago: int, value: float) -> RiskScore:
    return RiskScore(
        candidate_id=make_candidate("examplebank-login.test", last_seen_at=FakeClock().now()).candidate_id,
        value=value,
        level=RiskLevel.MEDIUM,
        reasons=(),
        model_version="fake-model-v1",
        scored_at=FakeClock().now() - timedelta(hours=hours_ago),
    )


def test_find_risk_score_histories_keeps_every_score_oldest_first() -> None:
    older = _history_score(hours_ago=5, value=0.4)
    newer = _history_score(hours_ago=1, value=0.9)

    assert find_risk_score_histories([newer, older]) == {older.candidate_id: (older, newer)}
