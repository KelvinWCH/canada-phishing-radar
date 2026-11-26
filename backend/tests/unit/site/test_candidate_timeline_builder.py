from dataclasses import replace
from datetime import timedelta

from phishing_radar.candidates.models.candidate_timeline import TimelineEvent, TimelineEventKind
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.feeds.models.reported_url import ReportedUrl
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site.candidate_timeline_builder import CandidateTimelineBuilder
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.site.newest_certificate_finder import NewestCertificateFinder
from phishing_radar.site.published_candidate import PublishedCandidate, PublishedCandidateSelector
from phishing_radar.site.regulator_warning_links import RegulatorWarningLinks
from tests.examples.site_snapshot_examples import (
    COMBO_ID,
    COMBO_URL,
    FEED_ID,
    HOMOGLYPH_ID,
    NOW,
    SUBDOMAIN_ID,
    THRESHOLDS,
    TODAY,
    TYPO_ID,
    build_site_snapshot,
    make_risk_score,
)
from tests.fakes.fake_candidate_assessor import FakeCandidateAssessor


def _timelines(snapshot: SiteSnapshot) -> dict[str, list[TimelineEvent]]:
    candidates = PublishedCandidateSelector(THRESHOLDS, FakeCandidateAssessor()).select(snapshot)
    builder = CandidateTimelineBuilder(
        snapshot=snapshot,
        warning_links=RegulatorWarningLinks(
            snapshot.regulator_warnings, [published.candidate for published in candidates]
        ),
        certificates=NewestCertificateFinder(snapshot.certificates),
    )
    return {candidate.candidate_id: builder.build(candidate) for candidate in candidates}


def _kinds(events: list[TimelineEvent]) -> list[TimelineEventKind]:
    return [event.kind for event in events]


def _published(snapshot: SiteSnapshot, candidate_id: str) -> PublishedCandidate:
    return next(
        candidate
        for candidate in PublishedCandidateSelector(THRESHOLDS, FakeCandidateAssessor()).select(snapshot)
        if candidate.candidate_id == candidate_id
    )


def test_a_candidates_events_come_newest_first_from_its_records() -> None:
    events = _timelines(build_site_snapshot())[COMBO_ID]

    assert _kinds(events) == [
        TimelineEventKind.PAGE_SCANNED,
        TimelineEventKind.SEEN_BY_ANOTHER_SOURCE,
        TimelineEventKind.FIRST_SEEN,
        TimelineEventKind.CERTIFICATE_ISSUED,
        TimelineEventKind.NAMED_IN_REGULATOR_WARNING,
        TimelineEventKind.REGISTERED,
    ]
    first_seen = events[2]
    assert first_seen.source is SightingSource.CERTIFICATE_STREAM
    assert first_seen.occurred_at == NOW - timedelta(hours=2)
    assert events[1].source is SightingSource.PHISHUNT
    assert events[-1].occurred_at is None
    assert events[-1].occurred_on == TODAY - timedelta(days=2)


def test_a_page_from_our_sandbox_is_a_capture_and_one_from_urlscan_a_scan() -> None:
    timelines = _timelines(build_site_snapshot())

    assert TimelineEventKind.PAGE_CAPTURED in _kinds(timelines[HOMOGLYPH_ID])
    assert TimelineEventKind.PAGE_SCANNED in _kinds(timelines[FEED_ID])


def test_other_sources_are_left_out_when_the_first_sighting_is_older_than_the_snapshot() -> None:
    snapshot = build_site_snapshot()
    subdomain = _published(snapshot, SUBDOMAIN_ID)
    trimmed = replace(
        snapshot,
        sightings=tuple(
            sighting for sighting in snapshot.sightings if sighting.seen_at > NOW - timedelta(days=30)
        ),
    )

    events = _timelines(trimmed)[SUBDOMAIN_ID]

    first_seen = next(event for event in events if event.kind is TimelineEventKind.FIRST_SEEN)
    assert first_seen.occurred_at == subdomain.candidate.first_seen_at
    assert first_seen.source is None
    assert TimelineEventKind.SEEN_BY_ANOTHER_SOURCE not in _kinds(events)


def test_each_feed_reports_its_earliest_own_report_time() -> None:
    snapshot = build_site_snapshot()
    reported_at = NOW - timedelta(hours=6)
    reports = (
        ReportedUrl(url=COMBO_URL, source=SightingSource.PHISHUNT, seen_at=NOW, reported_at=reported_at),
        ReportedUrl(
            url=COMBO_URL,
            source=SightingSource.PHISHUNT,
            seen_at=NOW,
            reported_at=reported_at + timedelta(hours=1),
        ),
    )

    events = _timelines(replace(snapshot, reported_urls=(*snapshot.reported_urls, *reports)))[COMBO_ID]

    reported = [event for event in events if event.kind is TimelineEventKind.REPORTED_BY_FEED]
    assert [(event.source, event.occurred_at) for event in reported] == [
        (SightingSource.PHISHUNT, reported_at)
    ]


def test_only_a_change_of_risk_level_is_an_event() -> None:
    snapshot = build_site_snapshot()
    history = tuple(
        replace(
            make_risk_score(TYPO_ID, value), scored_at=NOW - timedelta(hours=hours), model_version=version
        )
        for value, hours, version in [
            (0.5, 10, "rules-v1"),
            (0.55, 8, "rules-v1"),
            (0.61, 3, "risk-model-v1"),
        ]
    )

    events = _timelines(replace(snapshot, risk_score_history_by_candidate_id={TYPO_ID: history}))[TYPO_ID]

    scores = [
        (event.kind, event.risk_level, event.model_version)
        for event in events
        if event.kind in (TimelineEventKind.SCORED, TimelineEventKind.RISK_LEVEL_CHANGED)
    ]
    assert scores == [
        (TimelineEventKind.RISK_LEVEL_CHANGED, RiskLevel.MEDIUM, "risk-model-v1"),
        (TimelineEventKind.SCORED, RiskLevel.LOW, "rules-v1"),
    ]


def test_a_regulator_warning_naming_the_candidate_is_a_day_event() -> None:
    events = _timelines(build_site_snapshot())[COMBO_ID]

    warnings = [event for event in events if event.kind is TimelineEventKind.NAMED_IN_REGULATOR_WARNING]
    assert warnings
    assert all(event.occurred_at is None and event.regulator_warning_id for event in warnings)
