from collections import defaultdict
from collections.abc import Mapping
from datetime import UTC, datetime, time
from typing import Final

from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.candidates.models.candidate_timeline import TimelineEvent, TimelineEventKind
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import Evidence
from phishing_radar.scoring.models.risk_score import RiskScore
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.site.newest_certificate_finder import NewestCertificateFinder
from phishing_radar.site.published_candidate import PublishedCandidate
from phishing_radar.site.regulator_warning_links import RegulatorWarningLinks

_KIND_ORDER: Final = {kind: index for index, kind in enumerate(TimelineEventKind)}
_SOURCE_ORDER: Final = {source: index for index, source in enumerate(SightingSource)}


class CandidateTimelineBuilder:
    """Dated events about each published candidate, newest first, taken only from the snapshot's records."""

    def __init__(
        self,
        *,
        snapshot: SiteSnapshot,
        warning_links: RegulatorWarningLinks,
        certificates: NewestCertificateFinder,
    ) -> None:
        self._earliest_by_source_by_domain_name = _earliest_sightings(snapshot)
        self._earliest_report_by_source_by_domain_name = _earliest_reports(snapshot)
        self._risk_score_history_by_candidate_id = snapshot.risk_score_history_by_candidate_id
        self._warning_links = warning_links
        self._published_on_by_warning_id = {
            warning.warning_id: warning.published_on for warning in warning_links.warnings
        }
        self._certificates = certificates

    def build(self, published: PublishedCandidate) -> list[TimelineEvent]:
        candidate = published.candidate
        events = [
            *self._sighting_events(candidate),
            *self._report_events(candidate.domain_name),
            *self._evidence_events(candidate.domain_name, published.evidence),
            *self._score_events(published.candidate_id),
            *self._warning_events(published.candidate_id),
        ]
        return sorted(events, key=_chronological_key, reverse=True)

    def _sighting_events(self, candidate: Candidate) -> list[TimelineEvent]:
        earliest_by_source = self._earliest_by_source_by_domain_name.get(candidate.domain_name, {})
        first_seen_at = candidate.first_seen_at
        first_source = min(
            (source for source, seen_at in earliest_by_source.items() if seen_at == first_seen_at),
            key=_SOURCE_ORDER.__getitem__,
            default=None,
        )
        events = [_timed(TimelineEventKind.FIRST_SEEN, first_seen_at, source=first_source)]
        if first_source is not None:
            events.extend(
                _timed(TimelineEventKind.SEEN_BY_ANOTHER_SOURCE, seen_at, source=source)
                for source, seen_at in earliest_by_source.items()
                if source is not first_source
            )
        return events

    def _report_events(self, domain_name: DomainName) -> list[TimelineEvent]:
        earliest_by_source = self._earliest_report_by_source_by_domain_name.get(domain_name, {})
        return [
            _timed(TimelineEventKind.REPORTED_BY_FEED, reported_at, source=source)
            for source, reported_at in earliest_by_source.items()
        ]

    def _evidence_events(self, domain_name: DomainName, evidence: Evidence | None) -> list[TimelineEvent]:
        events: list[TimelineEvent] = []
        registration = evidence.registration if evidence is not None else None
        if registration is not None and registration.registered_on is not None:
            events.append(
                TimelineEvent(kind=TimelineEventKind.REGISTERED, occurred_on=registration.registered_on)
            )
        certificate = self._certificates.find_newest(
            domain_name, evidence.certificate if evidence is not None else None
        )
        if certificate is not None and certificate.not_before is not None:
            events.append(_timed(TimelineEventKind.CERTIFICATE_ISSUED, certificate.not_before))
        page = evidence.page if evidence is not None else None
        if page is not None:
            kind = (
                TimelineEventKind.PAGE_CAPTURED
                if page.urlscan_result_url is None
                else TimelineEventKind.PAGE_SCANNED
            )
            events.append(_timed(kind, page.captured_at))
        return events

    def _score_events(self, candidate_id: CandidateId) -> list[TimelineEvent]:
        events: list[TimelineEvent] = []
        previous: RiskScore | None = None
        for risk_score in self._risk_score_history_by_candidate_id.get(candidate_id, ()):
            if previous is None or risk_score.level is not previous.level:
                kind = TimelineEventKind.SCORED if previous is None else TimelineEventKind.RISK_LEVEL_CHANGED
                events.append(_timed(kind, risk_score.scored_at, risk_score=risk_score))
            previous = risk_score
        return events

    def _warning_events(self, candidate_id: CandidateId) -> list[TimelineEvent]:
        return [
            TimelineEvent(
                kind=TimelineEventKind.NAMED_IN_REGULATOR_WARNING,
                occurred_on=self._published_on_by_warning_id[warning_id],
                regulator_warning_id=warning_id,
            )
            for warning_id in self._warning_links.find_warning_ids(candidate_id)
            if warning_id in self._published_on_by_warning_id
        ]


def _timed(
    kind: TimelineEventKind,
    moment: datetime,
    *,
    source: SightingSource | None = None,
    risk_score: RiskScore | None = None,
) -> TimelineEvent:
    utc_moment = moment.astimezone(UTC)
    return TimelineEvent(
        kind=kind,
        occurred_on=utc_moment.date(),
        occurred_at=utc_moment,
        source=source,
        risk_level=risk_score.level if risk_score is not None else None,
        model_version=risk_score.model_version if risk_score is not None else None,
    )


def _earliest_sightings(snapshot: SiteSnapshot) -> Mapping[DomainName, dict[SightingSource, datetime]]:
    earliest: defaultdict[DomainName, dict[SightingSource, datetime]] = defaultdict(dict)
    for sighting in snapshot.sightings:
        by_source = earliest[sighting.domain_name]
        current = by_source.get(sighting.source)
        if current is None or sighting.seen_at < current:
            by_source[sighting.source] = sighting.seen_at
    return earliest


def _earliest_reports(snapshot: SiteSnapshot) -> Mapping[DomainName, dict[SightingSource, datetime]]:
    earliest: defaultdict[DomainName, dict[SightingSource, datetime]] = defaultdict(dict)
    for reported_url in snapshot.reported_urls:
        domain_name = reported_url.url.domain_name
        if domain_name is None or reported_url.reported_at is None:
            continue
        by_source = earliest[domain_name]
        current = by_source.get(reported_url.source)
        if current is None or reported_url.reported_at < current:
            by_source[reported_url.source] = reported_url.reported_at
    return earliest


def _chronological_key(event: TimelineEvent) -> tuple[datetime, int, int]:
    moment = event.occurred_at or datetime.combine(event.occurred_on, time.min, tzinfo=UTC)
    source_order = _SOURCE_ORDER[event.source] if event.source is not None else -1
    return moment, _KIND_ORDER[event.kind], source_order
