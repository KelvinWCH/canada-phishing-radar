import dataclasses
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Final, override

from phishing_radar.candidates.interfaces.candidate_store import CandidateStore
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.models.job_run import JobOutcome
from phishing_radar.evidence.jobs.evidence_assembler import EvidenceAssembler, EvidenceRecords
from phishing_radar.evidence.models.evidence import HostingRecord, PageRecord, RegistrationRecord
from phishing_radar.scoring.interfaces.risk_model import RiskModel
from phishing_radar.scoring.jobs.latest_risk_scores import find_latest_risk_scores
from phishing_radar.scoring.models.risk_score import RiskScore
from phishing_radar.site.jobs.site_snapshot_gatherer import SITE_WINDOW_DAYS
from phishing_radar.storage.interfaces.record_store import RecordStore

SCORE_CANDIDATES_JOB_NAME: Final = "score-candidates"


@dataclass(frozen=True, slots=True, kw_only=True)
class ScoringStores:
    """The stores scoring reads candidates and evidence from, and saves scores to."""

    candidates: CandidateStore
    registrations: RecordStore[RegistrationRecord]
    hostings: RecordStore[HostingRecord]
    pages: RecordStore[PageRecord]
    certificates: RecordStore[Certificate]
    risk_scores: RecordStore[RiskScore]


class ScoreCandidatesJob(Job):
    """Scores every candidate on its current evidence and saves only the scores that changed."""

    def __init__(
        self,
        *,
        stores: ScoringStores,
        evidence_assembler: EvidenceAssembler,
        risk_model: RiskModel,
        clock: Clock,
    ) -> None:
        self._stores = stores
        self._evidence_assembler = evidence_assembler
        self._risk_model = risk_model
        self._clock = clock

    @property
    @override
    def name(self) -> str:
        return SCORE_CANDIDATES_JOB_NAME

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        candidates = self._stores.candidates.find_all()
        if not candidates:
            return JobOutcome(item_count=0, message="no candidates yet")
        risk_scores = self._score(candidates)
        latest_by_candidate_id = find_latest_risk_scores(self._stores.risk_scores.find_all())
        changed = [
            risk_score
            for risk_score in risk_scores
            if _has_changed(latest_by_candidate_id.get(risk_score.candidate_id), risk_score)
        ]
        self._stores.risk_scores.save(changed)
        return JobOutcome(
            item_count=len(changed),
            message=(
                f"{len(risk_scores)} scored with {self._risk_model.model_version}, {len(changed)} changed"
            ),
        )

    def _score(self, candidates: list[Candidate]) -> list[RiskScore]:
        window_start = self._clock.now() - timedelta(days=SITE_WINDOW_DAYS)
        evidence_by_candidate_id = self._evidence_assembler.assemble(
            candidates,
            EvidenceRecords(
                registrations=self._stores.registrations.find_all(),
                hostings=self._stores.hostings.find_all(),
                pages=self._stores.pages.find_all(),
                certificates=self._stores.certificates.find_since(window_start),
            ),
        )
        evidence = [evidence_by_candidate_id[candidate.candidate_id] for candidate in candidates]
        return self._risk_model.score(candidates, evidence)


def _has_changed(latest: RiskScore | None, risk_score: RiskScore) -> bool:
    if latest is None:
        return True
    return dataclasses.replace(risk_score, scored_at=latest.scored_at) != latest
