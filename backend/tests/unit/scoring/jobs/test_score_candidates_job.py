from datetime import date, timedelta

from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.jobs.evidence_assembler import EvidenceAssembler
from phishing_radar.evidence.models.evidence import HostingRecord, PageRecord, RegistrationRecord
from phishing_radar.scoring.jobs.score_candidates_job import ScoreCandidatesJob, ScoringStores
from phishing_radar.scoring.models.risk_score import RiskScore
from tests.examples.candidate_examples import make_candidate
from tests.fakes.fake_clock import FakeClock
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder
from tests.fakes.fake_risk_model import FAKE_MODEL_VERSION, FakeRiskModel
from tests.fakes.in_memory_candidate_store import InMemoryCandidateStore
from tests.fakes.in_memory_record_store import InMemoryRecordStore


class _Setup:
    def __init__(self) -> None:
        self.clock = FakeClock()
        self.stores = ScoringStores(
            candidates=InMemoryCandidateStore(),
            registrations=InMemoryRecordStore[RegistrationRecord](lambda record: record.checked_at),
            hostings=InMemoryRecordStore[HostingRecord](lambda record: record.checked_at),
            pages=InMemoryRecordStore[PageRecord](lambda record: record.captured_at),
            certificates=InMemoryRecordStore[Certificate](lambda record: record.seen_at),
            risk_scores=InMemoryRecordStore[RiskScore](lambda record: record.scored_at),
        )
        self.risk_model = FakeRiskModel(self.clock)
        self.job = ScoreCandidatesJob(
            stores=self.stores,
            evidence_assembler=EvidenceAssembler(FakeRegistrableDomainNameFinder()),
            risk_model=self.risk_model,
            clock=self.clock,
        )


def test_scores_every_candidate_with_its_evidence() -> None:
    setup = _Setup()
    now = setup.clock.now()
    setup.stores.candidates.save(
        [
            make_candidate("examplebank-login.test", last_seen_at=now),
            make_candidate("www.examplebank-pay.test", last_seen_at=now),
        ]
    )
    registration = RegistrationRecord(
        domain_name=DomainName.parse("examplebank-pay.test"),
        registered_on=date(2026, 12, 8),
        registrar_name="Example Registrar",
        checked_at=now,
    )
    setup.stores.registrations.save([registration])

    outcome = setup.job.run(last_success_at=None)

    assert outcome.item_count == 2
    assert outcome.message == f"2 scored with {FAKE_MODEL_VERSION}, 2 changed"
    assert len(setup.stores.risk_scores.find_all()) == 2
    registrations = [evidence.registration for evidence in setup.risk_model.scored_evidence]
    assert registration in registrations


def test_an_unchanged_score_is_not_saved_again_but_a_changed_one_is() -> None:
    setup = _Setup()
    now = setup.clock.now()
    setup.stores.candidates.save(
        [
            make_candidate("examplebank-login.test", last_seen_at=now),
            make_candidate("examplebank-pay.test", last_seen_at=now),
        ]
    )
    setup.job.run(last_success_at=None)
    setup.clock.advance(timedelta(minutes=15).total_seconds())
    setup.risk_model.score_by_domain_name["examplebank-pay.test"] = 0.9

    outcome = setup.job.run(last_success_at=now)

    assert outcome.item_count == 1
    saved = setup.stores.risk_scores.find_all()
    assert len(saved) == 3
    assert saved[-1].value == 0.9


def test_no_candidates_means_nothing_to_score() -> None:
    setup = _Setup()

    outcome = setup.job.run(last_success_at=None)

    assert outcome.item_count == 0
    assert setup.risk_model.scored_evidence == []
