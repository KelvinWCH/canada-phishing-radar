from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final, override

from phishing_radar.assessments.interfaces.candidate_assessor import CandidateAssessor
from phishing_radar.assessments.models.assessment import (
    Assessment,
    AssessmentOutcome,
    AssessmentReason,
    AssessmentReasonKind,
)
from phishing_radar.brands.models.brand import Brand
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.evidence.models.evidence import Evidence

DEFAULT_FAKE_ASSESSMENT: Final = Assessment(
    outcome=AssessmentOutcome.UNCLEAR,
    reasons=(AssessmentReason(kind=AssessmentReasonKind.NOT_CAPTURED, detail="No page capture yet"),),
)


@dataclass(frozen=True, slots=True, kw_only=True)
class AssessorCall:
    """One question the fake was asked."""

    domain_name: DomainName
    brand: Brand
    evidence: Evidence | None
    is_named_in_regulator_warning: bool


class FakeCandidateAssessor(CandidateAssessor):
    """Gives each candidate the assessment in ``assessment_by_domain_name``, else an unclear one."""

    def __init__(self, assessment_by_domain_name: Mapping[DomainName, Assessment] | None = None) -> None:
        self._assessment_by_domain_name = dict(assessment_by_domain_name or {})
        self.calls: list[AssessorCall] = []

    @override
    def assess(
        self,
        candidate: Candidate,
        brand: Brand,
        evidence: Evidence | None,
        *,
        is_named_in_regulator_warning: bool,
    ) -> Assessment:
        self.calls.append(
            AssessorCall(
                domain_name=candidate.domain_name,
                brand=brand,
                evidence=evidence,
                is_named_in_regulator_warning=is_named_in_regulator_warning,
            )
        )
        return self._assessment_by_domain_name.get(candidate.domain_name, DEFAULT_FAKE_ASSESSMENT)
