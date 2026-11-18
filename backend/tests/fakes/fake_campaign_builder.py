from collections.abc import Mapping, Sequence
from typing import override

from phishing_radar.campaigns.interfaces.campaign_builder import CampaignBuilder
from phishing_radar.campaigns.models.campaign import (
    MIN_CAMPAIGN_SIZE,
    Campaign,
    CampaignId,
    SharedSignal,
    SignalKind,
)
from phishing_radar.candidates.models.candidate import Candidate, CandidateId
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.evidence.models.evidence import Evidence


class FakeCampaignBuilder(CampaignBuilder):
    """One campaign per hosting IP shared by two or more candidates; records what it was given."""

    def __init__(self) -> None:
        self.received_certificate_counts: list[int] = []

    @override
    def build_campaigns(
        self,
        candidates: Sequence[Candidate],
        evidence_by_candidate_id: Mapping[CandidateId, Evidence],
        certificates: Sequence[Certificate],
    ) -> list[Campaign]:
        self.received_certificate_counts.append(len(certificates))
        candidate_ids_by_ip: dict[str, set[CandidateId]] = {}
        for candidate in candidates:
            evidence = evidence_by_candidate_id.get(candidate.candidate_id)
            if evidence is not None and evidence.hosting is not None and evidence.hosting.ip is not None:
                candidate_ids_by_ip.setdefault(str(evidence.hosting.ip), set()).add(candidate.candidate_id)
        return [
            Campaign(
                campaign_id=CampaignId(f"cmp-{min(candidate_ids)}"),
                candidate_ids=frozenset(candidate_ids),
                shared_signals=(
                    SharedSignal(kind=SignalKind.IP, value=ip, candidate_ids=frozenset(candidate_ids)),
                ),
            )
            for ip, candidate_ids in sorted(candidate_ids_by_ip.items())
            if len(candidate_ids) >= MIN_CAMPAIGN_SIZE
        ]
