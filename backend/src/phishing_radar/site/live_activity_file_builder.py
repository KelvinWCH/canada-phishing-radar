from collections.abc import Iterable
from typing import Final

from phishing_radar.brands.models.brand import Brand, BrandId
from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.certificates.models.certificate_stream_minute import CertificateStreamMinute
from phishing_radar.certificates.models.live_activity import LiveActivity
from phishing_radar.certificates.models.lookalike_sighting import LookalikeSighting
from phishing_radar.scoring.models.risk_score import ScoreReason
from phishing_radar.site import contract
from phishing_radar.site.defanged_free_text import defang_free_text
from phishing_radar.site.defanged_text import defang_domain_name

CONTRIBUTION_DECIMALS: Final = 4


class LiveActivityFileBuilder:
    """Turns a ``LiveActivity`` into the ``live.json`` contract file."""

    def __init__(self, brands: Iterable[Brand]) -> None:
        self._brand_by_id: dict[BrandId, Brand] = {brand.id: brand for brand in brands}

    def build(self, activity: LiveActivity) -> contract.LiveActivityFile:
        return contract.LiveActivityFile(
            schema_version=contract.SCHEMA_VERSION,
            generated_at=activity.generated_at,
            finished_minutes=[_minute_count(minute) for minute in activity.finished_minutes],
            current_minute=_minute_count(activity.current_minute),
            newest_sightings=[
                record
                for lookalike_sighting in activity.newest_sightings
                if (record := self._sighting_record(lookalike_sighting)) is not None
            ],
        )

    def _sighting_record(
        self, lookalike_sighting: LookalikeSighting
    ) -> contract.LookalikeSightingRecord | None:
        match = lookalike_sighting.lookalike_match
        brand = self._brand_by_id.get(match.brand_id)
        if brand is None:
            return None
        risk_score = lookalike_sighting.risk_score
        return contract.LookalikeSightingRecord(
            candidate_id=candidate_id_for(match.domain_name),
            display_domain_name=defang_domain_name(match.domain_name),
            brand_id=brand.id,
            brand_display_name=brand.display_name,
            match_kind=match.match_kind,
            seen_at=lookalike_sighting.sighting.seen_at,
            risk_score=None if risk_score is None else risk_score.value,
            risk_level=None if risk_score is None else risk_score.level,
            reasons=[] if risk_score is None else _reason_records(risk_score.reasons),
        )


def _reason_records(reasons: Iterable[ScoreReason]) -> list[contract.ScoreReasonRecord]:
    largest = sorted(reasons, key=lambda reason: abs(reason.contribution), reverse=True)
    return [
        contract.ScoreReasonRecord(
            feature=reason.feature,
            label=defang_free_text(reason.label),
            contribution=round(reason.contribution, CONTRIBUTION_DECIMALS),
        )
        for reason in largest[: contract.MAX_LIVE_REASONS]
    ]


def _minute_count(minute: CertificateStreamMinute) -> contract.MinuteCount:
    return contract.MinuteCount(
        minute_start=minute.minute_start,
        certificates=minute.certificate_count,
        candidate_certificates=minute.candidate_certificate_count,
    )
