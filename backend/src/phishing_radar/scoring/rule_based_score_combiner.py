from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from typing import Final, override

from phishing_radar.assessments.models.assessment import AssessmentReason, AssessmentReasonKind
from phishing_radar.campaigns.models.campaign import SharedSignal, SignalKind
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from phishing_radar.scoring.interfaces.score_combiner import ScoreCombiner
from phishing_radar.scoring.models.combined_score import (
    AssessedCandidate,
    CombinedScore,
    ScoreSignal,
    ScoreSignalKind,
)
from phishing_radar.scoring.models.risk_score import RiskThresholds

PUSH_BY_KIND: Final[dict[ScoreSignalKind, float]] = {
    ScoreSignalKind.REPORTED_BY_FEED: 3.0,
    ScoreSignalKind.NAMED_IN_REGULATOR_WARNING: 3.0,
    ScoreSignalKind.PHISHING_WARNING_PAGE: 2.0,
    ScoreSignalKind.REGISTERED_WITHIN_A_WEEK: 2.5,
    ScoreSignalKind.REGISTERED_WITHIN_90_DAYS: 1.5,
    ScoreSignalKind.SHARES_WITH_REPORTED_NAME: 2.0,
    ScoreSignalKind.SHARES_WITH_NEW_NAME: 1.5,
    ScoreSignalKind.LOOKS_LIKE_THE_BRAND: 1.5,
    ScoreSignalKind.LONG_REGISTERED: -1.0,
    ScoreSignalKind.OLD_SWAP_OR_SUBDOMAIN: -1.5,
    ScoreSignalKind.PRODUCT_WORD_WITHOUT_BRAND: -2.5,
    ScoreSignalKind.LEADS_TO_BRAND_SITE_AND_OLD: -7.0,
    ScoreSignalKind.HOST_ON_PARKED_SITE: -7.0,
    ScoreSignalKind.NOT_REGISTERED: -7.0,
    ScoreSignalKind.BRAND_PROTECTION_REGISTRAR: -7.0,
    ScoreSignalKind.SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME: -7.0,
}
COMBINED_SCORE_THRESHOLDS: Final = RiskThresholds(high=0.38, medium=0.01)
FRESH_REGISTRATION_MAX_DAYS: Final = 7
TYPO_LIKE_MATCH_KINDS: Final = frozenset({MatchKind.TYPO, MatchKind.HOMOGLYPH, MatchKind.INSERTION})
SHARED_VALUE_TEXT_BY_KIND: Final[dict[SignalKind, str]] = {
    SignalKind.CERTIFICATE: "a certificate",
    SignalKind.IP: "a hosting address",
    SignalKind.ASN_DAY: "a hosting network on the same day",
    SignalKind.PAGE_TITLE: "a page title",
    SignalKind.PAGE_HASH: "a page",
    SignalKind.REGISTRAR_PATTERN: "a registration pattern",
}
_REPORTED_NAME_KINDS: Final = frozenset(
    {
        ScoreSignalKind.REPORTED_BY_FEED,
        ScoreSignalKind.NAMED_IN_REGULATOR_WARNING,
        ScoreSignalKind.PHISHING_WARNING_PAGE,
    }
)
_CLEARING_KINDS: Final = frozenset(
    {
        ScoreSignalKind.LEADS_TO_BRAND_SITE_AND_OLD,
        ScoreSignalKind.HOST_ON_PARKED_SITE,
        ScoreSignalKind.NOT_REGISTERED,
        ScoreSignalKind.BRAND_PROTECTION_REGISTRAR,
        ScoreSignalKind.SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME,
    }
)
_SIGNAL_BY_REASON: Final[dict[AssessmentReasonKind, ScoreSignalKind]] = {
    AssessmentReasonKind.REPORTED_BY_FEED: ScoreSignalKind.REPORTED_BY_FEED,
    AssessmentReasonKind.NAMED_IN_REGULATOR_WARNING: ScoreSignalKind.NAMED_IN_REGULATOR_WARNING,
    AssessmentReasonKind.PHISHING_WARNING_PAGE: ScoreSignalKind.PHISHING_WARNING_PAGE,
    AssessmentReasonKind.HOST_ON_PARKED_SITE: ScoreSignalKind.HOST_ON_PARKED_SITE,
    AssessmentReasonKind.NOT_REGISTERED: ScoreSignalKind.NOT_REGISTERED,
    AssessmentReasonKind.BRAND_PROTECTION_REGISTRAR: ScoreSignalKind.BRAND_PROTECTION_REGISTRAR,
}
_NOT_FOR_BRAND_NAMES: Final = frozenset(
    {
        ScoreSignalKind.REGISTERED_WITHIN_A_WEEK,
        ScoreSignalKind.REGISTERED_WITHIN_90_DAYS,
        ScoreSignalKind.LOOKS_LIKE_THE_BRAND,
    }
)
_KIND_ORDER: Final = {kind: index for index, kind in enumerate(ScoreSignalKind)}
_SHARED_KIND_ORDER: Final = {kind: index for index, kind in enumerate(SHARED_VALUE_TEXT_BY_KIND)}

type _ReasonByKind = Mapping[AssessmentReasonKind, AssessmentReason]


class RuleBasedScoreCombiner(ScoreCombiner):
    """Adds each fact's fixed push (``PUSH_BY_KIND``) to the name score's held log-odds."""

    def __init__(self, registrable_name_finder: RegistrableDomainNameFinder) -> None:
        self._registrable_name_finder = registrable_name_finder

    @property
    @override
    def thresholds(self) -> RiskThresholds:
        return COMBINED_SCORE_THRESHOLDS

    @property
    @override
    def push_by_kind(self) -> Mapping[ScoreSignalKind, float]:
        return dict(PUSH_BY_KIND)

    @override
    def combine(
        self, assessed_candidates: Sequence[AssessedCandidate], shared_signals: Iterable[SharedSignal]
    ) -> dict[CandidateId, CombinedScore]:
        own_signals_by_id = {
            assessed.candidate_id: _find_own_signals(assessed) for assessed in assessed_candidates
        }
        shared_signal_list = list(shared_signals)
        site_by_id = {assessed.candidate_id: self._site_of(assessed) for assessed in assessed_candidates}
        tie_by_id = _find_brand_held_certificates(
            assessed_candidates, own_signals_by_id, shared_signal_list, site_by_id
        )
        for candidate_id in tie_by_id:
            own_signals_by_id[candidate_id] = [
                signal
                for signal in own_signals_by_id[candidate_id]
                if signal.kind not in _NOT_FOR_BRAND_NAMES
            ]
        shared_signal_by_id = tie_by_id | _find_links(
            own_signals_by_id, shared_signal_list, site_by_id, tied_ids=tie_by_id.keys()
        )
        combined_score_by_id: dict[CandidateId, CombinedScore] = {}
        for assessed in assessed_candidates:
            candidate_id = assessed.candidate_id
            signals = [*own_signals_by_id[candidate_id]]
            shared = shared_signal_by_id.get(candidate_id)
            if shared is not None:
                signals.append(shared)
            signals.sort(key=lambda signal: _KIND_ORDER[signal.kind])
            combined_score_by_id[candidate_id] = CombinedScore(
                name_score=assessed.name_score, signals=tuple(signals)
            )
        return combined_score_by_id

    def _site_of(self, assessed: AssessedCandidate) -> str:
        domain_name = assessed.candidate.domain_name
        registrable = self._registrable_name_finder.find_registrable_domain_name(domain_name)
        return (registrable or domain_name).value


def _find_links(
    own_signals_by_id: Mapping[CandidateId, Sequence[ScoreSignal]],
    shared_signals: Sequence[SharedSignal],
    site_by_id: Mapping[CandidateId, str],
    *,
    tied_ids: Collection[CandidateId],
) -> dict[CandidateId, ScoreSignal]:
    reported_ids = _ids_with_any(own_signals_by_id, _REPORTED_NAME_KINDS)
    new_ids = _ids_with_any(own_signals_by_id, frozenset({ScoreSignalKind.REGISTERED_WITHIN_A_WEEK}))
    cleared_ids = _ids_with_any(own_signals_by_id, _CLEARING_KINDS) | frozenset(tied_ids)
    reported_links: defaultdict[CandidateId, set[SignalKind]] = defaultdict(set)
    new_links: defaultdict[CandidateId, set[SignalKind]] = defaultdict(set)
    for shared_signal in shared_signals:
        member_ids = [member_id for member_id in shared_signal.candidate_ids if member_id in site_by_id]
        for member_id in member_ids:
            if member_id in cleared_ids:
                continue
            other_ids = {other_id for other_id in member_ids if site_by_id[other_id] != site_by_id[member_id]}
            if other_ids & reported_ids:
                reported_links[member_id].add(shared_signal.kind)
            if other_ids & new_ids:
                new_links[member_id].add(shared_signal.kind)
    found: dict[CandidateId, ScoreSignal] = {}
    for candidate_id, kinds in new_links.items():
        found[candidate_id] = _signal(
            ScoreSignalKind.SHARES_WITH_NEW_NAME,
            f"Shares {_describe_shared(kinds)} with a name registered within a week of our first sighting",
        )
    for candidate_id, kinds in reported_links.items():
        found[candidate_id] = _signal(
            ScoreSignalKind.SHARES_WITH_REPORTED_NAME,
            f"Shares {_describe_shared(kinds)} with a reported name",
        )
    return found


def _find_brand_held_certificates(
    assessed_candidates: Sequence[AssessedCandidate],
    own_signals_by_id: Mapping[CandidateId, Sequence[ScoreSignal]],
    shared_signals: Sequence[SharedSignal],
    site_by_id: Mapping[CandidateId, str],
) -> dict[CandidateId, ScoreSignal]:
    held_ids = _ids_with_any(own_signals_by_id, frozenset({ScoreSignalKind.BRAND_PROTECTION_REGISTRAR}))
    brand_by_id = {assessed.candidate_id: assessed.brand for assessed in assessed_candidates}
    found: dict[CandidateId, ScoreSignal] = {}
    for shared_signal in shared_signals:
        if shared_signal.kind is not SignalKind.CERTIFICATE:
            continue
        member_ids = [member_id for member_id in shared_signal.candidate_ids if member_id in site_by_id]
        held_member_ids = [member_id for member_id in member_ids if member_id in held_ids]
        for member_id in member_ids:
            brand = brand_by_id[member_id]
            is_tied = member_id not in held_ids and any(
                brand_by_id[held_id].id == brand.id and site_by_id[held_id] != site_by_id[member_id]
                for held_id in held_member_ids
            )
            if is_tied and member_id not in found:
                found[member_id] = _signal(
                    ScoreSignalKind.SHARES_CERTIFICATE_WITH_BRAND_HELD_NAME,
                    f"Shares a certificate with another {brand.display_name} name that a "
                    "brand-protection registrar holds",
                )
    return found


def _find_own_signals(assessed: AssessedCandidate) -> list[ScoreSignal]:
    reason_by_kind = {reason.kind: reason for reason in assessed.assessment.reasons}
    found = [
        *_find_reason_signals(reason_by_kind),
        *_find_old_registration(assessed, reason_by_kind),
        _find_product_word_without_brand(assessed, reason_by_kind),
        _find_brand_site_from_old_name(reason_by_kind),
        _find_fresh_registration(assessed, reason_by_kind),
        _find_brand_look(assessed, reason_by_kind),
    ]
    is_brand_held = AssessmentReasonKind.BRAND_PROTECTION_REGISTRAR in reason_by_kind
    return [
        signal
        for signal in found
        if signal is not None and not (is_brand_held and signal.kind in _NOT_FOR_BRAND_NAMES)
    ]


def _signal(kind: ScoreSignalKind, detail: str) -> ScoreSignal:
    return ScoreSignal(kind=kind, push=PUSH_BY_KIND[kind], detail=detail)


def _ids_with_any(
    own_signals_by_id: Mapping[CandidateId, Sequence[ScoreSignal]], kinds: frozenset[ScoreSignalKind]
) -> frozenset[CandidateId]:
    return frozenset(
        candidate_id
        for candidate_id, signals in own_signals_by_id.items()
        if any(signal.kind in kinds for signal in signals)
    )


def _describe_shared(kinds: set[SignalKind]) -> str:
    first_kind = min(kinds, key=_SHARED_KIND_ORDER.__getitem__)
    return SHARED_VALUE_TEXT_BY_KIND[first_kind]


def _find_reason_signals(reason_by_kind: _ReasonByKind) -> list[ScoreSignal]:
    return [
        _signal(signal_kind, reason_by_kind[reason_kind].detail)
        for reason_kind, signal_kind in _SIGNAL_BY_REASON.items()
        if reason_kind in reason_by_kind
    ]


def _find_fresh_registration(
    assessed: AssessedCandidate, reason_by_kind: _ReasonByKind
) -> ScoreSignal | None:
    reason = reason_by_kind.get(AssessmentReasonKind.NEWLY_REGISTERED)
    if reason is None:
        return None
    registration = None if assessed.evidence is None else assessed.evidence.registration
    registered_on = None if registration is None else registration.registered_on
    is_within_a_week = (
        registered_on is not None
        and (assessed.candidate.first_seen_at.date() - registered_on).days <= FRESH_REGISTRATION_MAX_DAYS
    )
    kind = (
        ScoreSignalKind.REGISTERED_WITHIN_A_WEEK
        if is_within_a_week
        else ScoreSignalKind.REGISTERED_WITHIN_90_DAYS
    )
    return _signal(kind, reason.detail)


def _find_brand_look(assessed: AssessedCandidate, reason_by_kind: _ReasonByKind) -> ScoreSignal | None:
    page = None if assessed.evidence is None else assessed.evidence.page
    match = None if page is None else page.visual_brand_match
    if match is None or match.brand_id != assessed.brand.id:
        return None
    if AssessmentReasonKind.SENDS_TO_BRAND_SITE in reason_by_kind:
        return None
    return _signal(
        ScoreSignalKind.LOOKS_LIKE_THE_BRAND,
        f"The page's screenshot looks like {assessed.brand.display_name}'s own pages "
        f"({round(match.similarity_ratio * 100)}% similar)",
    )


def _find_old_registration(assessed: AssessedCandidate, reason_by_kind: _ReasonByKind) -> list[ScoreSignal]:
    reason = reason_by_kind.get(AssessmentReasonKind.LONG_REGISTERED)
    match_kind = assessed.candidate.lookalike_match.match_kind
    if reason is None or match_kind in TYPO_LIKE_MATCH_KINDS:
        return []
    signals = [_signal(ScoreSignalKind.LONG_REGISTERED, reason.detail)]
    if match_kind is MatchKind.TLD_SWAP:
        signals.append(
            _signal(
                ScoreSignalKind.OLD_SWAP_OR_SUBDOMAIN,
                "The brand's name on another ending, held for over a year",
            )
        )
    elif match_kind is MatchKind.BRAND_IN_SUBDOMAIN:
        signals.append(
            _signal(
                ScoreSignalKind.OLD_SWAP_OR_SUBDOMAIN,
                "The brand only in a subdomain of a site held for over a year",
            )
        )
    return signals


def _find_product_word_without_brand(
    assessed: AssessedCandidate, reason_by_kind: _ReasonByKind
) -> ScoreSignal | None:
    brand = assessed.brand
    match = assessed.candidate.lookalike_match
    matched_letters = "".join(character for character in match.matched_text.lower() if character.isalpha())
    if matched_letters not in brand.product_words or AssessmentReasonKind.NEWLY_REGISTERED in reason_by_kind:
        return None
    name = assessed.candidate.domain_name.unicode_form.lower()
    tokens = set(name.replace(".", "-").split("-"))
    own_words = brand.keywords - brand.product_words
    if not tokens.isdisjoint(brand.short_tokens) or any(word in name.replace("-", "") for word in own_words):
        return None
    return _signal(
        ScoreSignalKind.PRODUCT_WORD_WITHOUT_BRAND,
        f"\N{LEFT DOUBLE QUOTATION MARK}{matched_letters}\N{RIGHT DOUBLE QUOTATION MARK} without "
        f"{brand.display_name}'s own name, on a name that is not newly registered",
    )


def _find_brand_site_from_old_name(reason_by_kind: _ReasonByKind) -> ScoreSignal | None:
    leads = reason_by_kind.get(AssessmentReasonKind.SENDS_TO_BRAND_SITE)
    if leads is None or AssessmentReasonKind.LONG_REGISTERED not in reason_by_kind:
        return None
    return _signal(
        ScoreSignalKind.LEADS_TO_BRAND_SITE_AND_OLD,
        f"{leads.detail}, from a name registered over a year before we first saw it",
    )
