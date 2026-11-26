from phishing_radar.campaigns.models.campaign import Campaign, CampaignId, SharedSignal, SignalKind
from phishing_radar.candidates.models.candidate import CandidateId
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site.published_campaign import (
    build_campaign_id_by_candidate_id,
    select_published_campaigns,
)
from phishing_radar.site.published_candidate import PublishedCandidate, PublishedCandidateSelector
from tests.examples.site_snapshot_examples import (
    COMBO_ID,
    FEED_ID,
    HOMOGLYPH_ID,
    SUBDOMAIN_ID,
    THRESHOLDS,
    TYPO_ID,
    UNSCORED_ID,
    build_site_snapshot,
)
from tests.fakes.fake_candidate_assessor import FakeCandidateAssessor


def published_candidates() -> list[PublishedCandidate]:
    return PublishedCandidateSelector(THRESHOLDS, FakeCandidateAssessor()).select(build_site_snapshot())


def signal(kind: SignalKind, value: str, *candidate_ids: CandidateId) -> SharedSignal:
    return SharedSignal(kind=kind, value=value, candidate_ids=frozenset(candidate_ids))


def campaign(campaign_id: str, *signals: SharedSignal) -> Campaign:
    candidate_ids = frozenset(candidate_id for item in signals for candidate_id in item.candidate_ids)
    return Campaign(campaign_id=CampaignId(campaign_id), candidate_ids=candidate_ids, shared_signals=signals)


def test_a_member_linked_only_through_an_unpublished_candidate_is_left_out() -> None:
    linked = campaign(
        "cmp-1",
        signal(SignalKind.IP, "192.0.2.1", COMBO_ID, HOMOGLYPH_ID),
        signal(SignalKind.PAGE_TITLE, "Sign in", TYPO_ID, UNSCORED_ID),
    )

    [published] = select_published_campaigns([linked], published_candidates(), THRESHOLDS)

    assert published.campaign.candidate_ids == frozenset({COMBO_ID, HOMOGLYPH_ID})
    assert [member.candidate_id for member in published.members] == sorted([COMBO_ID, HOMOGLYPH_ID])
    assert [item.kind for item in published.campaign.shared_signals] == [SignalKind.IP]


def test_signals_are_ordered_by_kind_then_most_candidates_then_value() -> None:
    linked = campaign(
        "cmp-1",
        signal(SignalKind.PAGE_TITLE, "b", COMBO_ID, HOMOGLYPH_ID),
        signal(SignalKind.PAGE_TITLE, "a", COMBO_ID, HOMOGLYPH_ID),
        signal(SignalKind.PAGE_TITLE, "z", COMBO_ID, HOMOGLYPH_ID, TYPO_ID),
        signal(SignalKind.CERTIFICATE, "f" * 40, COMBO_ID, TYPO_ID),
    )

    [published] = select_published_campaigns([linked], published_candidates(), THRESHOLDS)

    assert [(item.kind, item.value) for item in published.campaign.shared_signals] == [
        (SignalKind.CERTIFICATE, "f" * 40),
        (SignalKind.PAGE_TITLE, "z"),
        (SignalKind.PAGE_TITLE, "a"),
        (SignalKind.PAGE_TITLE, "b"),
    ]


def test_campaigns_are_highest_score_first_and_a_repeated_id_is_kept_once() -> None:
    low = campaign("cmp-low", signal(SignalKind.IP, "192.0.2.2", FEED_ID, SUBDOMAIN_ID))
    high = campaign("cmp-high", signal(SignalKind.IP, "192.0.2.3", COMBO_ID, TYPO_ID))
    repeated = campaign("cmp-high", signal(SignalKind.IP, "192.0.2.4", HOMOGLYPH_ID, FEED_ID))
    unpublished = campaign("cmp-gone", signal(SignalKind.IP, "192.0.2.5", TYPO_ID, UNSCORED_ID))

    published = select_published_campaigns(
        [unpublished, low, repeated, high], published_candidates(), THRESHOLDS
    )

    assert [item.campaign_id for item in published] == ["cmp-high", "cmp-low"]
    assert published[0].campaign.candidate_ids == frozenset({COMBO_ID, TYPO_ID})
    assert (published[0].max_risk_score, published[0].risk_level) == (0.93, RiskLevel.HIGH)
    assert (published[1].max_risk_score, published[1].risk_level) == (0.72, RiskLevel.MEDIUM)


def test_a_candidate_in_two_campaigns_points_at_the_first_one_listed() -> None:
    first = campaign("cmp-a", signal(SignalKind.IP, "192.0.2.6", COMBO_ID, TYPO_ID))
    second = campaign("cmp-b", signal(SignalKind.IP, "192.0.2.7", TYPO_ID, FEED_ID))
    published = select_published_campaigns([first, second], published_candidates(), THRESHOLDS)

    campaign_id_by_candidate_id = build_campaign_id_by_candidate_id(published)

    assert campaign_id_by_candidate_id == {COMBO_ID: "cmp-a", TYPO_ID: "cmp-a", FEED_ID: "cmp-b"}
