from datetime import date, timedelta

import pytest

from phishing_radar.assessments.models.assessment import AssessmentOutcome, AssessmentReasonKind
from phishing_radar.campaigns.models.campaign import SignalKind
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.job_run import JobState, SourceState
from phishing_radar.evidence.models.page_code_sign import PageCodeSign
from phishing_radar.evidence.models.page_destination_kind import PageDestinationKind
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from phishing_radar.scoring.interfaces.score_combiner import ScoreCombiner
from phishing_radar.scoring.models.combined_score import NAME_LOG_ODDS_LIMIT, ScoreSignalKind
from phishing_radar.scoring.models.risk_score import RiskLevel
from phishing_radar.site import contract
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.site.site_files_builder import SiteFiles, SiteFilesBuilder
from phishing_radar.site.source_catalog import SOURCE_CATALOG
from tests.examples.site_snapshot_examples import (
    AURORA,
    COMBO_CAPTURE_ID,
    COMBO_ID,
    COMBO_NAME,
    COMBO_NEWER_CERTIFICATE,
    COMBO_URLSCAN_RESULT,
    FEED_ID,
    FEED_NAME,
    HOMOGLYPH_ID,
    HOMOGLYPH_NAME,
    MAPLE,
    MAPLE_CAMPAIGN,
    MODEL_FILE,
    MODEL_VERSION,
    NOW,
    OLDER_WARNING,
    PIPELINE_VERSION,
    POLAR,
    RECENT_WARNING,
    SUBDOMAIN_ID,
    SUBDOMAIN_NAME,
    THRESHOLDS,
    TODAY,
    TYPO_ID,
    FakeGraphLayout,
    build_candidate_assessor,
    build_screenshot_store,
    build_site_snapshot,
)
from tests.fakes.fake_candidate_assessor import FakeCandidateAssessor
from tests.fakes.fake_registrable_domain_name_finder import FakeRegistrableDomainNameFinder
from tests.fakes.fake_score_combiner import (
    FAKE_COMBINED_THRESHOLDS,
    FAKE_PUSH_BY_KIND,
    FakeScoreCombiner,
    make_fake_signal,
)


def build_files(
    snapshot: SiteSnapshot | None = None,
    graph_layout: FakeGraphLayout | None = None,
    candidate_assessor: FakeCandidateAssessor | None = None,
    score_combiner: ScoreCombiner | None = None,
) -> SiteFiles:
    return SiteFilesBuilder(
        thresholds=THRESHOLDS,
        model_file=MODEL_FILE,
        graph_layout=graph_layout or FakeGraphLayout(),
        read_screenshot_png=build_screenshot_store().read_screenshot_png,
        pipeline_version=PIPELINE_VERSION,
        candidate_assessor=candidate_assessor or build_candidate_assessor(),
        registrable_name_finder=FakeRegistrableDomainNameFinder(),
        score_combiner=score_combiner,
    ).build(
        snapshot or build_site_snapshot(),
        published_screenshot_file_names=frozenset(),
        write_screenshot_png=_discard_screenshot,
    )


def _discard_screenshot(file_name: str, png_bytes: bytes) -> None: ...


def file_model[T: contract.ContractModel](
    file_name: str, model_type: type[T], files: SiteFiles | None = None
) -> T:
    model = (files or build_files()).model_by_file_name[file_name]
    assert isinstance(model, model_type)
    return model


def overview() -> contract.OverviewFile:
    return file_model("overview.json", contract.OverviewFile)


def candidate_by_id() -> dict[str, contract.CandidateRecord]:
    candidates = file_model("candidates.json", contract.CandidatesFile)
    return {record.candidate_id: record for record in candidates.candidates}


def test_overview_totals() -> None:
    assert overview().totals == contract.OverviewTotals(
        candidates=5,
        high=2,
        medium=2,
        low=1,
        phishing_signs=2,
        probably_legitimate=1,
        unclear=2,
        new_24h=2,
        high_24h=1,
        brands_targeted=3,
        campaigns=1,
        reported_urls_24h=2,
        certificates_24h=11_530,
        by_registrable_domain_name=contract.RegistrableDomainNameCounts(
            registrable_domain_names=5, high=2, medium=2, low=1
        ),
    )


def test_overview_daily_counts_cover_the_30_days_up_to_the_snapshot() -> None:
    daily = overview().daily
    daily_by_date = {count.date: count for count in daily}

    assert [count.date for count in daily] == [TODAY - timedelta(days=offset) for offset in range(29, -1, -1)]
    assert daily_by_date[TODAY] == contract.DailyCount(
        date=TODAY, candidates=1, high=1, medium=0, low=0, reported_urls=2, certificates=11_030
    )
    assert daily_by_date[date(2026, 12, 8)] == contract.DailyCount(
        date=date(2026, 12, 8), candidates=1, high=0, medium=1, low=0, reported_urls=0, certificates=500
    )
    assert daily_by_date[date(2026, 12, 7)].reported_urls == 1
    assert daily_by_date[date(2026, 12, 6)].high == 1
    assert daily_by_date[date(2026, 11, 29)].medium == 1
    assert daily_by_date[date(2026, 11, 29)].reported_urls == 1
    assert sum(count.candidates for count in daily) == 4


def test_overview_breakdowns() -> None:
    file = overview()

    assert [(count.brand_id, count.candidates, count.high, count.new_24h) for count in file.by_brand] == [
        (MAPLE.id, 3, 2, 2),
        (AURORA.id, 1, 0, 0),
        (POLAR.id, 1, 0, 0),
    ]
    assert [(count.match_kind, count.candidates) for count in file.by_match_kind] == [
        (MatchKind.COMBO, 2),
        (MatchKind.TYPO, 1),
        (MatchKind.HOMOGLYPH, 1),
        (MatchKind.BRAND_IN_SUBDOMAIN, 1),
        (MatchKind.TLD_SWAP, 0),
        (MatchKind.INSERTION, 0),
        (MatchKind.FEED_TARGET, 0),
    ]
    assert [(count.source, count.candidates) for count in file.by_source] == [
        (SightingSource.CERTIFICATE_STREAM, 3),
        (SightingSource.PHISHUNT, 1),
        (SightingSource.OPENPHISH, 1),
        (SightingSource.PHISHTANK, 1),
        (SightingSource.PHISHING_DATABASE, 1),
        (SightingSource.CRT_SH, 0),
        (SightingSource.CERTIFICATE_BACKFILL, 0),
    ]
    assert [(count.tld, count.candidates) for count in file.by_tld] == [("test", 4), ("com", 1)]


def test_overview_score_histogram_and_newest_high() -> None:
    file = overview()

    filled = {
        index: bucket.candidates for index, bucket in enumerate(file.score_histogram) if bucket.candidates
    }
    assert filled == {6: 1, 12: 1, 14: 1, 17: 1, 18: 1}
    assert (file.score_histogram[0].bucket_start, file.score_histogram[0].bucket_end) == (0.0, 0.05)
    assert (file.score_histogram[-1].bucket_start, file.score_histogram[-1].bucket_end) == (0.95, 1.0)
    assert [summary.candidate_id for summary in file.newest_high] == [COMBO_ID, HOMOGLYPH_ID]
    assert [summary.assessment_outcome for summary in file.newest_high] == [
        AssessmentOutcome.PHISHING_SIGNS,
        AssessmentOutcome.UNCLEAR,
    ]
    assert file.newest_high[0].display_domain_name == "mapleridgebank-login[.]test"
    assert file.newest_high[1].display_domain_name == "m\N{CYRILLIC SMALL LETTER A}pleridgebank[.]test"


def test_candidates_are_highest_score_first() -> None:
    candidates = file_model("candidates.json", contract.CandidatesFile).candidates

    assert [record.candidate_id for record in candidates] == [
        COMBO_ID,
        HOMOGLYPH_ID,
        FEED_ID,
        TYPO_ID,
        SUBDOMAIN_ID,
    ]
    assert [record.risk_level for record in candidates] == [
        RiskLevel.HIGH,
        RiskLevel.HIGH,
        RiskLevel.MEDIUM,
        RiskLevel.MEDIUM,
        RiskLevel.LOW,
    ]


def test_a_candidate_record_carries_its_reasons_counts_and_evidence() -> None:
    record = candidate_by_id()[COMBO_ID]

    assert record.display_domain_name == "mapleridgebank-login[.]test"
    assert not record.is_internationalized
    assert record.matched_text == "mapleridgebank"
    assert [(reason.feature, reason.contribution) for reason in record.reasons] == [
        ("brand_with_phishing_word", 0.9),
        ("name_entropy", -0.5),
        ("domain_age_days", 0.4123),
        ("has_login_form", 0.3),
        ("reported_by_feed", 0.2),
        ("hyphen_count", -0.1),
    ]
    assert record.sources == [SightingSource.CERTIFICATE_STREAM, SightingSource.PHISHUNT]
    assert (record.sighting_count, record.reported_url_count) == (5, 1)
    assert record.example_urls == ["hxxps://mapleridgebank-login[.]test/"]
    assert record.sightings_by_day == [contract.DayCount(date=TODAY, count=2)]
    assert record.campaign_id == MAPLE_CAMPAIGN.campaign_id
    assert record.registration == contract.RegistrationFacts(
        registered_on=TODAY - timedelta(days=2), registrar="Example Registrar Inc.", age_days=2
    )
    assert record.hosting == contract.HostingFacts(asn=64500, asn_name="Example Hosting", country="CA")
    assert record.certificate == contract.CertificateFacts(
        issuer="Example CA", not_before=COMBO_NEWER_CERTIFICATE.not_before, san_count=2
    )
    assert record.page == contract.PageFacts(
        title="Sign in | mapleridgebank-login[.]test",
        has_login_form=True,
        destination=contract.PageDestinationFacts(
            kind=PageDestinationKind.OWN_SITE, display_host="mapleridgebank-login[.]test"
        ),
        form_targets=[
            contract.PageSiteFacts(
                kind=PageDestinationKind.BRAND_SITE, display_host="secure[.]mapleridgebank[.]test"
            ),
            contract.PageSiteFacts(
                kind=PageDestinationKind.OWN_SITE, display_host="mapleridgebank-login[.]test"
            ),
        ],
        code=contract.PageCodeFacts(
            signs=[PageCodeSign.SENDS_TO_CHAT_APP, PageCodeSign.BLOCKS_RIGHT_CLICK],
            loaded_from=[
                contract.PageSiteFacts(
                    kind=PageDestinationKind.BRAND_SITE, display_host="www[.]mapleridgebank[.]test"
                ),
                contract.PageSiteFacts(
                    kind=PageDestinationKind.OTHER_SITE, display_host="cdn[.]example[.]net"
                ),
            ],
            loaded_from_count=2,
        ),
        brand_match=contract.BrandMatchFacts(brand_id=MAPLE.id, similarity=0.9123),
        screenshot=f"screenshots/{COMBO_CAPTURE_ID}.png",
        captured_at=NOW - timedelta(minutes=30),
        urlscan_result_url=COMBO_URLSCAN_RESULT,
    )
    assert record.regulator_warning_ids == [RECENT_WARNING.warning_id]


def test_candidate_records_without_evidence_or_links() -> None:
    record_by_id = candidate_by_id()
    homoglyph = record_by_id[HOMOGLYPH_ID]
    feed = record_by_id[FEED_ID]
    subdomain = record_by_id[SUBDOMAIN_ID]

    assert homoglyph.is_internationalized
    assert homoglyph.sightings_by_day == [
        contract.DayCount(date=date(2026, 12, 6), count=1),
        contract.DayCount(date=date(2026, 12, 8), count=2),
    ]
    assert homoglyph.certificate == contract.CertificateFacts(
        issuer="Demo Trust Services", not_before=NOW - timedelta(days=3, hours=1), san_count=1
    )
    assert (homoglyph.registration, homoglyph.hosting, homoglyph.example_urls) == (None, None, [])
    assert feed.example_urls == [
        "hxxps://polarpay-verify[.]example[.]com/login",
        "hxxp://polarpay-verify[.]example[.]com/verify?id=1",
    ]
    assert feed.reported_url_count == 2
    assert feed.campaign_id is None
    assert feed.page is not None
    assert feed.page.urlscan_result_url is None
    assert feed.page.destination == contract.PageDestinationFacts(
        kind=PageDestinationKind.BRAND_SITE, display_host="www[.]polarpay[.]test"
    )
    assert homoglyph.page is not None
    assert homoglyph.page.destination is None
    assert feed.regulator_warning_ids == [OLDER_WARNING.warning_id]
    assert subdomain.sightings_by_day == [contract.DayCount(date=date(2026, 12, 4), count=1)]
    assert (subdomain.registration, subdomain.hosting, subdomain.certificate, subdomain.page) == (
        None,
        None,
        None,
        None,
    )


def test_campaigns_keep_only_published_members_and_the_signals_they_share() -> None:
    campaigns = file_model("campaigns.json", contract.CampaignsFile).campaigns

    assert len(campaigns) == 1
    campaign = campaigns[0]
    assert campaign.campaign_id == MAPLE_CAMPAIGN.campaign_id
    assert campaign.label == "Maple Ridge Bank · 2 domains"
    assert campaign.candidate_ids == sorted([COMBO_ID, HOMOGLYPH_ID])
    assert campaign.candidate_count == 2
    assert campaign.brand_ids == [MAPLE.id]
    assert (campaign.max_risk_score, campaign.risk_level) == (0.93, RiskLevel.HIGH)
    assert (campaign.first_seen_at, campaign.last_seen_at) == (
        NOW - timedelta(days=3),
        NOW - timedelta(hours=1),
    )
    assert [(signal.kind, signal.value, signal.candidate_count) for signal in campaign.shared_signals] == [
        (SignalKind.IP, "192[.]0[.]2[.]10", 2),
        (SignalKind.PAGE_TITLE, "mapleridgebank-login[.]test | sign in", 2),
    ]


def test_graph_places_each_campaigns_candidates_and_signals() -> None:
    graph = file_model("graph.json", contract.GraphFile)

    candidate_nodes = [node for node in graph.nodes if node.kind == "candidate"]
    signal_nodes = [node for node in graph.nodes if node.kind == "signal"]
    assert [node.id for node in candidate_nodes] == sorted([COMBO_ID, HOMOGLYPH_ID])
    assert {node.id: node.size for node in candidate_nodes} == {COMBO_ID: 9.44, HOMOGLYPH_ID: 9.04}
    assert [(node.signal_kind, node.label, node.size) for node in signal_nodes] == [
        (SignalKind.IP, "192[.]0[.]2[.]10", 3.0),
        (SignalKind.PAGE_TITLE, "mapleridgebank-login[.]test | sign in", 3.0),
    ]
    node_id_by_kind = {signal.kind: signal.node_id for signal in MAPLE_CAMPAIGN.shared_signals}
    assert [node.id for node in signal_nodes] == [
        node_id_by_kind[SignalKind.IP],
        node_id_by_kind[SignalKind.PAGE_TITLE],
    ]
    assert [(node.x, node.y) for node in graph.nodes] == [
        (-0.9, 0.25),
        (-0.8, 0.25),
        (-0.7, 0.25),
        (-0.6, 0.25),
    ]
    assert all(node.campaign_id == MAPLE_CAMPAIGN.campaign_id for node in graph.nodes)
    assert len(graph.edges) == 4
    assert {edge.source for edge in graph.edges} == {COMBO_ID, HOMOGLYPH_ID}


def test_graph_leaves_out_nodes_the_layout_did_not_place_and_their_links() -> None:
    node_id_by_kind = {signal.kind: signal.node_id for signal in MAPLE_CAMPAIGN.shared_signals}
    layout = FakeGraphLayout(
        left_out_node_ids=frozenset({HOMOGLYPH_ID}),
        unplaceable_node_ids=frozenset({node_id_by_kind[SignalKind.IP]}),
    )

    graph = file_model("graph.json", contract.GraphFile, build_files(graph_layout=layout))

    assert [node.id for node in graph.nodes] == [COMBO_ID, node_id_by_kind[SignalKind.PAGE_TITLE]]
    assert [(edge.source, edge.target) for edge in graph.edges] == [
        (COMBO_ID, node_id_by_kind[SignalKind.PAGE_TITLE])
    ]
    assert layout.laid_out_campaigns[0][0].candidate_ids == frozenset({COMBO_ID, HOMOGLYPH_ID})


def test_brands_count_their_published_candidates() -> None:
    brands = file_model("brands.json", contract.BrandsFile).brands

    assert [(record.brand_id, record.candidates, record.high, record.new_24h) for record in brands] == [
        (MAPLE.id, 3, 2, 2),
        (AURORA.id, 1, 0, 0),
        (POLAR.id, 1, 0, 0),
    ]
    maple = brands[0]
    assert maple.official_domain_names == ["mapleridge.example", "mapleridgebank.test"]
    assert maple.last_seen_at == NOW - timedelta(hours=1)
    assert len(maple.daily) == contract.WINDOW_DAYS
    assert {count.date: count.count for count in maple.daily if count.count} == {
        date(2026, 12, 6): 1,
        date(2026, 12, 8): 1,
        TODAY: 1,
    }
    assert sum(count.count for count in brands[1].daily) == 0


def test_each_candidate_record_carries_its_assessment_with_every_detail_defanged() -> None:
    record_by_id = candidate_by_id()
    subdomain = record_by_id[SUBDOMAIN_ID].assessment

    assert subdomain == contract.AssessmentRecord(
        outcome=AssessmentOutcome.PROBABLY_LEGITIMATE,
        reasons=[
            contract.AssessmentReasonRecord(
                kind=AssessmentReasonKind.BRAND_ONLY_IN_SUBDOMAIN,
                points_to=AssessmentOutcome.PROBABLY_LEGITIMATE,
                detail="The brand appears only in a subdomain of secure-portal[.]test",
            ),
            contract.AssessmentReasonRecord(
                kind=AssessmentReasonKind.LONG_REGISTERED,
                points_to=AssessmentOutcome.PROBABLY_LEGITIMATE,
                detail="Registered on 2019-04-02, 7 years before we first saw it",
            ),
        ],
    )
    assert [reason.points_to for reason in record_by_id[FEED_ID].assessment.reasons] == [
        AssessmentOutcome.PHISHING_SIGNS,
        AssessmentOutcome.UNCLEAR,
    ]
    assert record_by_id[TYPO_ID].assessment.outcome is AssessmentOutcome.UNCLEAR


def test_the_assessor_sees_each_published_candidate_once_with_its_evidence_and_warnings() -> None:
    assessor = build_candidate_assessor()
    snapshot = build_site_snapshot()

    build_files(snapshot, candidate_assessor=assessor)

    call_by_name = {call.domain_name: call for call in assessor.calls}
    assert len(assessor.calls) == len(call_by_name) == 5
    assert call_by_name[COMBO_NAME].brand == MAPLE
    assert call_by_name[COMBO_NAME].evidence == snapshot.evidence_by_candidate_id[COMBO_ID]
    assert [name for name, call in call_by_name.items() if call.is_named_in_regulator_warning] == [
        COMBO_NAME,
        FEED_NAME,
    ]


def test_regulator_warnings_are_newest_first_with_the_candidates_they_name() -> None:
    warnings = file_model("regulator-warnings.json", contract.RegulatorWarningsFile).warnings

    assert [warning.warning_id for warning in warnings] == [
        RECENT_WARNING.warning_id,
        OLDER_WARNING.warning_id,
    ]
    assert warnings[0].title == "Maple Ridge Bank imitator at mapleridgebank-login[.]test"
    assert warnings[0].url == str(RECENT_WARNING.url)
    assert warnings[0].named_domain_names == ["mapleridgebank-login[.]test"]
    assert warnings[0].candidate_ids == [COMBO_ID]
    assert warnings[1].named_domain_names == ["www[.]polarpay-verify[.]example[.]com"]
    assert warnings[1].candidate_ids == [FEED_ID]


def test_pipeline_health_reports_jobs_vpn_sandbox_stream_and_storage() -> None:
    health = file_model("pipeline-health.json", contract.PipelineHealthFile)

    assert [(job.name, job.state) for job in health.jobs] == [
        ("collect-feeds", JobState.FAILED),
        ("score-candidates", JobState.RUNNING),
    ]
    collect = health.jobs[0]
    assert (collect.duration_seconds, collect.items) == (2.5, 0)
    assert collect.message == "Fetch failed for hxxps://polarpay-verify[.]example[.]com/login"
    assert (health.jobs[1].last_finished_at, health.jobs[1].duration_seconds) == (None, None)
    assert (health.vpn.status, health.vpn.exit_city, health.vpn.exit_country) == ("up", "Montreal", "Canada")
    assert [check.name for check in health.vpn.preflight.checks] == ["Tunnel up", "Mullvad exit"]
    assert (health.sandbox.enabled, health.sandbox.reason, health.sandbox.captures_24h) == (
        False,
        "tests failing",
        3,
    )
    assert not health.sandbox.preflight.passed
    assert health.certificate_stream == contract.CertificateStreamStatus(
        connected=True, certificates_per_minute=1100.0, bandwidth_mbps=4.32, last_certificate_at=NOW
    )
    assert health.storage == contract.StorageStatus(data_bytes=1_000, disk_free_bytes=2_000)


def test_manifest_lists_every_catalog_source_with_its_latest_fetch(caplog: pytest.LogCaptureFixture) -> None:
    manifest = file_model("manifest.json", contract.SiteManifest)

    assert manifest.model_version == MODEL_VERSION
    assert [source.id for source in manifest.sources] == [source.source_id for source in SOURCE_CATALOG]
    source_by_id = {source.id: source for source in manifest.sources}
    assert (source_by_id["phishunt"].last_status, source_by_id["phishunt"].item_count) == (
        SourceState.OK,
        812,
    )
    assert source_by_id["phishunt"].last_fetched_at == NOW - timedelta(minutes=20)
    assert source_by_id["openphish"].last_status == SourceState.FAILED
    assert (source_by_id["rdap"].last_status, source_by_id["rdap"].last_fetched_at) == (
        SourceState.NEVER,
        None,
    )
    assert "mystery_feed" not in source_by_id
    assert "mystery_feed" in caplog.text


def build_combined_files() -> SiteFiles:
    """The example snapshot with a combiner that lowers three names, one of them after raising it."""
    quoting = make_fake_signal(
        ScoreSignalKind.BRAND_PROTECTION_REGISTRAR, "Held like mapleridgebank-login.test by a registrar"
    )
    raising = make_fake_signal(ScoreSignalKind.REPORTED_BY_FEED)
    combiner = FakeScoreCombiner(
        {
            COMBO_NAME: [quoting],
            SUBDOMAIN_NAME: [raising, quoting],
            HOMOGLYPH_NAME: [make_fake_signal(ScoreSignalKind.LONG_REGISTERED)],
        }
    )
    return build_files(score_combiner=combiner)


def test_without_a_score_combiner_no_candidate_carries_a_combined_score() -> None:
    files = build_files()

    assert all(record.combined_score is None for record in candidate_by_id().values())
    assert "combined-score.json" not in files.model_by_file_name
    assert "combined-score.json" not in file_model("manifest.json", contract.SiteManifest, files).files


def test_a_candidate_shows_how_its_score_was_reached_with_each_detail_defanged() -> None:
    files = build_combined_files()

    records = file_model("candidates.json", contract.CandidatesFile, files).candidates
    combo = next(record for record in records if record.candidate_id == COMBO_ID)
    assert combo.combined_score == contract.CombinedScoreRecord(
        name_score=0.93,
        name_level=RiskLevel.HIGH,
        start_log_odds=NAME_LOG_ODDS_LIMIT,
        signals=[
            contract.ScoreSignalRecord(
                kind=ScoreSignalKind.BRAND_PROTECTION_REGISTRAR,
                push=FAKE_PUSH_BY_KIND[ScoreSignalKind.BRAND_PROTECTION_REGISTRAR],
                detail="Held like mapleridgebank-login[.]test by a registrar",
            )
        ],
    )
    assert (combo.risk_score, combo.risk_level) == (0.4013, RiskLevel.MEDIUM)
    assert [reason.feature for reason in combo.reasons][:1] == ["brand_with_phishing_word"]
    assert [record.candidate_id for record in records] == [
        FEED_ID,
        TYPO_ID,
        HOMOGLYPH_ID,
        COMBO_ID,
        SUBDOMAIN_ID,
    ]


def test_levels_everywhere_come_from_the_combined_scores_cut_offs() -> None:
    files = build_combined_files()

    totals = file_model("overview.json", contract.OverviewFile, files).totals
    assert (totals.high, totals.medium, totals.low) == (3, 2, 0)
    (campaign,) = file_model("campaigns.json", contract.CampaignsFile, files).campaigns
    assert (campaign.max_risk_score, campaign.risk_level) == (0.548, RiskLevel.HIGH)
    assert THRESHOLDS.level_for(campaign.max_risk_score) is RiskLevel.LOW
    maple = next(
        brand
        for brand in file_model("brands.json", contract.BrandsFile, files).brands
        if brand.brand_id == MAPLE.id
    )
    assert maple.high == 2


def test_combined_score_json_gives_the_cut_offs_the_limit_and_every_signals_push_and_count() -> None:
    files = build_combined_files()

    combined_score_file = file_model("combined-score.json", contract.CombinedScoreFile, files)
    assert combined_score_file.generated_at == NOW
    assert combined_score_file.thresholds == contract.Thresholds(
        high=FAKE_COMBINED_THRESHOLDS.high, medium=FAKE_COMBINED_THRESHOLDS.medium
    )
    assert combined_score_file.name_log_odds_limit == NAME_LOG_ODDS_LIMIT
    assert [signal.kind for signal in combined_score_file.signals] == list(ScoreSignalKind)
    count_by_kind = {signal.kind: signal.candidates for signal in combined_score_file.signals}
    assert count_by_kind[ScoreSignalKind.BRAND_PROTECTION_REGISTRAR] == 2
    assert count_by_kind[ScoreSignalKind.REPORTED_BY_FEED] == 1
    assert count_by_kind[ScoreSignalKind.LONG_REGISTERED] == 1
    assert sum(count_by_kind.values()) == 4
    assert {signal.kind: signal.push for signal in combined_score_file.signals} == FAKE_PUSH_BY_KIND
    manifest_files = file_model("manifest.json", contract.SiteManifest, files).files
    assert manifest_files.index("combined-score.json") == manifest_files.index("pipeline-health.json") - 1


def test_each_candidate_names_its_registrable_domain_name_defanged_and_the_overview_counts_by_it() -> None:
    files = build_files()

    records = file_model("candidates.json", contract.CandidatesFile, files).candidates
    registrable_by_id = {record.candidate_id: record.registrable_domain_name for record in records}
    assert registrable_by_id[SUBDOMAIN_ID] == "secure-portal[.]test"
    assert registrable_by_id[COMBO_ID] == "mapleridgebank-login[.]test"
    totals = file_model("overview.json", contract.OverviewFile, files).totals
    assert totals.by_registrable_domain_name == contract.RegistrableDomainNameCounts(
        registrable_domain_names=5, high=2, medium=2, low=1
    )
