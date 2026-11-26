import json
import re
from collections.abc import Callable, Iterator
from dataclasses import replace
from datetime import timedelta
from functools import cache
from pathlib import Path
from typing import Final

import pytest

from phishing_radar.assessments.rule_based_candidate_assessor import RuleBasedCandidateAssessor
from phishing_radar.campaigns.models.campaign import Campaign, CampaignId, SharedSignal, SignalKind
from phishing_radar.certificates.models.certificate import Certificate
from phishing_radar.common.models.job_run import JobRun, JobState
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.evidence import Evidence, HostingRecord, PageRecord, RegistrationRecord
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.regulators.models.regulator_warning import RegulatorWarning, RegulatorWarningKind
from phishing_radar.scoring.models.risk_score import ScoreReason
from phishing_radar.scoring.risk_feature_name_variant_maker import RiskFeatureNameVariantMaker
from phishing_radar.scoring.risk_features import RiskFeatures
from phishing_radar.scoring.rule_based_risk_model import RuleBasedRiskModel
from phishing_radar.scoring.rule_based_score_combiner import RuleBasedScoreCombiner
from phishing_radar.site import contract
from phishing_radar.site.candidate_details_files import candidate_details_file_name
from phishing_radar.site.interfaces.site_publisher import SiteSnapshot
from phishing_radar.site.json_site_publisher import JsonSitePublisher
from phishing_radar.site.source_catalog import SOURCE_CATALOG
from phishing_radar.vpn.models.preflight_report import PreflightCheck, PreflightReport
from tests.examples.site_snapshot_examples import (
    COMBO_URLSCAN_RESULT,
    FEED_ID,
    MODEL_FILE,
    NOW,
    PIPELINE_VERSION,
    THRESHOLDS,
    TODAY,
    TYPO,
    TYPO_ID,
    TYPO_NAME,
    FakeGraphLayout,
    build_screenshot_store,
    build_site_snapshot,
    make_risk_score,
)
from tests.fakes.fake_clock import FakeClock

_LINK_PATTERN: Final = re.compile(r"https?://", re.IGNORECASE)
TYPO_URL: Final = Url.parse("https://rnapleridgebank.test/signin")
HOSTILE_WARNING: Final = RegulatorWarning(
    regulator="OSC",
    kind=RegulatorWarningKind.INVESTOR_WARNING,
    title="Fake bank at https://rnapleridgebank.test/signin and 198.51.100.7",
    published_on=TODAY,
    url=TYPO_URL,
    named_domain_names=frozenset({TYPO_NAME}),
)


def build_hostile_snapshot() -> SiteSnapshot:
    """The example snapshot with a suspected name or URL in every free-text field the site shows."""
    snapshot = build_site_snapshot()
    typo = replace(
        TYPO,
        lookalike_match=LookalikeMatch(
            domain_name=TYPO_NAME,
            brand_id=TYPO.lookalike_match.brand_id,
            match_kind=TYPO.lookalike_match.match_kind,
            matched_text="rnapleridgebank.test",
            similarity_ratio=0.9,
        ),
    )
    typo_evidence = Evidence(
        candidate_id=TYPO_ID,
        registration=RegistrationRecord(
            domain_name=TYPO_NAME,
            registered_on=None,
            registrar_name="Registrar of rnapleridgebank.test",
            checked_at=NOW,
        ),
        hosting=HostingRecord(
            candidate_id=TYPO_ID,
            ip=None,
            asn=64501,
            asn_name="Hosting for http://rnapleridgebank.test via 192.0.2.10",
            country_code=None,
            checked_at=NOW,
        ),
        page=PageRecord(
            candidate_id=TYPO_ID,
            captured_at=NOW,
            title="Log in at HTTPS://RNAPLERIDGEBANK.TEST/signin",
            final_url=TYPO_URL,
            has_login_form=True,
            urlscan_result_url=Url.parse("https://urlscan.io/search/#rnapleridgebank.test"),
        ),
    )
    typo_certificate = Certificate(
        fingerprint="d" * 64,
        domain_names=frozenset({TYPO_NAME}),
        issuer_name="Issuer at rnapleridgebank.test",
        not_before=None,
        not_after=None,
        seen_at=NOW - timedelta(hours=20),
    )
    hostile_campaign = Campaign(
        campaign_id=CampaignId("cmp-hostile"),
        candidate_ids=frozenset({TYPO_ID, FEED_ID}),
        shared_signals=(
            SharedSignal(
                kind=SignalKind.REGISTRAR_PATTERN,
                value="rnapleridgebank.test · polarpay-verify.example.com",
                candidate_ids=frozenset({TYPO_ID, FEED_ID}),
            ),
            SharedSignal(
                kind=SignalKind.PAGE_TITLE,
                value="Visit http://polarpay-verify.example.com/login",
                candidate_ids=frozenset({TYPO_ID, FEED_ID}),
            ),
        ),
    )
    reasons = (ScoreReason(feature="looks_like", label="Like rnapleridgebank.test", contribution=0.4),)
    return replace(
        snapshot,
        candidates=tuple(
            typo if candidate.candidate_id == TYPO_ID else candidate for candidate in snapshot.candidates
        ),
        certificates=(*snapshot.certificates, typo_certificate),
        evidence_by_candidate_id={**snapshot.evidence_by_candidate_id, TYPO_ID: typo_evidence},
        risk_score_by_candidate_id={
            **snapshot.risk_score_by_candidate_id,
            TYPO_ID: make_risk_score(TYPO_ID, 0.61, reasons),
        },
        campaigns=(*snapshot.campaigns, hostile_campaign),
        regulator_warnings=(*snapshot.regulator_warnings, HOSTILE_WARNING),
        job_runs=(
            *snapshot.job_runs,
            JobRun(
                job_name="look-up-pages",
                state=JobState.FAILED,
                started_at=NOW - timedelta(minutes=3),
                finished_at=NOW - timedelta(minutes=2),
                item_count=1,
                message="Could not scan https://rnapleridgebank.test/signin at 192.0.2.10",
            ),
        ),
        vpn_preflight=PreflightReport(
            checked_at=NOW,
            checks=(
                PreflightCheck(name="Exit", passed=True, detail="checked with http://rnapleridgebank.test"),
            ),
            exit_city="Montreal",
            exit_country="Canada",
        ),
    )


@cache
def real_assessor() -> RuleBasedCandidateAssessor:
    """The real rules, whose details quote names and page titles, so their defanging is checked too."""
    return RuleBasedCandidateAssessor(PublicSuffixList.load_packaged(), ConfusableSkeleton.load_packaged())


def real_risk_features(snapshot: SiteSnapshot) -> RiskFeatures:
    """The real lexical features for the snapshot's brands, whose labels quote brand and phishing words."""
    return RiskFeatures(snapshot.brands, PublicSuffixList.load_packaged(), ConfusableSkeleton.load_packaged())


def real_name_variant_maker(snapshot: SiteSnapshot) -> RiskFeatureNameVariantMaker:
    """The real name edits, whose names are new suspected names and must appear only defanged too."""
    return RiskFeatureNameVariantMaker(real_risk_features(snapshot), PublicSuffixList.load_packaged())


def with_rule_scores(snapshot: SiteSnapshot, rules: RuleBasedRiskModel) -> SiteSnapshot:
    """The snapshot with each scored candidate scored by ``rules``, so the details explain each score."""
    scored = [
        candidate
        for candidate in snapshot.candidates
        if candidate.candidate_id in snapshot.risk_score_by_candidate_id
    ]
    risk_scores = rules.score(scored, [Evidence(candidate_id=candidate.candidate_id) for candidate in scored])
    return replace(
        snapshot,
        risk_score_by_candidate_id={risk_score.candidate_id: risk_score for risk_score in risk_scores},
    )


def raw_values(snapshot: SiteSnapshot) -> set[str]:
    """Every suspected name, URL and address in the snapshot, in each form a reader could click."""
    domain_names = {candidate.domain_name for candidate in snapshot.candidates}
    urls = {reported_url.url for reported_url in snapshot.reported_urls}
    urls |= {sighting.url for sighting in snapshot.sightings if sighting.url is not None}
    for evidence in snapshot.evidence_by_candidate_id.values():
        if evidence.page is not None and evidence.page.final_url is not None:
            urls.add(evidence.page.final_url)
    for certificate in snapshot.certificates:
        domain_names |= certificate.domain_names
    for warning in snapshot.regulator_warnings:
        domain_names |= warning.named_domain_names
    variant_maker = real_name_variant_maker(snapshot)
    domain_names |= {
        variant.domain_name
        for candidate in snapshot.candidates
        for variant in variant_maker.make_variants(candidate.domain_name)
        if not any(brand.owns(variant.domain_name) for brand in snapshot.brands)
    }
    values = {form for domain_name in domain_names for form in (domain_name.value, domain_name.unicode_form)}
    values |= {str(url) for url in urls}
    values |= {
        str(evidence.hosting.ip)
        for evidence in snapshot.evidence_by_candidate_id.values()
        if evidence.hosting is not None and evidence.hosting.ip is not None
    }
    values |= {"192.0.2.10", "198.51.100.7", "198.51.100.20"}
    return {value.lower() for value in values}


def allowed_links(snapshot: SiteSnapshot) -> set[str]:
    """The only links the site may show: urlscan results, regulators' own pages and source home pages."""
    regulator_pages = {
        str(warning.url) for warning in snapshot.regulator_warnings if warning is not HOSTILE_WARNING
    }
    return {COMBO_URLSCAN_RESULT, *regulator_pages, *(source.home_page_url for source in SOURCE_CATALOG)}


def strings_in(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from strings_in(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings_in(item)


def publish(snapshot: SiteSnapshot, folder: Path) -> dict[str, str]:
    """Publish with the real rules scoring every candidate, so each breakdown and variant is written too."""
    rules = RuleBasedRiskModel(real_risk_features(snapshot), FakeClock(NOW))
    JsonSitePublisher(
        site_data_folder=folder,
        thresholds=THRESHOLDS,
        model_file=MODEL_FILE,
        graph_layout=FakeGraphLayout(),
        read_screenshot_png=build_screenshot_store().read_screenshot_png,
        pipeline_version=PIPELINE_VERSION,
        candidate_assessor=real_assessor(),
        registrable_name_finder=PublicSuffixList.load_packaged(),
        score_combiner=RuleBasedScoreCombiner(PublicSuffixList.load_packaged()),
        risk_model=rules,
        name_variant_maker=real_name_variant_maker(snapshot),
    ).publish(with_rule_scores(snapshot, rules))
    return {path.name: path.read_text("utf-8") for path in sorted(folder.glob("*.json"))}


@pytest.mark.parametrize("build_snapshot", [build_site_snapshot, build_hostile_snapshot])
def test_no_raw_suspected_name_url_or_address_appears_in_any_file(
    tmp_path: Path, build_snapshot: Callable[[], SiteSnapshot]
) -> None:
    snapshot = build_snapshot()
    forbidden_values = raw_values(snapshot)

    text_by_file_name = publish(snapshot, tmp_path)

    assert len(text_by_file_name) == 10 + len(contract.CANDIDATE_DETAILS_FILE_NAMES)
    for file_name, text in text_by_file_name.items():
        texts = [text, *strings_in(json.loads(text))]
        leaks = sorted({value for value in forbidden_values for part in texts if value in part.lower()})
        assert leaks == [], f"{file_name} shows {leaks}"


@pytest.mark.parametrize("build_snapshot", [build_site_snapshot, build_hostile_snapshot])
def test_the_only_links_are_urlscan_results_regulator_pages_and_source_home_pages(
    tmp_path: Path, build_snapshot: Callable[[], SiteSnapshot]
) -> None:
    snapshot = build_snapshot()
    links = allowed_links(snapshot)

    text_by_file_name = publish(snapshot, tmp_path)

    for file_name, text in text_by_file_name.items():
        linked_values = {value for value in strings_in(json.loads(text)) if _LINK_PATTERN.search(value)}
        assert linked_values <= links, f"{file_name} links to {sorted(linked_values - links)}"


def test_a_warning_that_links_to_a_site_it_names_gets_no_link(tmp_path: Path) -> None:
    text_by_file_name = publish(build_hostile_snapshot(), tmp_path)

    warnings = json.loads(text_by_file_name["regulator-warnings.json"])["warnings"]
    hostile = next(warning for warning in warnings if warning["title"].startswith("Fake bank"))
    assert hostile["url"] is None
    assert hostile["title"] == "Fake bank at hxxps://rnapleridgebank[.]test/signin and 198[.]51[.]100[.]7"
    assert hostile["named_domain_names"] == ["rnapleridgebank[.]test"]


def test_assessment_details_quote_suspected_titles_and_names_only_defanged(tmp_path: Path) -> None:
    text_by_file_name = publish(build_hostile_snapshot(), tmp_path)

    candidates = json.loads(text_by_file_name["candidates.json"])["candidates"]
    typo = next(candidate for candidate in candidates if candidate["candidate_id"] == TYPO_ID)
    details = [reason["detail"] for reason in typo["assessment"]["reasons"]]
    assert details == [
        "A securities regulator's warning names this site",
        "The page title \N{LEFT DOUBLE QUOTATION MARK}Log in at hxxpS://RNAPLERIDGEBANK[.]TEST/signin"
        "\N{RIGHT DOUBLE QUOTATION MARK} names rnapleridgebank, not the brand",
        "No registration date for rnapleridgebank[.]test",
    ]


def test_score_signal_details_quote_suspected_names_only_defanged(tmp_path: Path) -> None:
    text_by_file_name = publish(build_hostile_snapshot(), tmp_path)

    candidates = json.loads(text_by_file_name["candidates.json"])["candidates"]
    typo = next(candidate for candidate in candidates if candidate["candidate_id"] == TYPO_ID)
    signals = typo["combined_score"]["signals"]
    assert [signal["kind"] for signal in signals] == [
        "named_in_regulator_warning",
        "shares_with_reported_name",
    ]
    assert all("rnapleridgebank.test" not in signal["detail"] for signal in signals)
    assert json.loads(text_by_file_name["combined-score.json"])["thresholds"] == {
        "high": 0.38,
        "medium": 0.01,
    }


def test_the_details_file_explains_every_score_with_defanged_variants(tmp_path: Path) -> None:
    text_by_file_name = publish(build_hostile_snapshot(), tmp_path)

    candidates = json.loads(text_by_file_name["candidates.json"])["candidates"]
    details = []
    for file_name in contract.CANDIDATE_DETAILS_FILE_NAMES:
        file_details = json.loads(text_by_file_name[file_name])["candidates"]
        assert [detail["candidate_id"] for detail in file_details] == [
            candidate["candidate_id"]
            for candidate in candidates
            if candidate_details_file_name(candidate["candidate_id"]) == file_name
        ]
        details.extend(file_details)
    assert len(details) == len(candidates)
    assert all(detail["score_breakdown"] is not None for detail in details)
    variant_names = [
        variant["display_domain_name"] for detail in details for variant in detail["name_variants"]
    ]
    assert variant_names
    assert all("[.]" in name for name in variant_names)
