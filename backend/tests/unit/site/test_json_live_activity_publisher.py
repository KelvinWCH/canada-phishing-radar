import json
import os
import stat
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

import pytest

from phishing_radar.brands.models.brand import BrandId
from phishing_radar.candidates.models.candidate import candidate_id_for
from phishing_radar.candidates.models.sighting import Sighting, SightingSource
from phishing_radar.certificates.models.certificate_stream_minute import (
    CertificateStreamMinute,
    minute_start_of,
)
from phishing_radar.certificates.models.live_activity import LiveActivity
from phishing_radar.certificates.models.lookalike_sighting import LookalikeSighting
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.models.lookalike_match import LookalikeMatch, MatchKind
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskScore, ScoreReason
from phishing_radar.site import contract
from phishing_radar.site.json_live_activity_publisher import JsonLiveActivityPublisher
from tests.examples.site_snapshot_examples import (
    COMBO_NAME,
    HOMOGLYPH_NAME,
    MAPLE,
    POLAR,
    UNKNOWN_BRAND_NAME,
)

GENERATED_AT: Final = datetime(2026, 12, 9, 5, 11, 52, tzinfo=UTC)
FEED_STYLE_NAME: Final = DomainName("polarpay-verify.example.com")


def _lookalike_sighting(domain_name: DomainName, brand_id: BrandId, seconds_ago: int) -> LookalikeSighting:
    return LookalikeSighting(
        sighting=Sighting(
            domain_name=domain_name,
            source=SightingSource.CERTIFICATE_STREAM,
            seen_at=GENERATED_AT - timedelta(seconds=seconds_ago),
        ),
        lookalike_match=LookalikeMatch(
            domain_name=domain_name,
            brand_id=brand_id,
            match_kind=MatchKind.COMBO,
            matched_text="lookalike",
            similarity_ratio=0.9,
        ),
    )


def _activity(*, generated_at: datetime = GENERATED_AT, certificate_count: int = 8_000) -> LiveActivity:
    current_minute = minute_start_of(generated_at)
    return LiveActivity(
        generated_at=generated_at,
        stream_minutes=tuple(
            CertificateStreamMinute(
                minute_start=current_minute - timedelta(minutes=2 - index),
                certificate_count=certificate_count + index,
                candidate_certificate_count=index,
            )
            for index in range(3)
        ),
        newest_sightings=(
            _lookalike_sighting(HOMOGLYPH_NAME, MAPLE.id, 4),
            _lookalike_sighting(UNKNOWN_BRAND_NAME, BrandId("ghostbank"), 30),
            _lookalike_sighting(COMBO_NAME, MAPLE.id, 75),
            _lookalike_sighting(FEED_STYLE_NAME, POLAR.id, 140),
        ),
    )


def _publisher(folder: Path) -> JsonLiveActivityPublisher:
    return JsonLiveActivityPublisher(live_activity_folder=folder, brands=[MAPLE, POLAR])


def _read(folder: Path) -> contract.LiveActivityFile:
    return contract.LiveActivityFile.model_validate_json((folder / "live.json").read_text("utf-8"))


def test_writes_live_json_with_finished_minutes_oldest_first_and_the_current_minute_apart(
    tmp_path: Path,
) -> None:
    _publisher(tmp_path).publish(_activity())

    live = _read(tmp_path)
    assert live.schema_version == contract.SCHEMA_VERSION
    assert live.generated_at == GENERATED_AT
    assert [(minute.minute_start.minute, minute.certificates) for minute in live.finished_minutes] == [
        (9, 8_000),
        (10, 8_001),
    ]
    assert live.current_minute == contract.MinuteCount(
        minute_start=datetime(2026, 12, 9, 5, 11, tzinfo=UTC), certificates=8_002, candidate_certificates=2
    )


def test_each_sighting_has_its_defanged_name_candidate_id_and_brand_name(tmp_path: Path) -> None:
    _publisher(tmp_path).publish(_activity())

    sightings = _read(tmp_path).newest_sightings
    assert [
        (record.display_domain_name, record.candidate_id, record.brand_display_name) for record in sightings
    ] == [
        (
            "m\N{CYRILLIC SMALL LETTER A}pleridgebank[.]test",
            candidate_id_for(HOMOGLYPH_NAME),
            "Maple Ridge Bank",
        ),
        ("mapleridgebank-login[.]test", candidate_id_for(COMBO_NAME), "Maple Ridge Bank"),
        ("polarpay-verify[.]example[.]com", candidate_id_for(FEED_STYLE_NAME), "PolarPay"),
    ]
    assert sightings[0].seen_at == GENERATED_AT - timedelta(seconds=4)
    assert {record.match_kind for record in sightings} == {MatchKind.COMBO}


def test_an_unscored_sighting_has_no_score_level_or_reasons(tmp_path: Path) -> None:
    _publisher(tmp_path).publish(_activity())

    first = _read(tmp_path).newest_sightings[0]
    assert (first.risk_score, first.risk_level, first.reasons) == (None, None, [])


def test_a_scored_sighting_has_its_score_level_and_three_largest_reasons(tmp_path: Path) -> None:
    reasons = (
        ScoreReason(feature="name_length", label="Name is 26 characters", contribution=0.3),
        ScoreReason(feature="top_level_domain", label="Ends in .test", contribution=-0.9),
        ScoreReason(feature="hyphen_count", label="1 hyphen", contribution=0.05),
        ScoreReason(
            feature="phishing_word_count", label="1 phishing word, like 'login'", contribution=1.23456
        ),
    )
    activity = _activity()
    first = replace(
        activity.newest_sightings[0],
        risk_score=RiskScore(
            candidate_id=candidate_id_for(HOMOGLYPH_NAME),
            value=0.87,
            level=RiskLevel.HIGH,
            reasons=reasons,
            model_version="risk-model-v1",
            scored_at=GENERATED_AT,
        ),
    )
    _publisher(tmp_path).publish(replace(activity, newest_sightings=(first, *activity.newest_sightings[1:])))

    record = _read(tmp_path).newest_sightings[0]
    assert (record.risk_score, record.risk_level) == (0.87, RiskLevel.HIGH)
    assert [(reason.feature, reason.contribution) for reason in record.reasons] == [
        ("phishing_word_count", 1.2346),
        ("top_level_domain", -0.9),
        ("name_length", 0.3),
    ]


def test_reason_labels_are_defanged(tmp_path: Path) -> None:
    activity = _activity()
    first = replace(
        activity.newest_sightings[0],
        risk_score=RiskScore(
            candidate_id=candidate_id_for(HOMOGLYPH_NAME),
            value=0.5,
            level=RiskLevel.MEDIUM,
            reasons=(
                ScoreReason(
                    feature="top_level_domain", label="Looks like login.example.com", contribution=0.2
                ),
            ),
            model_version="risk-model-v1",
            scored_at=GENERATED_AT,
        ),
    )
    _publisher(tmp_path).publish(replace(activity, newest_sightings=(first,)))

    assert _read(tmp_path).newest_sightings[0].reasons[0].label == "Looks like login[.]example[.]com"


def test_no_name_appears_in_a_form_a_browser_would_follow(tmp_path: Path) -> None:
    _publisher(tmp_path).publish(_activity())

    text = (tmp_path / "live.json").read_text("utf-8")
    names = (HOMOGLYPH_NAME, COMBO_NAME, FEED_STYLE_NAME, UNKNOWN_BRAND_NAME)
    for domain_name in names:
        assert domain_name.value not in text
        assert domain_name.unicode_form not in text
    assert "ghostbank" not in text
    assert "http" not in text


def test_replaces_the_file_whole_readable_by_everyone_with_no_temporary_file_left(tmp_path: Path) -> None:
    folder = tmp_path / "site-live"
    publisher = _publisher(folder)

    publisher.publish(_activity())
    publisher.publish(_activity(generated_at=GENERATED_AT + timedelta(seconds=10), certificate_count=9_000))

    assert [path.name for path in folder.iterdir()] == ["live.json"]
    assert _read(folder).current_minute.certificates == 9_002
    assert stat.S_IMODE((folder / "live.json").stat().st_mode) == 0o644
    assert json.loads((folder / "live.json").read_text("utf-8"))["generated_at"] == "2026-12-09T05:12:02Z"


def test_a_folder_that_cannot_be_made_raises_an_os_error(tmp_path: Path) -> None:
    blocker = tmp_path / "site-live"
    blocker.write_text("not a folder", "utf-8")

    with pytest.raises(OSError):  # noqa: PT011
        _publisher(blocker).publish(_activity())


@pytest.mark.skipif(os.name != "posix" or os.geteuid() == 0, reason="root can write into a read-only folder")
def test_a_failed_publish_keeps_the_previous_file(tmp_path: Path) -> None:
    publisher = _publisher(tmp_path)
    publisher.publish(_activity())
    previous = (tmp_path / "live.json").read_bytes()
    tmp_path.chmod(0o555)
    try:
        with pytest.raises(PermissionError):
            publisher.publish(_activity(generated_at=GENERATED_AT + timedelta(seconds=10)))
    finally:
        tmp_path.chmod(0o755)

    assert (tmp_path / "live.json").read_bytes() == previous
    assert [path.name for path in tmp_path.iterdir()] == ["live.json"]
