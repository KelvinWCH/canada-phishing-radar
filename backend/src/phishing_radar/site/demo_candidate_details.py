import math
import random
import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import Final

from phishing_radar.brands.models.brand import Brand
from phishing_radar.candidates.models.candidate_timeline import TimelineEventKind
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.models.lookalike_match import MatchKind
from phishing_radar.scoring.models.name_variant import NameEditKind
from phishing_radar.scoring.models.risk_score import RiskLevel, RiskThresholds
from phishing_radar.scoring.models.score_breakdown import ContributionScale
from phishing_radar.site import contract
from phishing_radar.site.defanged_free_text import defang_free_text
from phishing_radar.site.defanged_text import defang_domain_name
from phishing_radar.site.demo_visual_checks import build_demo_visual_check

DEMO_MODEL_VERSION: Final = "risk-model-demo"
DEMO_EARLIER_MODEL_VERSION: Final = "rules-v1"
DEMO_BASE_VALUE: Final = -1.85
MISSING_DETAIL_EVERY: Final = 17
NO_BREAKDOWN_EVERY: Final = 13
LEVEL_CHANGE_SHARE: Final = 0.3
CONTRIBUTION_DECIMALS: Final = 4
SCORE_DECIMALS: Final = 4
_MIN_SCORE: Final = 0.002
_MAX_SCORE: Final = 0.998
_PHISHING_WORDS: Final = ("login", "secure", "verify", "account", "update", "online", "refund", "access")
_SUFFIXES_LONGEST_FIRST: Final = (
    "freehost.example",
    "example.com",
    "example.net",
    "example.org",
    "test",
    "example",
    "invalid",
)
_FREE_HOSTING_SUFFIX: Final = "freehost.example"
_DIGITS_FOR_LETTERS: Final = re.compile(r"(?<=[a-z])[01]+(?=[a-z])")
_CONSONANT_RUN: Final = re.compile(r"[b-df-hj-np-tv-z]+")
_VARIANT_SCORE_FACTORS: Final = {
    NameEditKind.REGISTRABLE_DOMAIN_NAME: 0.93,
    NameEditKind.WITHOUT_PHISHING_WORDS: 0.48,
    NameEditKind.WITHOUT_DIGITS_AND_HYPHENS: 0.82,
    NameEditKind.WITHOUT_BRAND_WORD: 0.12,
}


@dataclass(frozen=True, slots=True, kw_only=True)
class _DemoName:
    """A demo candidate's readable name split at its suffix, with what the features read in it."""

    readable: str
    labels: tuple[str, ...]
    suffix_label_count: int
    matched_text: str
    match_kind: MatchKind

    @property
    def own_labels(self) -> tuple[str, ...]:
        return self.labels[: len(self.labels) - self.suffix_label_count]

    def label_start(self, index: int) -> int:
        return sum(len(label) + 1 for label in self.labels[:index])

    def find_words(self) -> list[tuple[str, int]]:
        own_length = sum(len(label) + 1 for label in self.own_labels)
        found: list[tuple[str, int]] = []
        for word in _PHISHING_WORDS:
            start = self.readable.find(word)
            if 0 <= start < own_length:
                found.append((word, start))
        return sorted(found, key=lambda item: item[1])


def build_demo_candidate_details(
    records: Sequence[contract.CandidateRecord],
    warnings: contract.RegulatorWarningsFile,
    *,
    brands: Sequence[Brand],
    thresholds: RiskThresholds,
    generated_at: datetime,
) -> contract.CandidateDetailsFile:
    """The detail of every demo candidate but every 17th, in ``records`` order."""
    published_on_by_warning_id = {warning.warning_id: warning.published_on for warning in warnings.warnings}
    details = [
        _detail(record, published_on_by_warning_id, tuple(brands), thresholds, generated_at)
        for record in records
        if int(record.candidate_id, 16) % MISSING_DETAIL_EVERY != 0
    ]
    return contract.CandidateDetailsFile(generated_at=generated_at, candidates=details)


def _detail(
    record: contract.CandidateRecord,
    published_on_by_warning_id: dict[str, date],
    brands: tuple[Brand, ...],
    thresholds: RiskThresholds,
    generated_at: datetime,
) -> contract.CandidateDetailRecord:
    generator = random.Random(int(record.candidate_id, 16))  # noqa: S311
    name = _demo_name(record)
    has_breakdown = int(record.candidate_id, 16) % NO_BREAKDOWN_EVERY != 0
    return contract.CandidateDetailRecord(
        candidate_id=record.candidate_id,
        score_breakdown=_breakdown(record, name, generator) if has_breakdown else None,
        name_variants=_variants(record, name, brands, thresholds) if has_breakdown else None,
        timeline=_timeline(record, published_on_by_warning_id, generator, generated_at),
        visual_check=build_demo_visual_check(record, brands, generated_at),
    )


def _demo_name(record: contract.CandidateRecord) -> _DemoName:
    readable = record.display_domain_name.replace("[.]", ".")
    suffix = next(suffix for suffix in _SUFFIXES_LONGEST_FIRST if readable.endswith("." + suffix))
    return _DemoName(
        readable=readable,
        labels=tuple(readable.split(".")),
        suffix_label_count=suffix.count(".") + 1,
        matched_text=record.matched_text,
        match_kind=record.match_kind,
    )


def _breakdown(
    record: contract.CandidateRecord, name: _DemoName, generator: random.Random
) -> contract.ScoreBreakdownRecord:
    uncalibrated = min(_MAX_SCORE, max(_MIN_SCORE, record.risk_score + generator.uniform(-0.05, 0.05)))
    raw_value = math.log(uncalibrated / (1 - uncalibrated))
    pushes = _balanced_pushes(_drawn_pushes(name, generator), raw_value - DEMO_BASE_VALUE)
    spans_by_feature = _spans(name)
    labels = _labels(name)
    contributions = [
        contract.FeatureContributionRecord(
            feature=feature,
            label=defang_free_text(labels[feature]),
            contribution=round(push, CONTRIBUTION_DECIMALS),
            spans=spans_by_feature.get(feature, []),
        )
        for feature, push in sorted(pushes.items(), key=lambda item: (-abs(item[1]), item[0]))
    ]
    return contract.ScoreBreakdownRecord(
        model_version=DEMO_MODEL_VERSION,
        scale=ContributionScale.LOG_ODDS,
        base_value=DEMO_BASE_VALUE,
        raw_value=round(
            DEMO_BASE_VALUE + sum(contribution.contribution for contribution in contributions), 4
        ),
        uncalibrated_score=round(uncalibrated, SCORE_DECIMALS),
        score=record.risk_score,
        contributions=contributions,
    )


def _drawn_pushes(name: _DemoName, generator: random.Random) -> dict[str, float]:
    words = name.find_words()
    own_text = "".join(name.own_labels)
    has_brand_word = name.matched_text in name.readable
    is_lookalike = not own_text.isascii()
    risky = {
        "brand_similarity": generator.uniform(0.6, 1.6),
        "phishing_word_count": generator.uniform(0.3, 0.9) if words else -generator.uniform(0.1, 0.3),
        "brand_with_phishing_word": generator.uniform(0.4, 1.0) if words and has_brand_word else 0.0,
        "hyphen_count": generator.uniform(0.05, 0.3) if "-" in own_text else -generator.uniform(0.0, 0.1),
        "digit_count": generator.uniform(0.05, 0.4) if any(c.isdigit() for c in own_text) else 0.0,
        "lookalike_letters": generator.uniform(0.5, 1.2) if is_lookalike else 0.0,
        "mixed_scripts": generator.uniform(0.2, 0.6) if is_lookalike else 0.0,
        "punycode": generator.uniform(0.1, 0.4) if is_lookalike else -generator.uniform(0.0, 0.05),
        "brand_in_subdomain": generator.uniform(0.2, 0.7)
        if name.match_kind is MatchKind.BRAND_IN_SUBDOMAIN
        else 0.0,
        "label_count": generator.uniform(0.1, 0.5)
        if len(name.own_labels) > 1
        else -generator.uniform(0.0, 0.1),
        "top_level_domain": generator.uniform(-0.3, 0.6),
        "free_hosting_suffix": generator.uniform(0.3, 0.8)
        if name.readable.endswith(_FREE_HOSTING_SUFFIX)
        else 0.0,
        "character_substitutions": generator.uniform(0.2, 0.6)
        if _DIGITS_FOR_LETTERS.search(own_text)
        else 0.0,
        "disguised_brand_word": generator.uniform(0.2, 0.5)
        if name.match_kind is MatchKind.HOMOGLYPH
        else 0.0,
    }
    plain = {
        "name_length": -generator.uniform(0.05, 0.35),
        "main_label_length": -generator.uniform(0.05, 0.3),
        "name_entropy": -generator.uniform(0.05, 0.4),
        "vowel_ratio": -generator.uniform(0.02, 0.2),
        "longest_consonant_run": generator.uniform(-0.1, 0.1),
    }
    return {**risky, **plain}


def _balanced_pushes(pushes: dict[str, float], total: float) -> dict[str, float]:
    positive = sum(push for push in pushes.values() if push > 0)
    negative = sum(push for push in pushes.values() if push < 0)
    if total >= positive + negative:
        factor = (total - negative) / positive
        return {feature: push * factor if push > 0 else push for feature, push in pushes.items()}
    factor = (total - positive) / negative
    return {feature: push * factor if push < 0 else push for feature, push in pushes.items()}


def _labels(name: _DemoName) -> dict[str, str]:
    own_text = "".join(name.own_labels)
    words = [word for word, _ in name.find_words()]
    letters = [character for character in own_text if character.isalpha() and character.isascii()]
    vowel_ratio = sum(letter in "aeiou" for letter in letters) / len(letters) if letters else 0.0
    is_lookalike = not own_text.isascii()
    has_brand_word = name.matched_text in name.readable
    return {
        "name_length": f"Name is {len(name.readable)} characters",
        "main_label_length": f"Main label is {len(name.own_labels[-1])} characters",
        "label_count": f"{len(name.labels)} labels in the name",
        "digit_count": _count_text(sum(c.isdigit() for c in own_text), "digit", "digits"),
        "hyphen_count": _count_text(own_text.count("-"), "hyphen", "hyphens"),
        "name_entropy": f"Character entropy {_entropy(own_text.replace('-', '')):.1f} bits",
        "longest_consonant_run": f"{max((len(run) for run in _CONSONANT_RUN.findall(own_text)), default=0)} "
        "consonants in a row",
        "vowel_ratio": f"Vowels are {vowel_ratio:.0%} of letters",
        "top_level_domain": f"Ends in .{name.labels[-1]}",
        "punycode": "Internationalized name" if is_lookalike else "Plain ASCII name",
        "mixed_scripts": "Mixes Latin with another alphabet" if is_lookalike else "No mixed alphabets",
        "lookalike_letters": _count_text(
            sum(not c.isascii() for c in own_text), "look-alike letter", "look-alike letters"
        ),
        "character_substitutions": _count_text(
            sum(len(run) for run in _DIGITS_FOR_LETTERS.findall(own_text)),
            "digit posing as a letter",
            "digits posing as letters",
        ),
        "brand_similarity": f"Contains '{name.matched_text}'"
        if has_brand_word
        else f"Close to '{name.matched_text}' (88%)",
        "brand_in_subdomain": "Brand word in a subdomain"
        if name.match_kind is MatchKind.BRAND_IN_SUBDOMAIN
        else "Brand word in the main label",
        "disguised_brand_word": "Brand word hidden by look-alikes"
        if name.match_kind is MatchKind.HOMOGLYPH
        else "Brand word written plainly",
        "phishing_word_count": _words_text(words),
        "brand_with_phishing_word": f"Brand word + '{words[0]}'"
        if words and has_brand_word
        else "No brand word + phishing word",
        "free_hosting_suffix": "On a free-hosting suffix"
        if name.readable.endswith(_FREE_HOSTING_SUFFIX)
        else "Not on a free-hosting suffix",
    }


type _SpansByFeature = dict[str, list[contract.NameSpanRecord]]


def _spans(name: _DemoName) -> _SpansByFeature:
    spans: _SpansByFeature = {}
    _add_character_spans(name, spans)
    _add_label_spans(name, spans)
    _add_word_spans(name, spans)
    return {feature: sorted(records, key=lambda span: span.start) for feature, records in spans.items()}


def _add(spans: _SpansByFeature, feature: str, start: int, end: int) -> None:
    spans.setdefault(feature, []).append(contract.NameSpanRecord(start=start, end=end))


def _add_character_spans(name: _DemoName, spans: _SpansByFeature) -> None:
    for index, label in enumerate(name.own_labels):
        start = name.label_start(index)
        for offset, character in enumerate(label):
            if character == "-":
                _add(spans, "hyphen_count", start + offset, start + offset + 1)
            if not character.isascii():
                _add(spans, "lookalike_letters", start + offset, start + offset + 1)
        for match in re.finditer(r"[0-9]+", label):
            _add(spans, "digit_count", start + match.start(), start + match.end())
        for match in _DIGITS_FOR_LETTERS.finditer(label):
            _add(spans, "character_substitutions", start + match.start(), start + match.end())


def _add_label_spans(name: _DemoName, spans: _SpansByFeature) -> None:
    own_count = len(name.own_labels)
    for index, label in enumerate(name.own_labels[:-1]):
        start = name.label_start(index)
        _add(spans, "label_count", start, start + len(label))
    main_start = name.label_start(own_count - 1)
    _add(spans, "main_label_length", main_start, main_start + len(name.own_labels[-1]))
    last_start = name.label_start(len(name.labels) - 1)
    _add(spans, "top_level_domain", last_start, last_start + len(name.labels[-1]))
    if name.readable.endswith(_FREE_HOSTING_SUFFIX):
        _add(spans, "free_hosting_suffix", len(name.readable) - len(_FREE_HOSTING_SUFFIX), len(name.readable))


def _add_word_spans(name: _DemoName, spans: _SpansByFeature) -> None:
    words = name.find_words()
    for word, start in words:
        _add(spans, "phishing_word_count", start, start + len(word))
    brand_start = name.readable.find(name.matched_text)
    if brand_start < 0 or not name.matched_text:
        return
    brand_end = brand_start + len(name.matched_text)
    brand_features = ["brand_similarity"]
    if name.match_kind is MatchKind.BRAND_IN_SUBDOMAIN:
        brand_features.append("brand_in_subdomain")
    if name.match_kind is MatchKind.HOMOGLYPH:
        brand_features.append("disguised_brand_word")
    if words:
        brand_features.append("brand_with_phishing_word")
        for word, start in words:
            _add(spans, "brand_with_phishing_word", start, start + len(word))
    for feature in brand_features:
        _add(spans, feature, brand_start, brand_end)


def _count_text(count: int, singular: str, plural: str) -> str:
    if count == 0:
        return f"No {plural}"
    return f"1 {singular}" if count == 1 else f"{count} {plural}"


def _words_text(words: Sequence[str]) -> str:
    if not words:
        return "No phishing words"
    if len(words) == 1:
        return f"Phishing word '{words[0]}'"
    return f"{len(words)} phishing words, like '{words[0]}'"


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    return -sum(count / length * math.log2(count / length) for count in Counter(text).values())


def _variants(
    record: contract.CandidateRecord, name: _DemoName, brands: tuple[Brand, ...], thresholds: RiskThresholds
) -> list[contract.NameVariantRecord]:
    words = name.find_words()
    edited_by_kind: dict[NameEditKind, str] = {
        NameEditKind.REGISTRABLE_DOMAIN_NAME: ".".join(name.labels[len(name.own_labels) - 1 :]),
        NameEditKind.WITHOUT_PHISHING_WORDS: _without_texts(name, [word for word, _ in words]),
        NameEditKind.WITHOUT_DIGITS_AND_HYPHENS: ".".join(
            [re.sub(r"[0-9-]", "", label) for label in name.own_labels]
            + list(name.labels[len(name.own_labels) :])
        ),
        NameEditKind.WITHOUT_BRAND_WORD: _without_texts(name, [name.matched_text]),
    }
    variants: list[contract.NameVariantRecord] = []
    for edit_kind, edited in edited_by_kind.items():
        domain_name = _parsed(edited)
        if domain_name is None or edited == name.readable or any(brand.owns(domain_name) for brand in brands):
            continue
        score = round(record.risk_score * _VARIANT_SCORE_FACTORS[edit_kind], SCORE_DECIMALS)
        variants.append(
            contract.NameVariantRecord(
                edit_kind=edit_kind,
                display_domain_name=defang_domain_name(domain_name),
                risk_score=score,
                risk_level=thresholds.level_for(score),
            )
        )
    return variants


def _without_texts(name: _DemoName, texts: Sequence[str]) -> str:
    own_labels = list(name.own_labels)
    for text in texts:
        for index, label in enumerate(own_labels):
            if text and text in label:
                own_labels[index] = label.replace(text, "", 1)
                break
    cleaned = [re.sub(r"-{2,}", "-", label).strip("-") for label in own_labels]
    return ".".join([label for label in cleaned if label] + list(name.labels[len(name.own_labels) :]))


def _parsed(text: str) -> DomainName | None:
    try:
        return DomainName.parse(text)
    except InvalidValueError:
        return None


def _timeline(
    record: contract.CandidateRecord,
    published_on_by_warning_id: dict[str, date],
    generator: random.Random,
    generated_at: datetime,
) -> list[contract.TimelineEventRecord]:
    first_seen_at = record.first_seen_at
    events = [_event(TimelineEventKind.FIRST_SEEN, first_seen_at, source=record.sources[0])]
    for source in record.sources[1:]:
        seen_at = min(record.last_seen_at, first_seen_at + timedelta(minutes=generator.randint(20, 2_000)))
        events.append(_event(TimelineEventKind.SEEN_BY_ANOTHER_SOURCE, seen_at, source=source))
    for source in record.sources:
        if source is not SightingSource.CERTIFICATE_STREAM:
            reported_at = first_seen_at - timedelta(minutes=generator.randint(5, 180))
            events.append(_event(TimelineEventKind.REPORTED_BY_FEED, reported_at, source=source))
    events.extend(_evidence_events(record))
    events.extend(_score_events(record, generator, generated_at))
    events.extend(
        _day_event(
            TimelineEventKind.NAMED_IN_REGULATOR_WARNING,
            published_on_by_warning_id[warning_id],
            regulator_warning_id=warning_id,
        )
        for warning_id in record.regulator_warning_ids
        if warning_id in published_on_by_warning_id
    )
    return sorted(events, key=_newest_first_key)


def _evidence_events(record: contract.CandidateRecord) -> list[contract.TimelineEventRecord]:
    events: list[contract.TimelineEventRecord] = []
    if record.registration is not None and record.registration.registered_on is not None:
        events.append(_day_event(TimelineEventKind.REGISTERED, record.registration.registered_on))
    if record.certificate is not None and record.certificate.not_before is not None:
        events.append(_event(TimelineEventKind.CERTIFICATE_ISSUED, record.certificate.not_before))
    if record.page is not None and record.page.captured_at is not None:
        kind = (
            TimelineEventKind.PAGE_SCANNED
            if record.page.urlscan_result_url is not None
            else TimelineEventKind.PAGE_CAPTURED
        )
        events.append(_event(kind, record.page.captured_at))
    return events


def _score_events(
    record: contract.CandidateRecord, generator: random.Random, generated_at: datetime
) -> list[contract.TimelineEventRecord]:
    scored_at = min(generated_at, record.first_seen_at + timedelta(minutes=generator.randint(2, 15)))
    if record.risk_level is RiskLevel.LOW or generator.random() >= LEVEL_CHANGE_SHARE:
        return [_event(TimelineEventKind.SCORED, scored_at, risk_level=record.risk_level)]
    earlier_level = RiskLevel.MEDIUM if record.risk_level is RiskLevel.HIGH else RiskLevel.LOW
    rescored_at = min(generated_at, scored_at + timedelta(hours=generator.randint(2, 40)))
    return [
        _event(
            TimelineEventKind.SCORED,
            scored_at,
            risk_level=earlier_level,
            model_version=DEMO_EARLIER_MODEL_VERSION,
        ),
        _event(TimelineEventKind.RISK_LEVEL_CHANGED, rescored_at, risk_level=record.risk_level),
    ]


def _event(
    kind: TimelineEventKind,
    moment: datetime,
    *,
    source: SightingSource | None = None,
    risk_level: RiskLevel | None = None,
    model_version: str | None = None,
) -> contract.TimelineEventRecord:
    is_score = kind in (TimelineEventKind.SCORED, TimelineEventKind.RISK_LEVEL_CHANGED)
    return contract.TimelineEventRecord(
        kind=kind,
        occurred_on=moment.date(),
        occurred_at=moment,
        source=source,
        risk_level=risk_level,
        model_version=(model_version or DEMO_MODEL_VERSION) if is_score else None,
        regulator_warning_id=None,
    )


def _day_event(
    kind: TimelineEventKind, day: date, *, regulator_warning_id: str | None = None
) -> contract.TimelineEventRecord:
    return contract.TimelineEventRecord(
        kind=kind,
        occurred_on=day,
        occurred_at=None,
        source=None,
        risk_level=None,
        model_version=None,
        regulator_warning_id=regulator_warning_id,
    )


def _newest_first_key(event: contract.TimelineEventRecord) -> tuple[float, int]:
    moment = event.occurred_at or datetime.combine(event.occurred_on, time.min, tzinfo=UTC)
    return -moment.timestamp(), -list(TimelineEventKind).index(event.kind)
