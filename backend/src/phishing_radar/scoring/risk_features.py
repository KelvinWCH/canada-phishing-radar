import math
import re
import unicodedata
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from phishing_radar.brands.models.brand import Brand
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.brand_similarity_meter import BrandSimilarityMeter, BrandWordLocation
from phishing_radar.lookalikes.comparable_name import HYPHEN, ComparableLabel, ComparableNameReader
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.phishing_words import find_phishing_words
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.lookalikes.top_level_domain_codes import TopLevelDomainCodes
from phishing_radar.scoring.models.risk_score import MAX_LABEL_LENGTH
from phishing_radar.scoring.models.score_breakdown import NameSpan
from phishing_radar.scoring.risk_feature_locator import FeatureFacts, RiskFeatureLocator

WWW_LABEL: Final = "www"
BRAND_WORD_MIN_SIMILARITY: Final = 0.75

FULL_SIMILARITY: Final = 1.0
_ASCII_DIGITS: Final = frozenset("0123456789")
_VOWELS: Final = frozenset("aeiou")
_CONSONANT_RUN: Final = re.compile(r"[b-df-hj-np-tv-z]+")
_DIGITS_FOR_LETTERS: Final = re.compile(r"(?<=[a-z])[01]+(?=[a-z])")
_LATIN_SCRIPT: Final = "LATIN"
_ELLIPSIS: Final = "..."


class RiskFeature(StrEnum):
    """One lexical feature, by its stable key."""

    NAME_LENGTH = "name_length"
    MAIN_LABEL_LENGTH = "main_label_length"
    LABEL_COUNT = "label_count"
    DIGIT_COUNT = "digit_count"
    HYPHEN_COUNT = "hyphen_count"
    NAME_ENTROPY = "name_entropy"
    LONGEST_CONSONANT_RUN = "longest_consonant_run"
    VOWEL_RATIO = "vowel_ratio"
    TOP_LEVEL_DOMAIN = "top_level_domain"
    PUNYCODE = "punycode"
    MIXED_SCRIPTS = "mixed_scripts"
    LOOKALIKE_LETTERS = "lookalike_letters"
    CHARACTER_SUBSTITUTIONS = "character_substitutions"
    BRAND_SIMILARITY = "brand_similarity"
    BRAND_IN_SUBDOMAIN = "brand_in_subdomain"
    DISGUISED_BRAND_WORD = "disguised_brand_word"
    PHISHING_WORD_COUNT = "phishing_word_count"
    BRAND_WITH_PHISHING_WORD = "brand_with_phishing_word"
    FREE_HOSTING_SUFFIX = "free_hosting_suffix"

    @property
    def label(self) -> str:
        return _SPEC_BY_FEATURE[self].label


@dataclass(frozen=True, slots=True, kw_only=True)
class RiskFeatureValues:
    """The lexical features of one domain name, with the words behind them for reasons people can read."""

    name_length: int
    main_label_length: int
    label_count: int
    digit_count: int
    hyphen_count: int
    name_entropy: float
    longest_consonant_run: int
    vowel_ratio: float
    top_level_domain: str
    is_punycode: bool
    has_mixed_scripts: bool
    lookalike_letter_count: int
    character_substitution_count: int
    brand_similarity_ratio: float
    brand_word: str | None
    is_brand_in_subdomain: bool
    is_brand_word_disguised: bool
    phishing_words: tuple[str, ...]
    is_free_hosting: bool

    @property
    def has_brand_with_phishing_word(self) -> bool:
        return self.brand_word is not None and bool(self.phishing_words)

    def to_row(self, top_level_domain_codes: TopLevelDomainCodes) -> tuple[float, ...]:
        top_level_domain_code = float(top_level_domain_codes.code_for(self.top_level_domain))
        return tuple(
            top_level_domain_code
            if feature is RiskFeature.TOP_LEVEL_DOMAIN
            else float(_SPEC_BY_FEATURE[feature].read_value(self))
            for feature in RiskFeature
        )

    def describe(self, feature: RiskFeature) -> str:
        text = _SPEC_BY_FEATURE[feature].describe(self)
        if len(text) > MAX_LABEL_LENGTH:
            return text[: MAX_LABEL_LENGTH - len(_ELLIPSIS)] + _ELLIPSIS
        return text


class RiskFeatures:
    """Computes the lexical risk features of domain names, with the brands' words and the reference lists."""

    def __init__(
        self,
        brands: Sequence[Brand],
        public_suffix_list: PublicSuffixList,
        confusable_skeleton: ConfusableSkeleton,
    ) -> None:
        self._public_suffix_list = public_suffix_list
        self._confusable_skeleton = confusable_skeleton
        self._reader = ComparableNameReader(public_suffix_list, confusable_skeleton)
        self._meter = BrandSimilarityMeter(brands, public_suffix_list, confusable_skeleton)
        self._locator = RiskFeatureLocator(public_suffix_list, confusable_skeleton)

    def compute(self, domain_name: DomainName) -> RiskFeatureValues:
        name = self._without_leading_www(domain_name)
        parts = self._public_suffix_list.split(name)
        own_labels = (
            (*parts.subdomain_labels, parts.registrable_label) if parts.registrable_label is not None else ()
        )
        labels = tuple(self._reader.read_label(label) for label in own_labels)
        own_text = "".join(label.text for label in labels)
        similarity = self._meter.measure(name)
        similarity_ratio = similarity.similarity_ratio if similarity is not None else 0.0
        brand_word = (
            similarity.brand_word
            if similarity is not None and similarity_ratio >= BRAND_WORD_MIN_SIMILARITY
            else None
        )
        return RiskFeatureValues(
            name_length=len(name.value),
            main_label_length=len(labels[-1].text) if labels else 0,
            label_count=len(name.labels),
            digit_count=sum(character in _ASCII_DIGITS for character in own_text),
            hyphen_count=own_text.count(HYPHEN),
            name_entropy=_measure_entropy(own_text.replace(HYPHEN, "")),
            longest_consonant_run=max((len(run) for run in _CONSONANT_RUN.findall(own_text)), default=0),
            vowel_ratio=_measure_vowel_ratio(own_text),
            top_level_domain=name.labels[-1],
            is_punycode=name.is_internationalized,
            has_mixed_scripts=any(_mixes_latin_with_another_script(label.text) for label in labels),
            lookalike_letter_count=sum(self._is_lookalike_letter(character) for character in own_text),
            character_substitution_count=sum(
                len(digits) for label in labels for digits in _DIGITS_FOR_LETTERS.findall(label.text)
            ),
            brand_similarity_ratio=similarity_ratio,
            brand_word=brand_word,
            is_brand_in_subdomain=brand_word is not None
            and similarity is not None
            and similarity.location is BrandWordLocation.SUBDOMAIN,
            is_brand_word_disguised=similarity_ratio >= FULL_SIMILARITY
            and brand_word is not None
            and not any(brand_word in label.joined for label in labels),
            phishing_words=self._find_phishing_words_outside(labels, brand_word),
            is_free_hosting=parts.is_private_suffix,
        )

    def locate(self, domain_name: DomainName, values: RiskFeatureValues) -> tuple[NameSpan, ...]:
        return self._locator.locate(
            domain_name,
            FeatureFacts(
                brand_word=values.brand_word,
                phishing_words=values.phishing_words,
                is_brand_in_subdomain=values.is_brand_in_subdomain,
                is_brand_word_disguised=values.is_brand_word_disguised,
                is_free_hosting=values.is_free_hosting,
            ),
        )

    def _without_leading_www(self, domain_name: DomainName) -> DomainName:
        if (
            domain_name.labels[0] != WWW_LABEL
            or not self._public_suffix_list.split(domain_name).subdomain_labels
        ):
            return domain_name
        return DomainName(".".join(domain_name.labels[1:]))

    def _is_lookalike_letter(self, character: str) -> bool:
        if character.isascii():
            return False
        lookalike = self._confusable_skeleton.to_lookalike_form(character)
        return lookalike.isascii() and lookalike.isalnum()

    def _find_phishing_words_outside(
        self, labels: Sequence[ComparableLabel], brand_word: str | None
    ) -> tuple[str, ...]:
        lookalike_brand_word = (
            self._confusable_skeleton.to_lookalike_form(brand_word) if brand_word is not None else None
        )
        texts = [HYPHEN.join(label.lookalike_tokens) for label in labels]
        brand_spans = [
            _find_across_hyphens(text, lookalike_brand_word) if lookalike_brand_word else None
            for text in texts
        ]
        is_near_miss = lookalike_brand_word is not None and all(span is None for span in brand_spans)
        words: list[str] = []
        for text, brand_span in zip(texts, brand_spans, strict=True):
            for occurrence in find_phishing_words(text):
                if (
                    brand_span is not None
                    and occurrence.start < brand_span[1]
                    and occurrence.end > brand_span[0]
                ):
                    continue
                if (
                    is_near_miss
                    and lookalike_brand_word is not None
                    and occurrence.word in lookalike_brand_word
                ):
                    continue
                words.append(occurrence.word)
        return tuple(words)


@dataclass(frozen=True, slots=True, kw_only=True)
class _FeatureSpec:
    label: str
    read_value: Callable[[RiskFeatureValues], float]
    describe: Callable[[RiskFeatureValues], str]


def _measure_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    return -sum(count / length * math.log2(count / length) for count in Counter(text).values())


def _measure_vowel_ratio(text: str) -> float:
    letters = [character for character in text if "a" <= character <= "z"]
    if not letters:
        return 0.0
    return sum(letter in _VOWELS for letter in letters) / len(letters)


def _mixes_latin_with_another_script(text: str) -> bool:
    if text.isascii():
        return False
    scripts = {unicodedata.name(character, "").split(" ", 1)[0] for character in text if character.isalpha()}
    return _LATIN_SCRIPT in scripts and len(scripts) > 1


def _find_across_hyphens(text: str, word: str) -> tuple[int, int] | None:
    match = re.search("-?".join(re.escape(character) for character in word), text)
    return None if match is None else (match.start(), match.end())


def _count_text(count: int, singular: str, plural: str) -> str:
    if count == 0:
        return f"No {plural}"
    return f"1 {singular}" if count == 1 else f"{count} {plural}"


def _describe_brand_similarity(values: RiskFeatureValues) -> str:
    if values.brand_word is None:
        return "No brand word"
    if values.brand_similarity_ratio >= FULL_SIMILARITY:
        return f"Contains '{values.brand_word}'"
    return f"Close to '{values.brand_word}' ({values.brand_similarity_ratio:.0%})"


def _describe_brand_location(values: RiskFeatureValues) -> str:
    if values.brand_word is None:
        return "No brand word"
    return "Brand word in a subdomain" if values.is_brand_in_subdomain else "Brand word in the main label"


def _describe_disguise(values: RiskFeatureValues) -> str:
    if values.brand_word is None:
        return "No brand word"
    return (
        "Brand word hidden by look-alikes" if values.is_brand_word_disguised else "Brand word written plainly"
    )


def _describe_phishing_words(values: RiskFeatureValues) -> str:
    if not values.phishing_words:
        return "No phishing words"
    first_word = values.phishing_words[0]
    if len(values.phishing_words) == 1:
        return f"Phishing word '{first_word}'"
    return f"{len(values.phishing_words)} phishing words, like '{first_word}'"


def _describe_brand_with_phishing_word(values: RiskFeatureValues) -> str:
    if values.has_brand_with_phishing_word:
        return f"Brand word + '{values.phishing_words[0]}'"
    return "No brand word + phishing word"


def _check_feature_table(spec_by_feature: dict[RiskFeature, _FeatureSpec]) -> dict[RiskFeature, _FeatureSpec]:
    if set(spec_by_feature) != set(RiskFeature):
        raise InvalidValueError("every risk feature needs a label, a value and a description")
    return spec_by_feature


_SPEC_BY_FEATURE: Final = _check_feature_table(
    {
        RiskFeature.NAME_LENGTH: _FeatureSpec(
            label="Name length",
            read_value=lambda values: values.name_length,
            describe=lambda values: f"Name is {values.name_length} characters",
        ),
        RiskFeature.MAIN_LABEL_LENGTH: _FeatureSpec(
            label="Main label length",
            read_value=lambda values: values.main_label_length,
            describe=lambda values: f"Main label is {values.main_label_length} characters",
        ),
        RiskFeature.LABEL_COUNT: _FeatureSpec(
            label="Label count",
            read_value=lambda values: values.label_count,
            describe=lambda values: f"{values.label_count} labels in the name",
        ),
        RiskFeature.DIGIT_COUNT: _FeatureSpec(
            label="Digits",
            read_value=lambda values: values.digit_count,
            describe=lambda values: _count_text(values.digit_count, "digit", "digits"),
        ),
        RiskFeature.HYPHEN_COUNT: _FeatureSpec(
            label="Hyphens",
            read_value=lambda values: values.hyphen_count,
            describe=lambda values: _count_text(values.hyphen_count, "hyphen", "hyphens"),
        ),
        RiskFeature.NAME_ENTROPY: _FeatureSpec(
            label="Character entropy",
            read_value=lambda values: values.name_entropy,
            describe=lambda values: f"Character entropy {values.name_entropy:.1f} bits",
        ),
        RiskFeature.LONGEST_CONSONANT_RUN: _FeatureSpec(
            label="Consonant run",
            read_value=lambda values: values.longest_consonant_run,
            describe=lambda values: f"{values.longest_consonant_run} consonants in a row",
        ),
        RiskFeature.VOWEL_RATIO: _FeatureSpec(
            label="Vowel ratio",
            read_value=lambda values: values.vowel_ratio,
            describe=lambda values: f"Vowels are {values.vowel_ratio:.0%} of letters",
        ),
        RiskFeature.TOP_LEVEL_DOMAIN: _FeatureSpec(
            label="Top-level domain",
            read_value=lambda _values: 0.0,
            describe=lambda values: f"Ends in .{values.top_level_domain}",
        ),
        RiskFeature.PUNYCODE: _FeatureSpec(
            label="Punycode",
            read_value=lambda values: values.is_punycode,
            describe=lambda values: "Internationalized name" if values.is_punycode else "Plain ASCII name",
        ),
        RiskFeature.MIXED_SCRIPTS: _FeatureSpec(
            label="Mixed alphabets",
            read_value=lambda values: values.has_mixed_scripts,
            describe=lambda values: (
                "Mixes Latin with another alphabet" if values.has_mixed_scripts else "No mixed alphabets"
            ),
        ),
        RiskFeature.LOOKALIKE_LETTERS: _FeatureSpec(
            label="Look-alike letters",
            read_value=lambda values: values.lookalike_letter_count,
            describe=lambda values: _count_text(
                values.lookalike_letter_count, "look-alike letter", "look-alike letters"
            ),
        ),
        RiskFeature.CHARACTER_SUBSTITUTIONS: _FeatureSpec(
            label="Digits for letters",
            read_value=lambda values: values.character_substitution_count,
            describe=lambda values: _count_text(
                values.character_substitution_count, "digit posing as a letter", "digits posing as letters"
            ),
        ),
        RiskFeature.BRAND_SIMILARITY: _FeatureSpec(
            label="Brand similarity",
            read_value=lambda values: values.brand_similarity_ratio,
            describe=_describe_brand_similarity,
        ),
        RiskFeature.BRAND_IN_SUBDOMAIN: _FeatureSpec(
            label="Brand word in subdomain",
            read_value=lambda values: values.is_brand_in_subdomain,
            describe=_describe_brand_location,
        ),
        RiskFeature.DISGUISED_BRAND_WORD: _FeatureSpec(
            label="Disguised brand word",
            read_value=lambda values: values.is_brand_word_disguised,
            describe=_describe_disguise,
        ),
        RiskFeature.PHISHING_WORD_COUNT: _FeatureSpec(
            label="Phishing words",
            read_value=lambda values: len(values.phishing_words),
            describe=_describe_phishing_words,
        ),
        RiskFeature.BRAND_WITH_PHISHING_WORD: _FeatureSpec(
            label="Brand word + phishing word",
            read_value=lambda values: values.has_brand_with_phishing_word,
            describe=_describe_brand_with_phishing_word,
        ),
        RiskFeature.FREE_HOSTING_SUFFIX: _FeatureSpec(
            label="Free hosting",
            read_value=lambda values: values.is_free_hosting,
            describe=lambda values: (
                "On a free-hosting suffix" if values.is_free_hosting else "Not on a free-hosting suffix"
            ),
        ),
    }
)
