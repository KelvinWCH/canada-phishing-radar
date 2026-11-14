import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Final

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.lookalikes.comparable_name import HYPHEN, decode_label
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.phishing_words import find_phishing_words
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.models.score_breakdown import NameSpan

WWW_LABEL: Final = "www"
LABEL_SEPARATOR: Final = "."
_DIGIT_RUN: Final = re.compile(r"[0-9]+")
_DIGITS_FOR_LETTERS: Final = re.compile(r"(?<=[a-z])[01]+(?=[a-z])")


@dataclass(frozen=True, slots=True, kw_only=True)
class FeatureFacts:
    """What the risk features found in a name, as far as placing them in it needs."""

    brand_word: str | None
    phishing_words: tuple[str, ...]
    is_brand_in_subdomain: bool
    is_brand_word_disguised: bool
    is_free_hosting: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class _Label:
    text: str
    start: int


class RiskFeatureLocator:
    """Finds the characters of a name's readable form that each feature about one part of the name is about.

    It places the brand word, phishing words, digits, hyphens, digits posing as letters, look-alike letters,
    subdomain labels, the main label, the top-level domain and a free host's suffix. Features about the whole
    name (length, entropy, vowels) get no span, and neither does a brand word only nearly in the name (a
    typo of it). A leading ``www`` label is skipped, as the features skip it.
    """

    def __init__(self, public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton) -> None:
        self._public_suffix_list = public_suffix_list
        self._confusable_skeleton = confusable_skeleton

    def locate(self, domain_name: DomainName, facts: FeatureFacts) -> tuple[NameSpan, ...]:
        labels = _read_labels(domain_name)
        parts = self._public_suffix_list.split(domain_name)
        if labels is None or parts.registrable_label is None:
            return ()
        first_own_index = 1 if labels[0].text == WWW_LABEL and parts.subdomain_labels else 0
        registrable_index = len(parts.subdomain_labels)
        own_labels = labels[first_own_index : registrable_index + 1]
        spans = [
            *self._character_spans(own_labels),
            *_label_spans(labels, first_own_index, registrable_index),
        ]
        if facts.is_free_hosting:
            suffix_labels = labels[registrable_index + 1 :]
            spans.append(_span("free_hosting_suffix", suffix_labels[0].start, _end_of(suffix_labels[-1])))
        brand_spans = self._find_brand_word(
            own_labels, facts, is_last_label_first=not facts.is_brand_in_subdomain
        )
        spans.extend(self._brand_spans(brand_spans, facts))
        phishing_spans = self._find_phishing_words(own_labels, facts.phishing_words, brand_spans)
        spans.extend(_span("phishing_word_count", start, end) for start, end in phishing_spans)
        if facts.brand_word is not None and facts.phishing_words:
            spans.extend(
                _span("brand_with_phishing_word", start, end)
                for start, end in (*brand_spans, *phishing_spans)
            )
        return _merge(spans)

    def _character_spans(self, own_labels: Sequence[_Label]) -> list[NameSpan]:
        spans: list[NameSpan] = []
        for label in own_labels:
            for index, character in enumerate(label.text):
                position = label.start + index
                if character == HYPHEN:
                    spans.append(_span("hyphen_count", position, position + 1))
                if self._is_lookalike_letter(character):
                    spans.append(_span("lookalike_letters", position, position + 1))
            spans.extend(
                _span("digit_count", label.start + match.start(), label.start + match.end())
                for match in _DIGIT_RUN.finditer(label.text)
            )
            spans.extend(
                _span("character_substitutions", label.start + match.start(), label.start + match.end())
                for match in _DIGITS_FOR_LETTERS.finditer(label.text)
            )
        return spans

    def _brand_spans(self, brand_spans: Sequence[tuple[int, int]], facts: FeatureFacts) -> list[NameSpan]:
        features = ["brand_similarity"]
        if facts.is_brand_in_subdomain:
            features.append("brand_in_subdomain")
        if facts.is_brand_word_disguised:
            features.append("disguised_brand_word")
        return [_span(feature, start, end) for feature in features for start, end in brand_spans]

    def _find_brand_word(
        self, own_labels: Sequence[_Label], facts: FeatureFacts, *, is_last_label_first: bool
    ) -> list[tuple[int, int]]:
        if facts.brand_word is None:
            return []
        lookalike_word = self._confusable_skeleton.to_lookalike_form(facts.brand_word)
        ordered = list(reversed(own_labels)) if is_last_label_first else list(own_labels)
        for label in ordered:
            for text in self._searchable_forms(label.text):
                found = _find_across_hyphens(text, lookalike_word)
                if found is not None:
                    return [(label.start + found[0], label.start + found[1])]
        return []

    def _find_phishing_words(
        self,
        own_labels: Sequence[_Label],
        phishing_words: Sequence[str],
        brand_spans: Sequence[tuple[int, int]],
    ) -> list[tuple[int, int]]:
        wanted = frozenset(phishing_words)
        found: list[tuple[int, int]] = []
        for label in own_labels:
            for text in self._searchable_forms(label.text):
                positions = [
                    (label.start + occurrence.start, label.start + occurrence.end)
                    for occurrence in find_phishing_words(text)
                    if occurrence.word in wanted
                ]
                positions = [position for position in positions if not _overlaps_any(position, brand_spans)]
                if positions:
                    found.extend(positions)
                    break
        return found

    def _searchable_forms(self, text: str) -> list[str]:
        forms = [text.lower()]
        lookalikes = [self._confusable_skeleton.to_lookalike_form(character) for character in text]
        if all(len(lookalike) == 1 for lookalike in lookalikes):
            lookalike_text = "".join(lookalikes)
            if lookalike_text != forms[0]:
                forms.append(lookalike_text)
        return forms

    def _is_lookalike_letter(self, character: str) -> bool:
        if character.isascii():
            return False
        lookalike = self._confusable_skeleton.to_lookalike_form(character)
        return lookalike.isascii() and lookalike.isalnum()


def _read_labels(domain_name: DomainName) -> list[_Label] | None:
    labels: list[_Label] = []
    position = 0
    for label in domain_name.labels:
        text = decode_label(label)
        labels.append(_Label(text=text, start=position))
        position += len(text) + len(LABEL_SEPARATOR)
    readable = LABEL_SEPARATOR.join(label.text for label in labels)
    return labels if readable == domain_name.unicode_form else None


def _label_spans(labels: Sequence[_Label], first_own_index: int, registrable_index: int) -> list[NameSpan]:
    spans = [
        _span("label_count", label.start, _end_of(label))
        for label in labels[first_own_index:registrable_index]
    ]
    registrable_label = labels[registrable_index]
    spans.append(_span("main_label_length", registrable_label.start, _end_of(registrable_label)))
    spans.append(_span("top_level_domain", labels[-1].start, _end_of(labels[-1])))
    return spans


def _end_of(label: _Label) -> int:
    return label.start + len(label.text)


def _span(feature: str, start: int, end: int) -> NameSpan:
    return NameSpan(feature=feature, start=start, end=end)


def _find_across_hyphens(text: str, word: str) -> tuple[int, int] | None:
    if not word:
        return None
    match = re.search("-?".join(re.escape(character) for character in word), text)
    return None if match is None else (match.start(), match.end())


def _overlaps_any(position: tuple[int, int], others: Iterable[tuple[int, int]]) -> bool:
    return any(position[0] < other[1] and position[1] > other[0] for other in others)


def _merge(spans: Iterable[NameSpan]) -> tuple[NameSpan, ...]:
    merged: list[NameSpan] = []
    for span in sorted(spans, key=lambda item: (item.feature, item.start, item.end)):
        last = merged[-1] if merged else None
        if last is not None and last.feature == span.feature and span.start <= last.end:
            merged[-1] = _span(span.feature, last.start, max(last.end, span.end))
        else:
            merged.append(span)
    return tuple(sorted(merged, key=lambda item: (item.start, item.end, item.feature)))
