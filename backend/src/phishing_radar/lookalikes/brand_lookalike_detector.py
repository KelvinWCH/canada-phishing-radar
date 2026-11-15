import re
import unicodedata
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Final, override

from rapidfuzz.distance import DamerauLevenshtein

from phishing_radar.brands.models.brand import Brand
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.lookalikes.brand_words import (
    EVERYDAY_WORDS,
    GENERIC_BRAND_AFFIXES,
    BrandWords,
    compute_typo_tolerance,
    is_generic_phrase,
    is_plausible_typo,
)
from phishing_radar.lookalikes.comparable_name import (
    HYPHEN,
    ComparableLabel,
    ComparableName,
    ComparableNameReader,
)
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.interfaces.lookalike_detector import LookalikeDetector
from phishing_radar.lookalikes.models.lookalike_match import (
    MAX_MATCHED_TEXT_LENGTH,
    LookalikeMatch,
    MatchKind,
)
from phishing_radar.lookalikes.phishing_words import (
    PHISHING_WORDS,
    find_lure_prefix_ends,
    find_lure_suffix_starts,
    has_phishing_word,
    is_lure_token,
)
from phishing_radar.lookalikes.public_suffix_list import DomainNameParts, PublicSuffixList

FULL_SIMILARITY: Final = 1.0
MAX_TYPO_DISTANCE: Final = 2
MIN_STANDALONE_WORD_LENGTH: Final = 8
MIN_STANDALONE_TYPO_LENGTH: Final = 9
MIN_LURE_CUT_LENGTH: Final = 3
MAX_GLUED_PREFIX_LENGTH: Final = 2
FEED_TARGET_SUFFIXES: Final = (
    "",
    "ofcanada",
    "canada",
    "bank",
    "group",
    "financial",
    "inc",
    "online",
    "banking",
    "onlinebanking",
)
FREE_HOSTING_DOMAIN_NAMES: Final = frozenset(
    DomainName.parse(text)
    for text in (
        "weebly.com",
        "weeblysite.com",
        "godaddysites.com",
        "jimdofree.com",
        "wordpress.com",
        "glitch.me",
    )
)
_TARGET_SEPARATOR: Final = re.compile(r"[/,;|]")

KIND_PRIORITY: Final[tuple[MatchKind, ...]] = (
    MatchKind.HOMOGLYPH,
    MatchKind.TLD_SWAP,
    MatchKind.INSERTION,
    MatchKind.COMBO,
    MatchKind.TYPO,
    MatchKind.BRAND_IN_SUBDOMAIN,
)

_RANK_BY_KIND: Final = {kind: len(KIND_PRIORITY) - index for index, kind in enumerate(KIND_PRIORITY)}
_HYPHEN_AND_DIGITS: Final = "-0123456789"
_DIGIT_REMOVAL: Final = str.maketrans("", "", "0123456789")
_TOKEN_PATTERN: Final = re.compile(r"[^-]+")


@dataclass(frozen=True, slots=True, kw_only=True)
class _Finding:
    """One rule that matched: which brand, how, the imitating text, and the brand word it imitates."""

    brand_words: BrandWords
    match_kind: MatchKind
    matched_text: str
    similarity_ratio: float
    brand_word: str

    def rank(self) -> tuple[int, float, int, int]:
        return (
            _RANK_BY_KIND[self.match_kind],
            self.similarity_ratio,
            len(self.brand_word),
            -self.brand_words.catalog_index,
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class _PossibleTypo:
    """Text that may misspell a keyword: its lookalike form, as written, and where it starts in its label."""

    compared: str
    original: str
    start: int

    @property
    def end(self) -> int:
        return self.start + len(self.original)


@dataclass(frozen=True, slots=True, kw_only=True)
class _WholeLabelWord:
    """A brand word that, as a whole registrable label on another suffix, is a TLD swap."""

    brand_words: BrandWords
    needs_support: bool


class BrandLookalikeDetector(LookalikeDetector):
    """Matches domain names against the brands' keywords, short tokens and official names by fixed rules."""

    def __init__(
        self,
        brands: Sequence[Brand],
        public_suffix_list: PublicSuffixList,
        confusable_skeleton: ConfusableSkeleton,
        popular_domain_names: frozenset[DomainName] = frozenset(),
        free_hosting_domain_names: frozenset[DomainName] = FREE_HOSTING_DOMAIN_NAMES,
    ) -> None:
        if not brands:
            raise ConfigurationError("the lookalike detector needs at least one brand")
        self._public_suffix_list = public_suffix_list
        self._confusable_skeleton = confusable_skeleton
        self._reader = ComparableNameReader(public_suffix_list, confusable_skeleton)
        self._brand_words = tuple(
            BrandWords.from_brand(
                brand,
                catalog_index=index,
                public_suffix_list=public_suffix_list,
                confusable_skeleton=confusable_skeleton,
            )
            for index, brand in enumerate(brands)
        )
        self._official_texts = frozenset(
            official.value for brand in brands for official in brand.official_domain_names
        )
        self._popular_texts = frozenset(domain_name.value for domain_name in popular_domain_names)
        self._free_hosting_texts = frozenset(domain_name.value for domain_name in free_hosting_domain_names)
        self._keyword_pattern = _compile_keyword_pattern(self._brand_words)
        self._brand_words_by_keyword = _index_keywords(self._brand_words)
        self._brand_words_by_short_token = _index_short_tokens(self._brand_words)
        self._whole_label_words_by_text = _index_whole_label_words(self._brand_words)
        self._keywords_by_length = _index_keywords_by_length(self._brand_words)
        self._min_typo_length = min(self._keywords_by_length, default=0)
        self._never_typos = frozenset(
            {word for brand_words in self._brand_words for word in brand_words.every_word}
            | EVERYDAY_WORDS
            | PHISHING_WORDS
        )

    @override
    def detect(self, domain_name: DomainName) -> LookalikeMatch | None:
        return self._detect(domain_name, min_standalone_typo_length=0)

    @override
    def detect_certificate_name(self, domain_name: DomainName) -> LookalikeMatch | None:
        return self._detect(domain_name, min_standalone_typo_length=MIN_STANDALONE_TYPO_LENGTH)

    def _detect(self, domain_name: DomainName, *, min_standalone_typo_length: int) -> LookalikeMatch | None:
        name = self._reader.read(domain_name)
        if name is None or self._is_excluded(name.parts):
            return None
        findings = [
            *self._find_tld_swaps(name),
            *self._find_keyword_matches(name),
            *self._find_short_token_matches(name),
            *self._find_typos(name, min_standalone_length=min_standalone_typo_length),
        ]
        if not findings:
            return None
        best = max(findings, key=_Finding.rank)
        return LookalikeMatch(
            domain_name=domain_name,
            brand_id=best.brand_words.brand.id,
            match_kind=best.match_kind,
            matched_text=best.matched_text[:MAX_MATCHED_TEXT_LENGTH],
            similarity_ratio=best.similarity_ratio,
        )

    @override
    def detect_feed_target(self, domain_name: DomainName, target_text: str) -> LookalikeMatch | None:
        trimmed = target_text.strip()
        if not trimmed:
            return None
        parts = self._public_suffix_list.split(domain_name)
        if parts.registrable_domain_name is None or self._is_excluded(parts):
            return None
        brand_words = self._find_brand_named_in(trimmed)
        if brand_words is None:
            return None
        return LookalikeMatch(
            domain_name=domain_name,
            brand_id=brand_words.brand.id,
            match_kind=MatchKind.FEED_TARGET,
            matched_text=trimmed[:MAX_MATCHED_TEXT_LENGTH],
            similarity_ratio=FULL_SIMILARITY,
        )

    def _is_excluded(self, parts: DomainNameParts) -> bool:
        if self._is_on_popular_site(parts):
            return True
        text = parts.domain_name.value
        while True:
            if text in self._official_texts:
                return True
            _, dot, text = text.partition(".")
            if not dot:
                return False

    def _is_on_popular_site(self, parts: DomainNameParts) -> bool:
        registrable = parts.registrable_domain_name
        if registrable is None or registrable.value not in self._popular_texts:
            return False
        is_user_subdomain = registrable.value in self._free_hosting_texts and parts.domain_name != registrable
        return not is_user_subdomain

    def _find_tld_swaps(self, name: ComparableName) -> Iterator[_Finding]:
        label = name.registrable_label
        for word in self._whole_label_words_by_text.get(label.text, ()):
            if word.needs_support and not self._has_lure_token_support(
                name, word.brand_words, label, 0, len(label.text)
            ):
                continue
            yield _Finding(
                brand_words=word.brand_words,
                match_kind=MatchKind.TLD_SWAP,
                matched_text=name.registrable_domain_name.unicode_form,
                similarity_ratio=FULL_SIMILARITY,
                brand_word=label.text,
            )

    def _find_keyword_matches(self, name: ComparableName) -> Iterator[_Finding]:
        if self._keyword_pattern.search(name.search_text) is None:
            return
        for brand_words in self._brand_words:
            for keyword, lookalike_keyword in zip(
                brand_words.keywords, brand_words.lookalike_keywords, strict=True
            ):
                yield from self._match_registrable_keyword(name, brand_words, keyword, lookalike_keyword)
                yield from self._match_subdomain_keyword(name, brand_words, keyword, lookalike_keyword)

    def _match_registrable_keyword(
        self, name: ComparableName, brand_words: BrandWords, keyword: str, lookalike_keyword: str
    ) -> Iterator[_Finding]:
        label = name.registrable_label
        if label.text == keyword:
            return
        if label.letters == keyword:
            yield self._finding(brand_words, MatchKind.INSERTION, label.text, keyword)
            return
        span = _find_span(label, keyword, brand_words)
        if span is not None:
            start, end = span
            if self._has_support(name, brand_words, label, start, end) or _is_standalone_official_word(
                label, brand_words, keyword
            ):
                yield self._finding(brand_words, MatchKind.COMBO, label.text[start:end], keyword)
            return
        if lookalike_keyword in label.lookalike_form and not _holds_plain_keyword(label, keyword):
            matched_text = self._narrow_to_lookalike(label.text, lookalike_keyword)
            yield self._finding(
                brand_words, MatchKind.HOMOGLYPH, matched_text, keyword, similarity=FULL_SIMILARITY
            )

    def _match_subdomain_keyword(
        self, name: ComparableName, brand_words: BrandWords, keyword: str, lookalike_keyword: str
    ) -> Iterator[_Finding]:
        for label in name.subdomain_labels:
            span = _find_span(label, keyword, brand_words)
            if span is not None:
                start, end = span
                hidden_official = _find_official_text_in_subdomains(name, brand_words)
                matched_text = hidden_official if hidden_official is not None else label.text[start:end]
                similarity = _similarity(label.text[start:end], keyword)
                yield self._finding(
                    brand_words, MatchKind.BRAND_IN_SUBDOMAIN, matched_text, keyword, similarity=similarity
                )
            elif lookalike_keyword in label.lookalike_form and not _holds_plain_keyword(label, keyword):
                matched_text = self._narrow_to_lookalike(label.text, lookalike_keyword)
                yield self._finding(
                    brand_words, MatchKind.HOMOGLYPH, matched_text, keyword, similarity=FULL_SIMILARITY
                )

    def _find_short_token_matches(self, name: ComparableName) -> Iterator[_Finding]:
        if self._brand_words_by_short_token.keys().isdisjoint(name.token_set):
            return
        for label in name.labels:
            plain_kind = MatchKind.COMBO if label is name.registrable_label else MatchKind.BRAND_IN_SUBDOMAIN
            for index, match in enumerate(_TOKEN_PATTERN.finditer(label.text)):
                token = match.group()
                token_kinds = [(token, plain_kind)]
                if not token.isascii():
                    token_kinds.append((label.lookalike_tokens[index], MatchKind.HOMOGLYPH))
                for short_token, match_kind in token_kinds:
                    for brand_words in self._brand_words_by_short_token.get(short_token, ()):
                        if self._has_lure_token_support(name, brand_words, label, match.start(), match.end()):
                            yield self._finding(
                                brand_words, match_kind, token, short_token, similarity=FULL_SIMILARITY
                            )

    def _find_typos(self, name: ComparableName, *, min_standalone_length: int) -> Iterator[_Finding]:
        for label in name.labels:
            match_kind = MatchKind.TYPO if label is name.registrable_label else MatchKind.BRAND_IN_SUBDOMAIN
            for possible_typo in self._find_possible_typos(label):
                yield from self._match_typo(name, label, possible_typo, match_kind, min_standalone_length)

    def _match_typo(
        self,
        name: ComparableName,
        label: ComparableLabel,
        possible_typo: _PossibleTypo,
        match_kind: MatchKind,
        min_standalone_length: int,
    ) -> Iterator[_Finding]:
        compared = possible_typo.compared
        if compared in self._never_typos:
            return
        for keyword in self._keywords_by_length[len(compared)]:
            tolerance = compute_typo_tolerance(len(keyword))
            distance = DamerauLevenshtein.distance(compared, keyword, score_cutoff=tolerance)
            if not (0 < distance <= tolerance and is_plausible_typo(compared, keyword)):
                continue
            for brand_words in self._brand_words_by_keyword[keyword]:
                needs_support = len(keyword) < min_standalone_length
                if needs_support and not self._has_support(
                    name, brand_words, label, possible_typo.start, possible_typo.end
                ):
                    continue
                similarity = _similarity(compared, keyword)
                yield self._finding(
                    brand_words, match_kind, possible_typo.original, keyword, similarity=similarity
                )

    def _find_possible_typos(self, label: ComparableLabel) -> list[_PossibleTypo]:
        pieces = [(label.lookalike_form, label.text, 0)]
        if len(label.tokens) > 1:
            pieces.extend(
                (lookalike, match.group(), match.start())
                for lookalike, match in zip(
                    label.lookalike_tokens, _TOKEN_PATTERN.finditer(label.text), strict=True
                )
            )
        possible_typos: dict[str, _PossibleTypo] = {}
        for lookalike, original, start in pieces:
            self._add_possible_typo(possible_typos, lookalike, original, start)
        for _, piece, piece_start in pieces:
            if len(piece) < self._min_typo_length + MIN_LURE_CUT_LENGTH or not has_phishing_word(piece):
                continue
            for start, end in _find_parts_between_lure_words(piece, self._min_typo_length):
                original = piece[start:end]
                joined = original.replace(HYPHEN, "")
                lookalike = self._confusable_skeleton.to_lookalike_form(joined).replace(HYPHEN, "")
                self._add_possible_typo(possible_typos, lookalike, original, piece_start + start)
        return list(possible_typos.values())

    def _add_possible_typo(
        self, possible_typos: dict[str, _PossibleTypo], lookalike: str, original: str, start: int
    ) -> None:
        for compared in (lookalike, lookalike.translate(_DIGIT_REMOVAL)):
            if compared not in possible_typos and len(compared) in self._keywords_by_length:
                possible_typos[compared] = _PossibleTypo(compared=compared, original=original, start=start)

    def _has_support(
        self, name: ComparableName, brand_words: BrandWords, owner: ComparableLabel, start: int, end: int
    ) -> bool:
        return any(
            self._holds_supporting_word(text, brand_words)
            for _, text in _texts_outside(name, owner, start, end)
        )

    def _has_lure_token_support(
        self, name: ComparableName, brand_words: BrandWords, owner: ComparableLabel, start: int, end: int
    ) -> bool:
        if _find_official_text_in_subdomains(name, brand_words) is not None:
            return True
        return any(
            self._holds_supporting_token(text, brand_words, allows_short_words=label is owner)
            for label, text in _texts_outside(name, owner, start, end)
        )

    def _holds_supporting_word(self, text: str, brand_words: BrandWords) -> bool:
        if _holds_brand_word(text, brand_words):
            return True
        masked = self._keyword_pattern.sub(HYPHEN, text)
        if has_phishing_word(masked):
            return True
        lookalike = self._confusable_skeleton.to_lookalike_form(masked)
        return lookalike != masked and has_phishing_word(lookalike)

    def _holds_supporting_token(
        self, text: str, brand_words: BrandWords, *, allows_short_words: bool
    ) -> bool:
        if _holds_brand_word(text, brand_words):
            return True
        masked = self._keyword_pattern.sub(HYPHEN, text)
        return any(
            is_lure_token(form, requires_long_word=not allows_short_words)
            for token in masked.split(HYPHEN)
            for form in (token, self._confusable_skeleton.to_lookalike_form(token))
        )

    def _narrow_to_lookalike(self, text: str, lookalike_keyword: str) -> str:
        start, end = 0, len(text)
        while start < end and self._holds_lookalike(text[start + 1 : end], lookalike_keyword):
            start += 1
        while end > start and self._holds_lookalike(text[start : end - 1], lookalike_keyword):
            end -= 1
        return text[start:end]

    def _holds_lookalike(self, text: str, lookalike_keyword: str) -> bool:
        return lookalike_keyword in self._confusable_skeleton.to_lookalike_form(text).replace(HYPHEN, "")

    def _find_brand_named_in(self, target_text: str) -> BrandWords | None:
        best: BrandWords | None = None
        best_length = 0
        for part in _TARGET_SEPARATOR.split(target_text):
            compact_part = _compact(part)
            if not compact_part:
                continue
            for brand_words in self._brand_words:
                length = _longest_name_in(brand_words, compact_part)
                if length > best_length:
                    best, best_length = brand_words, length
        return best

    @staticmethod
    def _finding(
        brand_words: BrandWords,
        match_kind: MatchKind,
        matched_text: str,
        brand_word: str,
        *,
        similarity: float | None = None,
    ) -> _Finding:
        return _Finding(
            brand_words=brand_words,
            match_kind=match_kind,
            matched_text=matched_text,
            similarity_ratio=_similarity(matched_text, brand_word) if similarity is None else similarity,
            brand_word=brand_word,
        )


def _texts_outside(
    name: ComparableName, owner: ComparableLabel, start: int, end: int
) -> Iterator[tuple[ComparableLabel, str]]:
    for label in name.labels:
        if label is owner:
            yield label, f"{label.text[:start]}{HYPHEN}{label.text[end:]}"
        else:
            yield label, label.text


def _holds_brand_word(text: str, brand_words: BrandWords) -> bool:
    if any(keyword in text for keyword in brand_words.keywords):
        return True
    return not brand_words.short_tokens.isdisjoint(text.split(HYPHEN))


def _similarity(text: str, brand_word: str) -> float:
    return float(DamerauLevenshtein.normalized_similarity(text, brand_word))


def _find_span(label: ComparableLabel, keyword: str, brand_words: BrandWords) -> tuple[int, int] | None:
    needs_word_start = _needs_word_start(keyword)
    needs_own_word = is_generic_phrase(keyword)
    for form, skipped in ((label.joined, HYPHEN), (label.letters, _HYPHEN_AND_DIGITS)):
        start = form.find(keyword)
        if start < 0:
            continue
        positions = [index for index, character in enumerate(label.text) if character not in skipped]
        while start >= 0:
            text_start = positions[start]
            text_end = positions[start + len(keyword) - 1] + 1
            is_glued_after_letters = text_start > 0 and label.text[text_start - 1].isalpha()
            if not (needs_word_start and is_glued_after_letters) and (
                not needs_own_word or _stands_as_own_word(label.text, text_start, text_end, brand_words)
            ):
                return text_start, text_end
            start = form.find(keyword, start + 1)
    return None


def _stands_as_own_word(text: str, start: int, end: int, brand_words: BrandWords) -> bool:
    tokens_before = text[:start].split(HYPHEN)
    tokens_after = text[end:].split(HYPHEN)
    neighbours = [tokens_before[-1], tokens_after[0]]
    if len(tokens_before) > 1:
        neighbours.append(tokens_before[-2])
    if len(tokens_after) > 1:
        neighbours.append(tokens_after[1])
    return all(_is_harmless_neighbour(neighbour, brand_words.name_words) for neighbour in neighbours)


def _is_harmless_neighbour(text: str, name_words: frozenset[str]) -> bool:
    return not text or text.isdigit() or is_lure_token(text) or _splits_into(text, name_words)


def _splits_into(text: str, words: frozenset[str]) -> bool:
    reachable = [True] + [False] * len(text)
    for start in range(len(text)):
        if reachable[start]:
            for word in words:
                if text.startswith(word, start):
                    reachable[start + len(word)] = True
    return reachable[len(text)]


def _needs_word_start(keyword: str) -> bool:
    return any(
        keyword.endswith(affix) and 0 < len(keyword) - len(affix) <= MAX_GLUED_PREFIX_LENGTH
        for affix in GENERIC_BRAND_AFFIXES
    )


def _holds_plain_keyword(label: ComparableLabel, keyword: str) -> bool:
    return keyword in label.joined or keyword in label.letters


def _is_standalone_official_word(label: ComparableLabel, brand_words: BrandWords, keyword: str) -> bool:
    return (
        len(keyword) >= MIN_STANDALONE_WORD_LENGTH
        and keyword in brand_words.distinctive_official_labels
        and keyword in label.tokens
    )


def _find_official_text_in_subdomains(name: ComparableName, brand_words: BrandWords) -> str | None:
    subdomain_text = "." + ".".join(label.text for label in name.subdomain_labels) + "."
    for official_text in brand_words.official_domain_texts:
        if f".{official_text}." in subdomain_text:
            return official_text
    return None


def _find_parts_between_lure_words(text: str, min_length: int) -> Iterator[tuple[int, int]]:
    prefix_ends = find_lure_prefix_ends(text)
    suffix_starts = find_lure_suffix_starts(text)
    if len(prefix_ends) == 1 and len(suffix_starts) == 1:
        return
    for start in prefix_ends:
        for end in suffix_starts:
            if end - start < min_length or (start, end) == (0, len(text)):
                continue
            if text[start] != HYPHEN and text[end - 1] != HYPHEN:
                yield start, end


def _compact(text: str) -> str:
    decomposed = unicodedata.normalize("NFKD", text.casefold())
    return "".join(character for character in decomposed if character.isascii() and character.isalnum())


def _longest_name_in(brand_words: BrandWords, compact_target: str) -> int:
    names = (_compact(brand_words.brand.display_name), *brand_words.keywords)
    lengths = [0]
    for name in names:
        if name and any(compact_target == name + suffix for suffix in FEED_TARGET_SUFFIXES):
            lengths.append(len(name))
    lengths.extend(len(token) for token in brand_words.short_tokens if compact_target == token)
    return max(lengths)


def _compile_keyword_pattern(all_brand_words: Sequence[BrandWords]) -> re.Pattern[str]:
    words = {
        word
        for brand_words in all_brand_words
        for word in (*brand_words.keywords, *brand_words.lookalike_keywords)
    }
    alternation = "|".join(re.escape(word) for word in sorted(words, key=lambda word: (-len(word), word)))
    return re.compile(alternation)


def _index_keywords(all_brand_words: Sequence[BrandWords]) -> dict[str, tuple[BrandWords, ...]]:
    brand_words_by_keyword: dict[str, list[BrandWords]] = {}
    for brand_words in all_brand_words:
        for keyword in brand_words.keywords:
            brand_words_by_keyword.setdefault(keyword, []).append(brand_words)
    return {keyword: tuple(entries) for keyword, entries in brand_words_by_keyword.items()}


def _index_short_tokens(all_brand_words: Sequence[BrandWords]) -> dict[str, tuple[BrandWords, ...]]:
    brand_words_by_short_token: dict[str, list[BrandWords]] = {}
    for brand_words in all_brand_words:
        for short_token in brand_words.short_tokens:
            brand_words_by_short_token.setdefault(short_token, []).append(brand_words)
    return {short_token: tuple(entries) for short_token, entries in brand_words_by_short_token.items()}


def _index_whole_label_words(all_brand_words: Sequence[BrandWords]) -> dict[str, tuple[_WholeLabelWord, ...]]:
    words_by_text: dict[str, list[_WholeLabelWord]] = {}
    for brand_words in all_brand_words:
        for text in (*brand_words.keywords, *brand_words.distinctive_official_labels):
            words_by_text.setdefault(text, []).append(
                _WholeLabelWord(brand_words=brand_words, needs_support=is_generic_phrase(text))
            )
        for text in brand_words.short_token_official_labels:
            words_by_text.setdefault(text, []).append(
                _WholeLabelWord(brand_words=brand_words, needs_support=True)
            )
    return {text: tuple(words) for text, words in words_by_text.items()}


def _index_keywords_by_length(all_brand_words: Sequence[BrandWords]) -> dict[int, tuple[str, ...]]:
    keywords = sorted({keyword for brand_words in all_brand_words for keyword in brand_words.keywords})
    longest = max((len(keyword) for keyword in keywords), default=0)
    keywords_by_length: dict[int, tuple[str, ...]] = {}
    for length in range(1, longest + MAX_TYPO_DISTANCE + 1):
        reachable = tuple(keyword for keyword in keywords if _can_have_typo_of_length(keyword, length))
        if reachable:
            keywords_by_length[length] = reachable
    return keywords_by_length


def _can_have_typo_of_length(keyword: str, length: int) -> bool:
    tolerance = compute_typo_tolerance(len(keyword))
    return tolerance > 0 and abs(len(keyword) - length) <= tolerance
