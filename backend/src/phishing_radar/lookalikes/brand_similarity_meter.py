from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Final

from rapidfuzz.distance import DamerauLevenshtein

from phishing_radar.brands.models.brand import Brand, BrandId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.common.models.validation import require_ratio
from phishing_radar.lookalikes.brand_words import BrandWords
from phishing_radar.lookalikes.comparable_name import ComparableLabel, ComparableNameReader
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList

FULL_SIMILARITY: Final = 1.0


class BrandWordLocation(StrEnum):
    """Where in a domain name the closest brand word was found."""

    REGISTRABLE_LABEL = "registrable_label"
    SUBDOMAIN = "subdomain"


@dataclass(frozen=True, slots=True, kw_only=True)
class BrandSimilarity:
    """The brand word a domain name comes closest to, how close (0 to 1), and where in the name."""

    brand_id: BrandId
    brand_word: str
    similarity_ratio: float
    location: BrandWordLocation

    def __post_init__(self) -> None:
        require_ratio(self.similarity_ratio, field_name="similarity_ratio")


@dataclass(frozen=True, slots=True, kw_only=True)
class _MeasuredWord:
    brand_words: BrandWords
    word: str
    lookalike_word: str


class BrandSimilarityMeter:
    """Measures the best similarity between a domain name's labels and any brand's long words."""

    def __init__(
        self,
        brands: Sequence[Brand],
        public_suffix_list: PublicSuffixList,
        confusable_skeleton: ConfusableSkeleton,
    ) -> None:
        if not brands:
            raise ConfigurationError("the brand similarity meter needs at least one brand")
        self._reader = ComparableNameReader(public_suffix_list, confusable_skeleton)
        measured_words: list[_MeasuredWord] = []
        for index, brand in enumerate(brands):
            brand_words = BrandWords.from_brand(
                brand,
                catalog_index=index,
                public_suffix_list=public_suffix_list,
                confusable_skeleton=confusable_skeleton,
            )
            for word in sorted({*brand_words.keywords, *brand_words.distinctive_official_labels}):
                measured_words.append(
                    _MeasuredWord(
                        brand_words=brand_words,
                        word=word,
                        lookalike_word=confusable_skeleton.to_lookalike_form(word),
                    )
                )
        self._measured_words = tuple(measured_words)

    def measure(self, domain_name: DomainName) -> BrandSimilarity | None:
        name = self._reader.read(domain_name)
        if name is None:
            return None
        best: tuple[float, int, int, int] | None = None
        best_similarity: BrandSimilarity | None = None
        located_labels = [(BrandWordLocation.REGISTRABLE_LABEL, name.registrable_label)] + [
            (BrandWordLocation.SUBDOMAIN, label) for label in name.subdomain_labels
        ]
        for location, label in located_labels:
            for measured_word in self._measured_words:
                similarity = _best_similarity(label, measured_word.lookalike_word)
                rank = (
                    similarity,
                    int(location is BrandWordLocation.REGISTRABLE_LABEL),
                    len(measured_word.word),
                    -measured_word.brand_words.catalog_index,
                )
                if best is None or rank > best:
                    best = rank
                    best_similarity = BrandSimilarity(
                        brand_id=measured_word.brand_words.brand.id,
                        brand_word=measured_word.word,
                        similarity_ratio=similarity,
                        location=location,
                    )
        return best_similarity


def _best_similarity(label: ComparableLabel, lookalike_word: str) -> float:
    if lookalike_word in label.lookalike_form:
        return FULL_SIMILARITY
    texts = (label.lookalike_form, *label.lookalike_tokens)
    return max(DamerauLevenshtein.normalized_similarity(text, lookalike_word) for text in texts)
