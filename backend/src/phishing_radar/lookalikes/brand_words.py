import re
from dataclasses import dataclass
from typing import Final, Self

from rapidfuzz.distance import DamerauLevenshtein

from phishing_radar.brands.models.brand import MIN_KEYWORD_LENGTH, Brand
from phishing_radar.lookalikes.comparable_name import decode_label
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList

MIN_TYPO_WORD_LENGTH: Final = 7

LONG_WORD_LENGTH: Final = 12
REST_LONG_LENGTH: Final = 9

GENERIC_BRAND_AFFIXES: Final[tuple[str, ...]] = (
    "banc",
    "bank",
    "banque",
    "canada",
    "finance",
    "financial",
    "national",
    "nationale",
    "online",
    "revenue",
    "transfer",
    "trust",
)

EVERYDAY_WORDS: Final[frozenset[str]] = frozenset(
    {
        "access",
        "canada",
        "ebank",
        "lesjardins",
        "netbank",
        "simple",
        "simpli",
        "simplia",
        "simplif",
        "simplifi",
        "simplio",
        "simply",
        "transfers",
    }
)

NAME_LINK_WORDS: Final[frozenset[str]] = frozenset({"canada", "de", "du", "of"})


def is_generic_phrase(keyword: str) -> bool:
    """Whether ``keyword`` is only generic words joined together, naming no country, such as ``nationalbank``.

    Many unrelated firms carry such a phrase inside a longer name (``riverbendnationalbank``,
    ``kestrel-national-bank``, ``nationalbanknote``), and other countries' banks own it under their own
    suffix. So it names the brand only as a word of its own, and on another suffix only beside a lure word
    (see the detector). A phrase with ``canada`` in it (``canadarevenue``) points here wherever it appears.
    """
    return "canada" not in keyword and _splits_into_generic_words(keyword, parts_needed=2)


def _splits_into_generic_words(text: str, *, parts_needed: int) -> bool:
    if not text:
        return parts_needed <= 0
    return any(
        text.startswith(affix)
        and _splits_into_generic_words(text[len(affix) :], parts_needed=parts_needed - 1)
        for affix in GENERIC_BRAND_AFFIXES
    )


def compute_typo_tolerance(word_length: int) -> int:
    """How many edits still make a typo of a word this long: none below 7 letters, 1 up to 11, then 2."""
    if word_length < MIN_TYPO_WORD_LENGTH:
        return 0
    if word_length < LONG_WORD_LENGTH:
        return 1
    return 2


def is_plausible_typo(candidate: str, keyword: str) -> bool:
    """Whether the edits that turn ``candidate`` into ``keyword`` leave its generic word aside."""
    for affix in GENERIC_BRAND_AFFIXES:
        if len(affix) >= len(keyword):
            continue
        shares_suffix = keyword.endswith(affix) and candidate.endswith(affix)
        if shares_suffix and not _is_within_tolerance(
            candidate.removesuffix(affix), keyword.removesuffix(affix)
        ):
            return False
        shares_prefix = keyword.startswith(affix) and candidate.startswith(affix)
        if shares_prefix and not _is_within_tolerance(
            candidate.removeprefix(affix), keyword.removeprefix(affix)
        ):
            return False
    return True


@dataclass(frozen=True, slots=True, kw_only=True)
class BrandWords:
    """A brand's keywords, short tokens and official labels, in the forms the lookalike rules compare."""

    brand: Brand
    catalog_index: int
    keywords: tuple[str, ...]
    lookalike_keywords: tuple[str, ...]
    short_tokens: frozenset[str]
    distinctive_official_labels: frozenset[str]
    short_token_official_labels: frozenset[str]
    official_domain_texts: tuple[str, ...]
    name_words: frozenset[str]

    @classmethod
    def from_brand(
        cls,
        brand: Brand,
        *,
        catalog_index: int,
        public_suffix_list: PublicSuffixList,
        confusable_skeleton: ConfusableSkeleton,
    ) -> Self:
        keywords = tuple(sorted(brand.keywords, key=lambda keyword: (-len(keyword), keyword)))
        official_labels: set[str] = set()
        for official in brand.official_domain_names:
            registrable_label = public_suffix_list.split(official).registrable_label
            if registrable_label is not None:
                official_labels.add(decode_label(registrable_label))
        return cls(
            brand=brand,
            catalog_index=catalog_index,
            keywords=keywords,
            lookalike_keywords=tuple(confusable_skeleton.to_lookalike_form(keyword) for keyword in keywords),
            short_tokens=brand.short_tokens,
            distinctive_official_labels=frozenset(
                label for label in official_labels if _is_distinctive(label, brand)
            ),
            short_token_official_labels=frozenset(official_labels & brand.short_tokens),
            official_domain_texts=tuple(
                sorted(official.unicode_form for official in brand.official_domain_names)
            ),
            name_words=frozenset(_NAME_WORD.findall(brand.display_name.lower())) | NAME_LINK_WORDS,
        )

    @property
    def every_word(self) -> frozenset[str]:
        return frozenset(
            {
                *self.keywords,
                *self.short_tokens,
                *self.distinctive_official_labels,
                *self.short_token_official_labels,
            }
        )


_NAME_WORD: Final = re.compile(r"[a-z0-9]+")


def _is_within_tolerance(candidate_rest: str, keyword_rest: str) -> bool:
    tolerance = _compute_rest_tolerance(candidate_rest, keyword_rest)
    return DamerauLevenshtein.distance(candidate_rest, keyword_rest, score_cutoff=tolerance) <= tolerance


def _compute_rest_tolerance(candidate_rest: str, keyword_rest: str) -> int:
    if len(keyword_rest) < MIN_KEYWORD_LENGTH:
        is_slip_in_generic_word = (
            keyword_rest in GENERIC_BRAND_AFFIXES and candidate_rest not in GENERIC_BRAND_AFFIXES
        )
        return 1 if is_slip_in_generic_word else 0
    return 1 if len(keyword_rest) < REST_LONG_LENGTH else 2


def _is_distinctive(label: str, brand: Brand) -> bool:
    return (
        len(label) >= MIN_KEYWORD_LENGTH and label not in EVERYDAY_WORDS and label not in brand.short_tokens
    )
