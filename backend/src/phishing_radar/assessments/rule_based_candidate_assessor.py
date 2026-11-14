import unicodedata
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import date
from typing import Final, Self, override

from phishing_radar.assessments.interfaces.candidate_assessor import CandidateAssessor
from phishing_radar.assessments.models.assessment import (
    Assessment,
    AssessmentOutcome,
    AssessmentReason,
    AssessmentReasonKind,
)
from phishing_radar.brands.models.brand import MIN_KEYWORD_LENGTH, Brand
from phishing_radar.candidates.models.candidate import Candidate
from phishing_radar.candidates.models.sighting import SightingSource
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.evidence.models.evidence import Evidence, PageRecord
from phishing_radar.lookalikes.brand_words import BrandWords
from phishing_radar.lookalikes.comparable_name import HYPHEN, decode_label
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.phishing_words import is_lure_token
from phishing_radar.lookalikes.public_suffix_list import DomainNameParts, PublicSuffixList

NEW_REGISTRATION_MAX_DAYS: Final = 90
LONG_REGISTRATION_MIN_DAYS: Final = 365
MIN_SITE_LABEL_LETTERS: Final = 4
MAX_QUOTED_TITLE_LENGTH: Final = 60
PHISHING_WARNING_TITLE_PREFIXES: Final[tuple[str, ...]] = ("suspected phishing",)
FOR_SALE_TITLE_PHRASES: Final[tuple[str, ...]] = ("is available for purchase", "is for sale")
BRAND_PROTECTION_REGISTRARS: Final[tuple[str, ...]] = (
    "markmonitor",
    "csc corporate domains",
    "com laude",
    "nom-iq",
    "safenames",
)
REGISTRY_CATCH_ALL_PAGE_SHA256_BY_TLD: Final[dict[str, frozenset[str]]] = {
    "ph": frozenset({"afcc305bab25766c0c079a0143493101a6fba51c072aec740c87522b866bd294"}),
}
FEED_NAME_BY_SOURCE: Final[dict[SightingSource, str]] = {
    SightingSource.PHISHUNT: "Phishunt",
    SightingSource.OPENPHISH: "OpenPhish",
    SightingSource.PHISHTANK: "PhishTank",
    SightingSource.PHISHING_DATABASE: "Phishing Database",
}
_ELLIPSIS: Final = "\N{HORIZONTAL ELLIPSIS}"
_REASON_ORDER: Final = {kind: index for index, kind in enumerate(AssessmentReasonKind)}
_LEGITIMATE_ON_THEIR_OWN: Final = frozenset(
    {AssessmentReasonKind.NOT_REGISTERED, AssessmentReasonKind.BRAND_PROTECTION_REGISTRAR}
)


@dataclass(frozen=True, slots=True, kw_only=True)
class _FoldedText:
    """Text as lowercase ASCII letters and digits: as one run (``compact``) and as separate ``words``."""

    compact: str
    words: frozenset[str]

    @classmethod
    def read(cls, text: str) -> Self:
        characters: list[str] = []
        for character in unicodedata.normalize("NFKD", text.casefold()):
            if character.isascii() and character.isalnum():
                characters.append(character)
            elif not unicodedata.combining(character):
                characters.append(" ")
        words = "".join(characters).split()
        return cls(compact="".join(words), words=frozenset(words))


@dataclass(frozen=True, slots=True, kw_only=True)
class _BrandNames:
    """The words that name a brand, folded: long ones count anywhere in a text, short ones as whole words."""

    long_words: frozenset[str]
    short_words: frozenset[str]
    short_tokens: frozenset[str]

    @classmethod
    def from_brand(cls, brand: Brand, brand_words: BrandWords) -> Self:
        short_tokens = frozenset(_FoldedText.read(token).compact for token in brand.short_tokens)
        return cls(long_words=frozenset(), short_words=frozenset(), short_tokens=short_tokens).with_words(
            [brand.display_name, *brand_words.every_word]
        )

    def with_words(self, texts: Sequence[str]) -> Self:
        words = {_FoldedText.read(text).compact for text in texts} - {""}
        long_words = {
            word for word in words if len(word) >= MIN_KEYWORD_LENGTH and word not in self.short_tokens
        }
        return type(self)(
            long_words=self.long_words | long_words,
            short_words=self.short_words | (words - long_words),
            short_tokens=self.short_tokens,
        )

    def is_named_in(self, text: str) -> bool:
        folded = _FoldedText.read(text)
        return any(word in folded.compact for word in self.long_words) or not self.short_words.isdisjoint(
            folded.words
        )

    def find_remainders(self, token: str) -> list[str]:
        remainders: list[str] = []
        for word in sorted(self.long_words):
            before, found, after = token.partition(word)
            if found:
                remainders.extend(part for part in (before, after) if part)
        return remainders

    def is_part_of_name(self, token: str) -> bool:
        return any(token in word for word in self.long_words | self.short_words)


@dataclass(frozen=True, slots=True, kw_only=True)
class _Inputs:
    """What the rules read about one candidate."""

    candidate: Candidate
    brand: Brand
    brand_words: BrandWords
    parts: DomainNameParts
    brand_names: _BrandNames
    name_brand_names: _BrandNames
    registered_on: date | None
    registrar_name: str | None
    page: PageRecord | None
    is_page_on_own_site: bool

    @property
    def first_seen_on(self) -> date:
        return self.candidate.first_seen_at.date()

    @property
    def site_text(self) -> str:
        site = self.parts.registrable_domain_name or self.candidate.domain_name
        return site.unicode_form


class RuleBasedCandidateAssessor(CandidateAssessor):
    """Assesses a candidate by fixed rules over its name, sources, registration and captured page."""

    def __init__(self, public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton) -> None:
        self._public_suffix_list = public_suffix_list
        self._confusable_skeleton = confusable_skeleton

    @override
    def assess(
        self,
        candidate: Candidate,
        brand: Brand,
        evidence: Evidence | None,
        *,
        is_named_in_regulator_warning: bool,
    ) -> Assessment:
        inputs = self._read_inputs(candidate, brand, evidence)
        found = [
            _find_feed_listing(candidate),
            _find_regulator_warning(is_named_in_regulator_warning=is_named_in_regulator_warning),
            *_find_registration_reasons(inputs),
            _find_brand_protection_registrar(inputs),
            self._find_embedded_address(inputs),
            _find_brand_named_free_site(inputs),
            *self._find_page_reasons(inputs),
            *_find_subdomain_reasons(inputs),
            _find_host_on_parked_site(inputs),
            _find_missing_page(inputs),
        ]
        reasons = sorted((reason for reason in found if reason is not None), key=_order_of)
        return Assessment(outcome=_choose_outcome(reasons), reasons=tuple(reasons))

    def _read_inputs(self, candidate: Candidate, brand: Brand, evidence: Evidence | None) -> _Inputs:
        parts = self._public_suffix_list.split(candidate.domain_name)
        brand_words = BrandWords.from_brand(
            brand,
            catalog_index=0,
            public_suffix_list=self._public_suffix_list,
            confusable_skeleton=self._confusable_skeleton,
        )
        brand_names = _BrandNames.from_brand(brand, brand_words)
        registration = None if evidence is None else evidence.registration
        page = None if evidence is None else evidence.page
        return _Inputs(
            candidate=candidate,
            brand=brand,
            brand_words=brand_words,
            parts=parts,
            brand_names=brand_names,
            name_brand_names=brand_names.with_words([candidate.lookalike_match.matched_text]),
            registered_on=None if registration is None else registration.registered_on,
            registrar_name=None if registration is None else registration.registrar_name,
            page=page,
            is_page_on_own_site=page is not None and self._is_on_own_site(page, parts),
        )

    def _is_on_own_site(self, page: PageRecord, parts: DomainNameParts) -> bool:
        if page.final_url is None:
            return True
        final_domain_name = page.final_url.domain_name
        if final_domain_name is None:
            return False
        registrable = self._public_suffix_list.find_registrable_domain_name(final_domain_name)
        return registrable == parts.registrable_domain_name

    def _find_embedded_address(self, inputs: _Inputs) -> AssessmentReason | None:
        registrable = inputs.parts.registrable_domain_name
        if registrable is None or inputs.brand.owns(registrable):
            return None
        subdomain_labels = inputs.parts.subdomain_labels
        for address, is_official in self._find_brand_addresses(inputs):
            width = len(address.labels)
            if any(
                subdomain_labels[start : start + width] == address.labels
                for start in range(len(subdomain_labels) - width + 1)
            ):
                description = (
                    "the brand's own address" if is_official else "which looks like the brand's address"
                )
                return AssessmentReason(
                    kind=AssessmentReasonKind.EMBEDS_OFFICIAL_DOMAIN_NAME,
                    detail=f"Holds {address.unicode_form}, {description}, but the site is {inputs.site_text}",
                )
        return None

    def _find_brand_addresses(self, inputs: _Inputs) -> Iterator[tuple[DomainName, bool]]:
        officials = sorted(inputs.brand.official_domain_names, key=lambda official: official.value)
        yield from ((official, True) for official in officials)
        suffixes = sorted({self._public_suffix_list.find_public_suffix(official) for official in officials})
        words = sorted({*inputs.brand_words.keywords, *inputs.brand_words.distinctive_official_labels})
        for word in words:
            for suffix in suffixes:
                try:
                    address = DomainName.parse(f"{word}.{suffix}")
                except InvalidValueError:
                    continue
                if address not in inputs.brand.official_domain_names:
                    yield address, False

    def _find_page_reasons(self, inputs: _Inputs) -> list[AssessmentReason]:
        page = inputs.page
        if page is None:
            return []
        found = [_find_brand_destination(inputs.brand, page)]
        if inputs.is_page_on_own_site:
            found.extend(
                [
                    _find_brand_sign_in_page(inputs, page),
                    self._find_foreign_form_action(inputs, page),
                    _find_phishing_warning_page(page),
                    _find_title_naming_its_site(inputs, page),
                ]
            )
        return [reason for reason in found if reason is not None]

    def _find_foreign_form_action(self, inputs: _Inputs, page: PageRecord) -> AssessmentReason | None:
        if page.has_login_form is not True:
            return None
        for action_domain_name in sorted(page.form_action_domain_names, key=lambda name: name.value):
            registrable = self._public_suffix_list.find_registrable_domain_name(action_domain_name)
            if registrable != inputs.parts.registrable_domain_name and not inputs.brand.owns(
                action_domain_name
            ):
                return AssessmentReason(
                    kind=AssessmentReasonKind.FORM_POSTS_ELSEWHERE,
                    detail=f"The page has a sign-in form that posts to {action_domain_name.unicode_form}, "
                    "another site",
                )
        return None


def _find_feed_listing(candidate: Candidate) -> AssessmentReason | None:
    feed_names = [name for source, name in FEED_NAME_BY_SOURCE.items() if source in candidate.sources]
    if not feed_names:
        return None
    return AssessmentReason(
        kind=AssessmentReasonKind.REPORTED_BY_FEED, detail=f"Listed by {_join_names(feed_names)}"
    )


def _find_regulator_warning(*, is_named_in_regulator_warning: bool) -> AssessmentReason | None:
    if not is_named_in_regulator_warning:
        return None
    return AssessmentReason(
        kind=AssessmentReasonKind.NAMED_IN_REGULATOR_WARNING,
        detail="A securities regulator's warning names this site",
    )


def _find_registration_reasons(inputs: _Inputs) -> list[AssessmentReason]:
    not_registered = _find_registry_catch_all(inputs)
    if not_registered is not None:
        return [not_registered]
    registered_on = inputs.registered_on
    if registered_on is None:
        return [
            AssessmentReason(
                kind=AssessmentReasonKind.REGISTRATION_UNKNOWN,
                detail=f"No registration date for {inputs.site_text}",
            )
        ]
    days_before = (inputs.first_seen_on - registered_on).days
    if days_before <= NEW_REGISTRATION_MAX_DAYS:
        return [
            AssessmentReason(
                kind=AssessmentReasonKind.NEWLY_REGISTERED,
                detail=f"Registered on {registered_on.isoformat()}, {_describe_days_before(days_before)}",
            )
        ]
    if days_before >= LONG_REGISTRATION_MIN_DAYS:
        years = _count_years(registered_on, inputs.first_seen_on)
        return [
            AssessmentReason(
                kind=AssessmentReasonKind.LONG_REGISTERED,
                detail=f"Registered on {registered_on.isoformat()}, {years} before we first saw it",
            )
        ]
    return []


def _find_brand_named_free_site(inputs: _Inputs) -> AssessmentReason | None:
    label = inputs.parts.registrable_label
    if not inputs.parts.is_private_suffix or label is None:
        return None
    if not inputs.name_brand_names.is_named_in(decode_label(label)):
        return None
    suffix_text = ".".join(
        decode_label(suffix_label) for suffix_label in inputs.parts.public_suffix.split(".")
    )
    return AssessmentReason(
        kind=AssessmentReasonKind.BRAND_NAMED_FREE_SITE,
        detail=f"A site named after the brand on {suffix_text}, where anyone can make one",
    )


def _find_subdomain_reasons(inputs: _Inputs) -> list[AssessmentReason]:
    subdomain_labels = [decode_label(subdomain_label) for subdomain_label in inputs.parts.subdomain_labels]
    brand_indexes = _find_brand_subdomain_indexes(inputs, subdomain_labels)
    if not brand_indexes:
        return []
    reasons = [
        AssessmentReason(
            kind=AssessmentReasonKind.BRAND_ONLY_IN_SUBDOMAIN,
            detail=f"The brand appears only in a subdomain of {inputs.site_text}",
        )
    ]
    lure_word = _find_lure_word(subdomain_labels[: brand_indexes[-1] + 1], inputs.brand_names)
    if lure_word is not None:
        reasons.append(
            AssessmentReason(
                kind=AssessmentReasonKind.LURE_WORD_BESIDE_BRAND,
                detail=f"\N{LEFT DOUBLE QUOTATION MARK}{lure_word}\N{RIGHT DOUBLE QUOTATION MARK} "
                "sits beside the brand, a word phishing names often use",
            )
        )
    return reasons


def _find_brand_subdomain_indexes(inputs: _Inputs, subdomain_labels: Sequence[str]) -> list[int]:
    label = inputs.parts.registrable_label
    if inputs.parts.is_private_suffix or label is None:
        return []
    if inputs.name_brand_names.is_named_in(decode_label(label)):
        return []
    return [index for index, text in enumerate(subdomain_labels) if inputs.name_brand_names.is_named_in(text)]


def _find_host_on_parked_site(inputs: _Inputs) -> AssessmentReason | None:
    page = inputs.page
    if page is None or page.title is None:
        return None
    title = page.title.casefold()
    if not any(phrase in title for phrase in FOR_SALE_TITLE_PHRASES):
        return None
    subdomain_labels = [decode_label(subdomain_label) for subdomain_label in inputs.parts.subdomain_labels]
    if not _find_brand_subdomain_indexes(inputs, subdomain_labels):
        return None
    return AssessmentReason(
        kind=AssessmentReasonKind.HOST_ON_PARKED_SITE,
        detail=f"The page offers {inputs.site_text} for sale: a parked site answers for any name under it",
    )


def _find_registry_catch_all(inputs: _Inputs) -> AssessmentReason | None:
    page = inputs.page
    top_level_domain = inputs.candidate.domain_name.labels[-1]
    catch_all_hashes = REGISTRY_CATCH_ALL_PAGE_SHA256_BY_TLD.get(top_level_domain, frozenset())
    if page is None or page.html_sha256 not in catch_all_hashes:
        return None
    return AssessmentReason(
        kind=AssessmentReasonKind.NOT_REGISTERED,
        detail=f"Shows the .{top_level_domain} registry's own page for names nobody registered",
    )


def _find_brand_protection_registrar(inputs: _Inputs) -> AssessmentReason | None:
    registrar_name = None if inputs.registrar_name is None else inputs.registrar_name.strip()
    if not registrar_name or not registrar_name.casefold().startswith(BRAND_PROTECTION_REGISTRARS):
        return None
    return AssessmentReason(
        kind=AssessmentReasonKind.BRAND_PROTECTION_REGISTRAR,
        detail=f"Registered through {registrar_name}, a registrar that manages companies' own names",
    )


def _find_lure_word(label_texts: Sequence[str], brand_names: _BrandNames) -> str | None:
    for text in label_texts:
        for token in text.split(HYPHEN):
            folded = _FoldedText.read(token).compact
            for part in (folded, *brand_names.find_remainders(folded)):
                if part and is_lure_token(part) and not brand_names.is_part_of_name(part):
                    return part
    return None


def _find_brand_destination(brand: Brand, page: PageRecord) -> AssessmentReason | None:
    final_domain_name = None if page.final_url is None else page.final_url.domain_name
    if final_domain_name is None or not brand.owns(final_domain_name):
        return None
    return AssessmentReason(
        kind=AssessmentReasonKind.SENDS_TO_BRAND_SITE,
        detail=f"The page led on to {final_domain_name.unicode_form}, the brand's own site",
    )


def _find_brand_sign_in_page(inputs: _Inputs, page: PageRecord) -> AssessmentReason | None:
    if page.has_login_form is not True:
        return None
    if page.title is not None and inputs.brand_names.is_named_in(page.title):
        detail = f"The page has a sign-in form, and its title {_quote(page.title)} names the brand"
    elif page.visual_brand_match is not None and page.visual_brand_match.brand_id == inputs.brand.id:
        detail = "The page has a sign-in form and looks like the brand's"
    else:
        return None
    return AssessmentReason(kind=AssessmentReasonKind.BRAND_SIGN_IN_PAGE, detail=detail)


def _find_phishing_warning_page(page: PageRecord) -> AssessmentReason | None:
    title = page.title
    if title is None or not title.strip().casefold().startswith(PHISHING_WARNING_TITLE_PREFIXES):
        return None
    return AssessmentReason(
        kind=AssessmentReasonKind.PHISHING_WARNING_PAGE,
        detail=f"The page is a hosting provider's phishing warning, titled {_quote(title)}",
    )


def _find_title_naming_its_site(inputs: _Inputs, page: PageRecord) -> AssessmentReason | None:
    label = inputs.parts.registrable_label
    if page.title is None or label is None:
        return None
    site_word = _FoldedText.read(decode_label(label)).compact
    if sum(character.isalpha() for character in site_word) < MIN_SITE_LABEL_LETTERS:
        return None
    if site_word not in _FoldedText.read(page.title).compact or inputs.brand_names.is_named_in(page.title):
        return None
    return AssessmentReason(
        kind=AssessmentReasonKind.PAGE_NAMES_ITS_SITE,
        detail=f"The page title {_quote(page.title)} names {decode_label(label)}, not the brand",
    )


def _find_missing_page(inputs: _Inputs) -> AssessmentReason | None:
    if inputs.page is not None:
        return None
    return AssessmentReason(kind=AssessmentReasonKind.NOT_CAPTURED, detail="No page capture yet")


def _choose_outcome(reasons: Sequence[AssessmentReason]) -> AssessmentOutcome:
    if any(reason.points_to is AssessmentOutcome.PHISHING_SIGNS for reason in reasons):
        return AssessmentOutcome.PHISHING_SIGNS
    kinds = {reason.kind for reason in reasons}
    if not kinds.isdisjoint(_LEGITIMATE_ON_THEIR_OWN):
        return AssessmentOutcome.PROBABLY_LEGITIMATE
    is_vendor_subdomain = (
        AssessmentReasonKind.BRAND_ONLY_IN_SUBDOMAIN in kinds
        and AssessmentReasonKind.LURE_WORD_BESIDE_BRAND not in kinds
    )
    leads_to_brand = AssessmentReasonKind.SENDS_TO_BRAND_SITE in kinds
    is_parked_host = AssessmentReasonKind.HOST_ON_PARKED_SITE in kinds
    if AssessmentReasonKind.LONG_REGISTERED in kinds and (
        is_vendor_subdomain or leads_to_brand or is_parked_host
    ):
        return AssessmentOutcome.PROBABLY_LEGITIMATE
    return AssessmentOutcome.UNCLEAR


def _order_of(reason: AssessmentReason) -> int:
    return _REASON_ORDER[reason.kind]


def _describe_days_before(days_before: int) -> str:
    if days_before == 0:
        return "the day we first saw it"
    direction = "before" if days_before > 0 else "after"
    return f"{_count_days(abs(days_before))} {direction} we first saw it"


def _count_days(day_count: int) -> str:
    return "1 day" if day_count == 1 else f"{day_count} days"


def _count_years(start: date, end: date) -> str:
    years = end.year - start.year - ((end.month, end.day) < (start.month, start.day))
    return "1 year" if years <= 1 else f"{years} years"


def _join_names(names: Sequence[str]) -> str:
    if len(names) == 1:
        return names[0]
    return f"{', '.join(names[:-1])} and {names[-1]}"


def _quote(title: str) -> str:
    text = title.strip()
    if len(text) > MAX_QUOTED_TITLE_LENGTH:
        text = text[: MAX_QUOTED_TITLE_LENGTH - 1].rstrip() + _ELLIPSIS
    return f"\N{LEFT DOUBLE QUOTATION MARK}{text}\N{RIGHT DOUBLE QUOTATION MARK}"
