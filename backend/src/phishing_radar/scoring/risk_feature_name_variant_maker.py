from collections.abc import Collection, Iterable
from typing import Final, override

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.comparable_name import HYPHEN
from phishing_radar.lookalikes.public_suffix_list import PublicSuffixList
from phishing_radar.scoring.interfaces.name_variant_maker import NameVariantMaker
from phishing_radar.scoring.models.name_variant import NameEditKind, NameVariant
from phishing_radar.scoring.models.score_breakdown import NameSpan
from phishing_radar.scoring.risk_features import RiskFeature, RiskFeatures

DOT_COM_SUFFIX: Final = "com"
_LABEL_SEPARATOR: Final = "."


class RiskFeatureNameVariantMaker(NameVariantMaker):
    """Makes each ``NameEditKind`` edit from the spans the risk features place in the name."""

    def __init__(self, risk_features: RiskFeatures, public_suffix_list: PublicSuffixList) -> None:
        self._risk_features = risk_features
        self._public_suffix_list = public_suffix_list

    @override
    def make_variants(self, domain_name: DomainName) -> list[NameVariant]:
        spans = self._risk_features.locate(domain_name, self._risk_features.compute(domain_name))
        edited_by_kind = {
            NameEditKind.REGISTRABLE_DOMAIN_NAME: self._public_suffix_list.split(
                domain_name
            ).registrable_domain_name,
            NameEditKind.WITHOUT_PHISHING_WORDS: _without(
                domain_name, _spans_of(spans, RiskFeature.PHISHING_WORD_COUNT), drops_neighbouring_hyphen=True
            ),
            NameEditKind.WITHOUT_DIGITS_AND_HYPHENS: _without(
                domain_name,
                _spans_of(spans, RiskFeature.DIGIT_COUNT, RiskFeature.HYPHEN_COUNT),
                drops_neighbouring_hyphen=False,
            ),
            NameEditKind.DOT_COM: self._with_dot_com(domain_name),
            NameEditKind.WITHOUT_BRAND_WORD: _without(
                domain_name, _spans_of(spans, RiskFeature.BRAND_SIMILARITY), drops_neighbouring_hyphen=True
            ),
        }
        return [
            NameVariant(edit_kind=edit_kind, domain_name=edited)
            for edit_kind, edited in edited_by_kind.items()
            if edited is not None and edited != domain_name
        ]

    def _with_dot_com(self, domain_name: DomainName) -> DomainName | None:
        parts = self._public_suffix_list.split(domain_name)
        if parts.registrable_label is None or str(parts.public_suffix) == DOT_COM_SUFFIX:
            return None
        return DomainName(
            _LABEL_SEPARATOR.join((*parts.subdomain_labels, parts.registrable_label, DOT_COM_SUFFIX))
        )


def _spans_of(spans: Iterable[NameSpan], *features: RiskFeature) -> list[NameSpan]:
    keys = {feature.value for feature in features}
    return [span for span in spans if span.feature in keys]


def _without(
    domain_name: DomainName, spans: Collection[NameSpan], *, drops_neighbouring_hyphen: bool
) -> DomainName | None:
    if not spans:
        return None
    readable = domain_name.unicode_form
    removed = {position for span in spans for position in range(span.start, span.end)}
    if drops_neighbouring_hyphen:
        for span in sorted(spans, key=lambda item: item.start):
            removed.update(_neighbouring_hyphen(readable, span, removed))
    kept = "".join(character for position, character in enumerate(readable) if position not in removed)
    labels = [label.strip(HYPHEN) for label in kept.split(_LABEL_SEPARATOR)]
    try:
        return DomainName.parse(_LABEL_SEPARATOR.join(label for label in labels if label))
    except InvalidValueError:
        return None


def _neighbouring_hyphen(readable: str, span: NameSpan, removed: Collection[int]) -> list[int]:
    for position in (span.end, span.start - 1):
        if 0 <= position < len(readable) and readable[position] == HYPHEN and position not in removed:
            return [position]
    return []
