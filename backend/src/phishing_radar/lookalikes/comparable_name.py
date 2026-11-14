from dataclasses import dataclass
from typing import Final

from phishing_radar.common.models.domain_name import PUNYCODE_PREFIX, DomainName
from phishing_radar.lookalikes.confusable_skeleton import ConfusableSkeleton
from phishing_radar.lookalikes.public_suffix_list import DomainNameParts, PublicSuffixList

HYPHEN: Final = "-"
_DIGIT_REMOVAL: Final = str.maketrans("", "", "0123456789")
_FORM_SEPARATOR: Final = "|"


def decode_label(label: str) -> str:
    """The label as a person reads it: a punycode (``xn--``) label becomes Unicode, others stay as is."""
    if label.startswith(PUNYCODE_PREFIX):
        return label.encode("ascii").decode("idna")
    return label


@dataclass(frozen=True, slots=True, kw_only=True)
class ComparableLabel:
    """One label of a domain name, in every form the lookalike rules compare."""

    text: str
    tokens: tuple[str, ...]
    lookalike_tokens: tuple[str, ...]
    joined: str
    letters: str
    lookalike_form: str


@dataclass(frozen=True, slots=True, kw_only=True)
class ComparableName:
    """A domain name split at its public suffix, with its registrable and subdomain labels ready to compare.

    ``search_text`` joins every form of every label, for one fast search for brand words. ``token_set`` holds
    every token and lookalike token, for one fast check for short tokens. The public suffix is never part of
    either: brand words in it (``example.td``) don't count.
    """

    parts: DomainNameParts
    registrable_domain_name: DomainName
    registrable_label: ComparableLabel
    subdomain_labels: tuple[ComparableLabel, ...]
    search_text: str
    token_set: frozenset[str]

    @property
    def labels(self) -> tuple[ComparableLabel, ...]:
        return (self.registrable_label, *self.subdomain_labels)


class ComparableNameReader:
    """Reads domain names into comparable forms, with the Public Suffix List and the confusable skeleton."""

    def __init__(self, public_suffix_list: PublicSuffixList, confusable_skeleton: ConfusableSkeleton) -> None:
        self._public_suffix_list = public_suffix_list
        self._confusable_skeleton = confusable_skeleton

    def read(self, domain_name: DomainName) -> ComparableName | None:
        parts = self._public_suffix_list.split(domain_name)
        if parts.registrable_label is None or parts.registrable_domain_name is None:
            return None
        registrable_label = self.read_label(parts.registrable_label)
        subdomain_labels = tuple(self.read_label(label) for label in parts.subdomain_labels)
        labels = (registrable_label, *subdomain_labels)
        return ComparableName(
            parts=parts,
            registrable_domain_name=parts.registrable_domain_name,
            registrable_label=registrable_label,
            subdomain_labels=subdomain_labels,
            search_text=_FORM_SEPARATOR.join(
                form for label in labels for form in (label.joined, label.letters, label.lookalike_form)
            ),
            token_set=frozenset(
                token for label in labels for token in (*label.tokens, *label.lookalike_tokens)
            ),
        )

    def read_label(self, label: str) -> ComparableLabel:
        text = decode_label(label)
        tokens = tuple(token for token in text.split(HYPHEN) if token)
        joined = text.replace(HYPHEN, "")
        return ComparableLabel(
            text=text,
            tokens=tokens,
            lookalike_tokens=tuple(self._confusable_skeleton.to_lookalike_form(token) for token in tokens),
            joined=joined,
            letters=joined.translate(_DIGIT_REMOVAL),
            lookalike_form=self._confusable_skeleton.to_lookalike_form(joined).replace(HYPHEN, ""),
        )
