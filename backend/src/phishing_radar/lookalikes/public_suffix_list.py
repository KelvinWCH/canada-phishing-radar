import importlib.resources
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, NewType, Self, override

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.lookalikes.interfaces.registrable_domain_name_finder import RegistrableDomainNameFinder

PublicSuffix = NewType("PublicSuffix", str)

PACKAGED_LIST_NAME: Final = "public_suffix_list.dat"
_PACKAGE: Final = "phishing_radar.lookalikes"
_COMMENT_PREFIX: Final = "//"
_ICANN_SECTION_START: Final = "===BEGIN ICANN DOMAINS==="
_PRIVATE_SECTION_START: Final = "===BEGIN PRIVATE DOMAINS==="
_SECTION_END: Final = "===END "
_WILDCARD_LABEL: Final = "*"
_EXCEPTION_PREFIX: Final = "!"


class _RuleKind(StrEnum):
    NORMAL = "normal"
    WILDCARD = "wildcard"
    EXCEPTION = "exception"


class SuffixSection(StrEnum):
    """Which part of the list a rule comes from."""

    ICANN = "icann"
    PRIVATE = "private"


@dataclass(frozen=True, slots=True, kw_only=True)
class DomainNameParts:
    """A domain name split at its public suffix."""

    domain_name: DomainName
    subdomain_labels: tuple[str, ...]
    registrable_label: str | None
    registrable_domain_name: DomainName | None
    public_suffix: PublicSuffix
    is_private_suffix: bool

    def __post_init__(self) -> None:
        if (self.registrable_label is None) != (self.registrable_domain_name is None):
            raise InvalidValueError("a registrable label needs its registrable domain name, and the reverse")
        if self.registrable_label is None and self.subdomain_labels:
            raise InvalidValueError("a name that is a public suffix has no subdomain labels")


class PublicSuffixList(RegistrableDomainNameFinder):
    """Splits domain names at their public suffix, with the algorithm described at publicsuffix.org/list."""

    def __init__(
        self,
        *,
        section_by_rule: Mapping[str, SuffixSection],
        section_by_wildcard_parent: Mapping[str, SuffixSection],
        section_by_exception: Mapping[str, SuffixSection],
    ) -> None:
        self._section_by_rule = dict(section_by_rule)
        self._section_by_wildcard_parent = dict(section_by_wildcard_parent)
        self._section_by_exception = dict(section_by_exception)

    @classmethod
    def parse(cls, text: str) -> Self:
        section_by_rule_by_kind: dict[_RuleKind, dict[str, SuffixSection]] = {kind: {} for kind in _RuleKind}
        section: SuffixSection | None = None
        for line_number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith(_COMMENT_PREFIX):
                section = _section_after_comment(stripped, current=section)
            elif stripped:
                if section is None:
                    raise InvalidValueError(f"public suffix rule outside a section on line {line_number}")
                kind, key = _read_rule(stripped.split()[0], line_number)
                section_by_rule_by_kind[kind][key] = section
        if not section_by_rule_by_kind[_RuleKind.NORMAL]:
            raise InvalidValueError("the public suffix list has no rules")
        return cls(
            section_by_rule=section_by_rule_by_kind[_RuleKind.NORMAL],
            section_by_wildcard_parent=section_by_rule_by_kind[_RuleKind.WILDCARD],
            section_by_exception=section_by_rule_by_kind[_RuleKind.EXCEPTION],
        )

    @classmethod
    def load_packaged(cls) -> Self:
        resource = importlib.resources.files(_PACKAGE).joinpath(PACKAGED_LIST_NAME)
        return cls.parse(resource.read_text(encoding="utf-8"))

    def split(self, domain_name: DomainName) -> DomainNameParts:
        labels = domain_name.labels
        suffix_label_count, is_private_suffix = self._match_suffix(labels)
        public_suffix = PublicSuffix(".".join(labels[len(labels) - suffix_label_count :]))
        if suffix_label_count >= len(labels):
            return DomainNameParts(
                domain_name=domain_name,
                subdomain_labels=(),
                registrable_label=None,
                registrable_domain_name=None,
                public_suffix=public_suffix,
                is_private_suffix=is_private_suffix,
            )
        registrable_index = len(labels) - suffix_label_count - 1
        return DomainNameParts(
            domain_name=domain_name,
            subdomain_labels=labels[:registrable_index],
            registrable_label=labels[registrable_index],
            registrable_domain_name=DomainName(".".join(labels[registrable_index:])),
            public_suffix=public_suffix,
            is_private_suffix=is_private_suffix,
        )

    @override
    def find_registrable_domain_name(self, domain_name: DomainName) -> DomainName | None:
        return self.split(domain_name).registrable_domain_name

    def find_public_suffix(self, domain_name: DomainName) -> PublicSuffix:
        return self.split(domain_name).public_suffix

    def is_private_suffix(self, domain_name: DomainName) -> bool:
        return self.split(domain_name).is_private_suffix

    def _match_suffix(self, labels: tuple[str, ...]) -> tuple[int, bool]:
        label_count = len(labels)
        best_count = 1
        best_is_private = False
        suffix = ""
        for count in range(1, label_count + 1):
            parent = suffix
            label = labels[label_count - count]
            suffix = label if count == 1 else f"{label}.{suffix}"
            exception_section = self._section_by_exception.get(suffix)
            if exception_section is not None:
                return count - 1, exception_section is SuffixSection.PRIVATE
            section = self._section_by_rule.get(suffix)
            if section is None and count > 1:
                section = self._section_by_wildcard_parent.get(parent)
            if section is not None:
                best_count, best_is_private = count, section is SuffixSection.PRIVATE
        return best_count, best_is_private


def _section_after_comment(comment: str, *, current: SuffixSection | None) -> SuffixSection | None:
    if _ICANN_SECTION_START in comment:
        return SuffixSection.ICANN
    if _PRIVATE_SECTION_START in comment:
        return SuffixSection.PRIVATE
    if _SECTION_END in comment:
        return None
    return current


def _read_rule(rule: str, line_number: int) -> tuple[_RuleKind, str]:
    if rule.startswith(_EXCEPTION_PREFIX):
        return _RuleKind.EXCEPTION, _encode_rule(rule.removeprefix(_EXCEPTION_PREFIX), line_number)
    if rule.startswith(_WILDCARD_LABEL + "."):
        return _RuleKind.WILDCARD, _encode_rule(rule.removeprefix(_WILDCARD_LABEL + "."), line_number)
    return _RuleKind.NORMAL, _encode_rule(rule, line_number)


def _encode_rule(rule: str, line_number: int) -> str:
    labels = rule.lower().split(".")
    encoded_labels: list[str] = []
    for label in labels:
        if not label or _WILDCARD_LABEL in label:
            raise InvalidValueError(f"unsupported public suffix rule {rule!r} on line {line_number}")
        if label.isascii():
            encoded_labels.append(label)
            continue
        try:
            encoded_labels.append(label.encode("idna").decode("ascii"))
        except UnicodeError as error:
            raise InvalidValueError(
                f"cannot encode public suffix rule {rule!r} on line {line_number}"
            ) from error
    return ".".join(encoded_labels)
