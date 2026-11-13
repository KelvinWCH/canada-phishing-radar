import re
from dataclasses import dataclass
from typing import Final, Self, override

from phishing_radar.common.models.errors import InvalidValueError

MAX_LENGTH: Final = 253
MAX_LABEL_LENGTH: Final = 63
MIN_LABEL_COUNT: Final = 2
PUNYCODE_PREFIX: Final = "xn--"
_LABEL_PATTERN: Final = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
_NUMBER_LABEL_PATTERN: Final = re.compile(r"[0-9]+|0x[0-9a-f]*")
_IDNA_DOT_PATTERN: Final = re.compile(r"[.\u3002\uff0e\uff61]")


@dataclass(frozen=True, slots=True)
class DomainName:
    """A validated, lowercase internet domain name in its ASCII form."""

    value: str

    def __post_init__(self) -> None:
        if len(self.value) > MAX_LENGTH:
            raise InvalidValueError(
                f"domain name is longer than {MAX_LENGTH} characters: {self.value[:40]}..."
            )
        labels = self.value.split(".")
        if len(labels) < MIN_LABEL_COUNT:
            raise InvalidValueError(f"domain name needs at least {MIN_LABEL_COUNT} labels: {self.value!r}")
        for label in labels:
            _check_label(label, domain_text=self.value)
        if _NUMBER_LABEL_PATTERN.fullmatch(labels[-1]):
            raise InvalidValueError(
                f"top-level domain can't be a number (is it an IP address?): {self.value!r}"
            )

    @classmethod
    def parse(cls, raw: str) -> Self:
        text = raw.strip().rstrip(".").lower()
        if len(text) > MAX_LENGTH or any(
            len(label) > MAX_LABEL_LENGTH for label in _IDNA_DOT_PATTERN.split(text)
        ):
            raise InvalidValueError(f"text is too long for a domain name: {text[:40]!r}...")
        try:
            ascii_text = text.encode("idna").decode("ascii")
        except UnicodeError as error:
            raise InvalidValueError(f"cannot encode domain name {raw!r}") from error
        return cls(ascii_text)

    @property
    def labels(self) -> tuple[str, ...]:
        return tuple(self.value.split("."))

    @property
    def is_internationalized(self) -> bool:
        return any(label.startswith(PUNYCODE_PREFIX) for label in self.labels)

    @property
    def unicode_form(self) -> str:
        return self.value.encode("ascii").decode("idna")

    def is_within(self, parent: "DomainName") -> bool:
        return self == parent or self.value.endswith("." + parent.value)

    @override
    def __str__(self) -> str:
        return self.value


def _check_label(label: str, *, domain_text: str) -> None:
    if not _LABEL_PATTERN.fullmatch(label):
        raise InvalidValueError(f"invalid label {label!r} in domain name {domain_text!r}")
    if label.startswith(PUNYCODE_PREFIX):
        try:
            label.encode("ascii").decode("idna")
        except UnicodeError as error:
            raise InvalidValueError(f"invalid punycode label {label!r} in {domain_text!r}") from error
