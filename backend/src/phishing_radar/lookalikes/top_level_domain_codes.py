import re
from collections import Counter
from collections.abc import Iterable, Sequence
from typing import Final, Self

from phishing_radar.common.models.errors import InvalidValueError

OTHER_CODE: Final = 0
_TOP_LEVEL_DOMAIN_PATTERN: Final = re.compile(r"[a-z0-9-]{1,63}")


class TopLevelDomainCodes:
    """Gives each top-level domain the model knows a code from 1 up; every other one shares code 0."""

    def __init__(self, top_level_domains: Sequence[str]) -> None:
        for top_level_domain in top_level_domains:
            if not _TOP_LEVEL_DOMAIN_PATTERN.fullmatch(top_level_domain):
                raise InvalidValueError(f"not a top-level domain in ASCII form: {top_level_domain!r}")
        if len(set(top_level_domains)) != len(top_level_domains):
            raise InvalidValueError("a top-level domain is listed twice")
        self._top_level_domains = tuple(top_level_domains)
        self._code_by_top_level_domain = {
            top_level_domain: index + 1 for index, top_level_domain in enumerate(top_level_domains)
        }

    @classmethod
    def from_examples(cls, top_level_domains: Iterable[str], *, min_count: int, max_size: int) -> Self:
        count_by_top_level_domain = Counter(top_level_domains)
        common = sorted(
            (
                top_level_domain
                for top_level_domain, count in count_by_top_level_domain.items()
                if count >= min_count
            ),
            key=lambda top_level_domain: (-count_by_top_level_domain[top_level_domain], top_level_domain),
        )
        return cls(common[:max_size])

    @property
    def top_level_domains(self) -> tuple[str, ...]:
        return self._top_level_domains

    def code_for(self, top_level_domain: str) -> int:
        return self._code_by_top_level_domain.get(top_level_domain, OTHER_CODE)
