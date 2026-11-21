import re
from typing import Final

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError

_DOMAIN_NAME_PATTERN: Final = re.compile(
    r"(?<![\w.-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|[Xx][Nn]--[A-Za-z0-9-]{1,59})"
    r"(?![\w-])"
)
_DEFANGED_DOT: Final = "[.]"
_FILE_EXTENSIONS: Final = frozenset(
    {
        "asp",
        "aspx",
        "css",
        "doc",
        "docx",
        "gif",
        "htm",
        "html",
        "jpeg",
        "jpg",
        "js",
        "json",
        "jsp",
        "pdf",
        "php",
        "png",
        "ppt",
        "pptx",
        "svg",
        "txt",
        "xls",
        "xlsx",
        "xml",
    }
)


class DomainNameFinder:
    """Picks domain names out of text, leaving out the ones that belong to the publisher."""

    def __init__(self, ignored_domain_names: frozenset[DomainName]) -> None:
        self._ignored_domain_names = ignored_domain_names

    def find_domain_names(self, text: str) -> frozenset[DomainName]:
        domain_names: set[DomainName] = set()
        for match in _DOMAIN_NAME_PATTERN.finditer(text.replace(_DEFANGED_DOT, ".")):
            domain_name = self._parse_word(match.group())
            if domain_name is not None:
                domain_names.add(domain_name)
        return frozenset(domain_names)

    def _parse_word(self, word: str) -> DomainName | None:
        top_level_label = word.rsplit(".", 1)[-1]
        is_consistent_case = top_level_label.islower() or top_level_label.isupper()
        if not is_consistent_case or top_level_label.lower() in _FILE_EXTENSIONS:
            return None
        try:
            domain_name = DomainName.parse(word)
        except InvalidValueError:
            return None
        if any(domain_name.is_within(ignored) for ignored in self._ignored_domain_names):
            return None
        return domain_name
