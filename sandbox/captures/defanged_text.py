import re
from typing import Final, NewType

DefangedText = NewType("DefangedText", str)

MAX_DEFANGED_LENGTH: Final = 300
TRUNCATION_MARK: Final = "..."
_URL_PATTERN: Final = re.compile(
    r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<authority>[^/?#]*)(?P<rest>.*)", re.DOTALL
)
_HTTP_SCHEME_PATTERN: Final = re.compile(r"(h)tt(ps?)(?=://)", re.IGNORECASE)
_NAME_DOT_PATTERN: Final = re.compile(r"(?<=[0-9A-Za-z_\-\]])\.(?=[0-9A-Za-z_\-\[])")


def defang_url(url_text: str) -> DefangedText:
    """Defang a web address: ``https://login.example.test/`` becomes ``hxxps://login[.]example[.]test/``."""
    match = _URL_PATTERN.fullmatch(url_text)
    if match is None:
        return defang_text(url_text)
    scheme = _defang_schemes(match["scheme"].lower() + "://")
    authority = match["authority"].replace(".", "[.]")
    return _shortened(f"{scheme}{authority}{_defang_free_text(match['rest'])}")


def defang_text(text: str) -> DefangedText:
    """Defang free text: ``http(s)://`` becomes ``hxxp(s)://``, and dots inside names become ``[.]``."""
    return _shortened(_defang_free_text(text))


def _defang_free_text(text: str) -> str:
    return _NAME_DOT_PATTERN.sub("[.]", _defang_schemes(text))


def _defang_schemes(text: str) -> str:
    return _HTTP_SCHEME_PATTERN.sub(lambda match: f"{match[1]}xx{match[2]}", text)


def _shortened(text: str) -> DefangedText:
    if len(text) <= MAX_DEFANGED_LENGTH:
        return DefangedText(text)
    return DefangedText(text[: MAX_DEFANGED_LENGTH - len(TRUNCATION_MARK)] + TRUNCATION_MARK)
