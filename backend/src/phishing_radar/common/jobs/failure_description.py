import re
from typing import Final

from phishing_radar.common.models.job_run import MAX_MESSAGE_LENGTH

_DOT_BETWEEN_WORDS: Final = re.compile(r"(?<=\w)\.(?=\w)")


def describe_failure(error: Exception) -> str:
    """The error's type and text, defanged and cut to fit a message."""
    text = f"{type(error).__name__}: {error}".replace("http", "hxxp")
    return _DOT_BETWEEN_WORDS.sub("[.]", text)[:MAX_MESSAGE_LENGTH]
