import re
from typing import Final, NewType

CaptureId = NewType("CaptureId", str)
CandidateId = NewType("CandidateId", str)

CAPTURE_ID_PATTERN: Final = re.compile(r"[0-9a-f]{16}")
CANDIDATE_ID_PATTERN: Final = re.compile(r"[0-9a-f]{12}")


def is_capture_id(text: str) -> bool:
    """Whether the text is a capture id: exactly 16 lowercase hexadecimal characters."""
    return CAPTURE_ID_PATTERN.fullmatch(text) is not None


def is_candidate_id(text: str) -> bool:
    """Whether the text is a candidate id: exactly 12 lowercase hexadecimal characters."""
    return CANDIDATE_ID_PATTERN.fullmatch(text) is not None
