from enum import StrEnum


class PublicScreenshotPolicy(StrEnum):
    """``none`` leaves every screenshot out of the public copy; ``webp`` uploads each as a WebP."""

    NONE = "none"
    WEBP = "webp"
