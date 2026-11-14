import tomllib
from datetime import date
from pathlib import Path
from typing import Annotated, Final, Literal, Self, override

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from phishing_radar.candidates.interfaces.candidate_review_log import CandidateReviewLog
from phishing_radar.candidates.models.candidate_review import CandidateReview, ReviewFinding, ReviewVerdict
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError

SCHEMA_VERSION: Final = 1
_DEFANGED_DOT: Final = "[.]"


class _LogModel(BaseModel):
    """Settings shared by the file's models: immutable, strict and no unknown keys (it is our own file)."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")


class _ReviewEntry(_LogModel):
    domain_name: str
    verdict: Annotated[ReviewVerdict, Field(strict=False)]
    note: str
    reviewed_on: date
    finding: Annotated[ReviewFinding | None, Field(strict=False)] = None


class _LogFile(_LogModel):
    schema_version: Literal[1]
    reviewer: str
    reviews: list[_ReviewEntry] = Field(default_factory=list)


class TomlCandidateReviewLog(CandidateReviewLog):
    """Reviews read from a TOML file, in file order."""

    def __init__(self, reviews: list[CandidateReview]) -> None:
        self._reviews = tuple(reviews)

    @classmethod
    def load(cls, path: Path) -> Self:
        try:
            return cls.parse(path.read_text(encoding="utf-8"))
        except OSError as error:
            raise ConfigurationError(f"cannot read the candidate review log {path}") from error

    @classmethod
    def parse(cls, text: str) -> Self:
        try:
            log_file = _LogFile.model_validate(tomllib.loads(text))
        except (tomllib.TOMLDecodeError, ValidationError) as error:
            raise ConfigurationError(f"the candidate review log is invalid: {error}") from error
        reviews = [_build_review(entry, log_file.reviewer) for entry in log_file.reviews]
        domain_names = [review.domain_name for review in reviews]
        repeated = sorted({name.value for name in domain_names if domain_names.count(name) > 1})
        if repeated:
            shown = ", ".join(name.replace(".", _DEFANGED_DOT) for name in repeated)
            raise ConfigurationError(f"the candidate review log reviews a name more than once: {shown}")
        return cls(reviews)

    @override
    def find_all(self) -> list[CandidateReview]:
        return list(self._reviews)


def _build_review(entry: _ReviewEntry, reviewer: str) -> CandidateReview:
    if "." in entry.domain_name.replace(_DEFANGED_DOT, ""):
        raise ConfigurationError(
            f"write every dot of a reviewed name as {_DEFANGED_DOT}: "
            f"{entry.domain_name.replace(_DEFANGED_DOT, '.').replace('.', _DEFANGED_DOT)}"
        )
    try:
        return CandidateReview(
            domain_name=DomainName.parse(entry.domain_name.replace(_DEFANGED_DOT, ".")),
            verdict=entry.verdict,
            note=entry.note,
            reviewer=reviewer,
            reviewed_on=entry.reviewed_on,
            finding=entry.finding,
        )
    except InvalidValueError as error:
        raise ConfigurationError(f"the candidate review log has an invalid review: {error}") from error
