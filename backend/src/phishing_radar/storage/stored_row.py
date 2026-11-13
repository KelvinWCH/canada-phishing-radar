from datetime import UTC, datetime, timedelta
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict


def _as_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None or moment.utcoffset() != timedelta(0):
        raise ValueError("stored times must be timezone-aware UTC")
    return moment.astimezone(UTC)


type UtcDatetime = Annotated[datetime, AfterValidator(_as_utc)]


class StoredRow(BaseModel):
    """Settings for every stored-row model: immutable, strict types, and no unknown columns."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")
