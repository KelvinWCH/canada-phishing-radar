import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from phishing_radar.brand_matching.models.brand_reference import MAX_SHOWS_LENGTH, BrandReference
from phishing_radar.brand_matching.models.default_page_reference import (
    MAX_PRODUCT_NAME_LENGTH,
    DefaultPageReference,
)
from phishing_radar.brand_matching.models.match_thresholds import MAX_MARGIN, MatchThresholds
from phishing_radar.brands.models.brand import Brand, BrandId
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.common.models.url import Url
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind
from phishing_radar.evidence.models.evidence import CaptureId, parse_capture_id


class _ListModel(BaseModel):
    """Settings for the file's models: immutable, strict and no unknown keys (it is our own file)."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")


class _ReferenceEntry(_ListModel):
    brand_id: str
    urlscan_scan_id: str
    page_url: str
    shows: str = Field(min_length=1, max_length=MAX_SHOWS_LENGTH)
    checked_on: date


class _DefaultPageEntry(_ListModel):
    capture_id: str
    kind: str
    product_name: str | None = Field(default=None, min_length=1, max_length=MAX_PRODUCT_NAME_LENGTH)
    shows: str = Field(min_length=1, max_length=MAX_SHOWS_LENGTH)
    checked_on: date


class _ThresholdsEntry(_ListModel):
    min_similarity: float = Field(ge=0.0, le=1.0)
    min_margin_over_unbranded: float = Field(ge=0.0, le=MAX_MARGIN)
    min_margin_over_next_brand: float = Field(ge=0.0, le=MAX_MARGIN)
    min_default_page_similarity: float = Field(ge=0.0, le=1.0)


class _ListFile(_ListModel):
    schema_version: Literal[1]
    thresholds: _ThresholdsEntry
    references: list[_ReferenceEntry] = Field(min_length=1)
    unbranded_capture_ids: list[str] = Field(default_factory=list)
    default_pages: list[_DefaultPageEntry] = Field(default_factory=list)


@dataclass(frozen=True, slots=True, kw_only=True)
class BrandReferenceList:
    """The pages the brand matcher learns from, and the thresholds it applies."""

    thresholds: MatchThresholds
    references: tuple[BrandReference, ...]
    unbranded_capture_ids: tuple[CaptureId, ...]
    default_pages: tuple[DefaultPageReference, ...] = ()

    @classmethod
    def load(cls, path: Path, brands: Sequence[Brand]) -> Self:
        try:
            list_file = _ListFile.model_validate(tomllib.loads(path.read_text(encoding="utf-8")))
        except OSError as error:
            raise ConfigurationError(f"cannot read the brand reference list at {path}") from error
        except tomllib.TOMLDecodeError as error:
            raise ConfigurationError("the brand reference list is not valid TOML") from error
        except ValidationError as error:
            raise ConfigurationError(f"the brand reference list is invalid: {error}") from error
        brand_by_id = {brand.id: brand for brand in brands}
        try:
            references = tuple(_to_reference(entry, brand_by_id) for entry in list_file.references)
            unbranded_capture_ids = tuple(parse_capture_id(raw) for raw in list_file.unbranded_capture_ids)
            default_pages = tuple(_to_default_page_reference(entry) for entry in list_file.default_pages)
        except InvalidValueError as error:
            raise ConfigurationError(f"the brand reference list is invalid: {error}") from error
        if len({reference.urlscan_scan_id for reference in references}) != len(references):
            raise ConfigurationError("the brand reference list names a urlscan.io scan twice")
        listed_capture_ids = [*unbranded_capture_ids, *(page.capture_id for page in default_pages)]
        if len(set(listed_capture_ids)) != len(listed_capture_ids):
            raise ConfigurationError("the brand reference list names a capture twice")
        thresholds = list_file.thresholds
        return cls(
            thresholds=MatchThresholds(
                min_similarity=thresholds.min_similarity,
                min_margin_over_unbranded=thresholds.min_margin_over_unbranded,
                min_margin_over_next_brand=thresholds.min_margin_over_next_brand,
                min_default_page_similarity=thresholds.min_default_page_similarity,
            ),
            references=references,
            unbranded_capture_ids=unbranded_capture_ids,
            default_pages=default_pages,
        )


def _to_reference(entry: _ReferenceEntry, brand_by_id: dict[BrandId, Brand]) -> BrandReference:
    brand = brand_by_id.get(BrandId(entry.brand_id))
    if brand is None:
        raise InvalidValueError(f"no brand {entry.brand_id!r} in the brand catalog")
    page_url = Url.parse(entry.page_url)
    domain_name = page_url.domain_name
    if domain_name is None or not brand.owns(domain_name):
        raise InvalidValueError(f"{entry.page_url!r} is not on one of {brand.id!r}'s official domain names")
    return BrandReference(
        brand_id=brand.id,
        urlscan_scan_id=entry.urlscan_scan_id,
        page_url=page_url,
        shows=entry.shows,
        checked_on=entry.checked_on,
    )


def _to_default_page_reference(entry: _DefaultPageEntry) -> DefaultPageReference:
    try:
        kind = DefaultPageKind(entry.kind)
    except ValueError as error:
        raise InvalidValueError(f"no default page kind {entry.kind!r}") from error
    return DefaultPageReference(
        capture_id=parse_capture_id(entry.capture_id),
        default_page=DefaultPage(kind=kind, product_name=entry.product_name),
        shows=entry.shows,
        checked_on=entry.checked_on,
    )
