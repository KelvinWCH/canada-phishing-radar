import tomllib
from collections.abc import Sequence
from datetime import date
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final, Literal, Self, override

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from phishing_radar.brands.interfaces.brand_catalog import BrandCatalog
from phishing_radar.brands.models.brand import Brand, BrandCategory, BrandId
from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError

SCHEMA_VERSION: Final = 1


class VerificationSource(StrEnum):
    """Where an official domain name was confirmed as the brand's own."""

    WIKIPEDIA_INFOBOX = "Wikipedia infobox"
    WIKIPEDIA_EXTERNAL_LINKS = "Wikipedia external links"
    BRAND_HOME_PAGE_LINKS = "brand home page links"


class _CatalogModel(BaseModel):
    """Settings shared by the file's models: immutable, strict and no unknown keys (it is our own file)."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")


class _OfficialDomainNameEntry(_CatalogModel):
    domain_name: str
    source: Annotated[VerificationSource, Field(strict=False)]
    checked_on: date


class _BrandEntry(_CatalogModel):
    id: str
    display_name: str
    category: Annotated[BrandCategory, Field(strict=False)]
    keywords: list[str] = Field(default_factory=list)
    short_tokens: list[str] = Field(default_factory=list)
    product_words: list[str] = Field(default_factory=list)
    official_domain_names: list[_OfficialDomainNameEntry] = Field(min_length=1)


class _CatalogFile(_CatalogModel):
    schema_version: Literal[1]
    brands: list[_BrandEntry] = Field(min_length=1)


class TomlBrandCatalog(BrandCatalog):
    """Brands read from a TOML file, in file order."""

    def __init__(self, brands: Sequence[Brand]) -> None:
        _check_nothing_repeats(brands)
        self._brands = tuple(brands)
        self._brand_by_id = {brand.id: brand for brand in brands}

    @classmethod
    def load(cls, path: Path) -> Self:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            raise ConfigurationError(f"cannot read the brand catalog at {path}") from error
        return cls.parse(text)

    @classmethod
    def parse(cls, text: str) -> Self:
        try:
            catalog_file = _CatalogFile.model_validate(tomllib.loads(text))
        except tomllib.TOMLDecodeError as error:
            raise ConfigurationError("the brand catalog is not valid TOML") from error
        except ValidationError as error:
            raise ConfigurationError(f"the brand catalog is invalid: {error}") from error
        return cls([_to_brand(entry) for entry in catalog_file.brands])

    @override
    def find_all(self) -> list[Brand]:
        return list(self._brands)

    @override
    def find_by_id(self, brand_id: BrandId) -> Brand | None:
        return self._brand_by_id.get(brand_id)


def _to_brand(entry: _BrandEntry) -> Brand:
    try:
        domain_names = [
            _parse_canonical_domain_name(official.domain_name) for official in entry.official_domain_names
        ]
        brand = Brand(
            id=BrandId(entry.id),
            display_name=entry.display_name,
            category=entry.category,
            official_domain_names=frozenset(domain_names),
            keywords=frozenset(entry.keywords),
            short_tokens=frozenset(entry.short_tokens),
            product_words=frozenset(entry.product_words),
        )
    except InvalidValueError as error:
        raise ConfigurationError(f"brand {entry.id!r} in the catalog is invalid: {error}") from error
    if len(domain_names) != len(brand.official_domain_names):
        raise ConfigurationError(f"brand {entry.id!r} lists an official domain name twice")
    if len(entry.keywords) != len(brand.keywords) or len(entry.short_tokens) != len(brand.short_tokens):
        raise ConfigurationError(f"brand {entry.id!r} lists a keyword or short token twice")
    if len(entry.product_words) != len(brand.product_words):
        raise ConfigurationError(f"brand {entry.id!r} lists a product word twice")
    return brand


def _parse_canonical_domain_name(text: str) -> DomainName:
    domain_name = DomainName.parse(text)
    if domain_name.value != text:
        raise InvalidValueError(f"write {text!r} as {domain_name.value!r}")
    return domain_name


def _check_nothing_repeats(brands: Sequence[Brand]) -> None:
    brand_id_by_key: dict[str, BrandId] = {}
    for brand in brands:
        for kind, values in (
            ("brand id", [brand.id]),
            ("official domain name", [official.value for official in brand.official_domain_names]),
            ("keyword or short token", [*brand.keywords, *brand.short_tokens]),
        ):
            for value in values:
                key = f"{kind}:{value}"
                if key in brand_id_by_key:
                    raise ConfigurationError(
                        f"{kind} {value!r} appears in {brand_id_by_key[key]!r} and {brand.id!r}"
                    )
                brand_id_by_key[key] = brand.id
