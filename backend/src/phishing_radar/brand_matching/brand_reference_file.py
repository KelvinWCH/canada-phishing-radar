import dataclasses
import hashlib
import json
import tempfile
from pathlib import Path
from typing import Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.brand_matching.models.visual_closeness import PAGE_SOURCE_PATTERN
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind

REFERENCE_FILE_NAME: Final = "brand-references.json"
MATCHER_VERSION_PREFIX: Final = "clip-b32-"
_VERSION_HASH_LENGTH: Final = 12
_SOURCE_FIELD_PATTERN: Final = f"^{PAGE_SOURCE_PATTERN}$"


class _ReferenceFileModel(BaseModel):
    """Settings for the file's models: immutable, strict and no unknown keys (we write it ourselves)."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")


class ReferenceEmbedding(_ReferenceFileModel):
    """One brand page's embedding; ``source`` says where its screenshot came from (``urlscan:<scan id>``)."""

    brand_id: str
    source: str = Field(pattern=_SOURCE_FIELD_PATTERN)
    embedding: tuple[float, ...]


class UnbrandedEmbedding(_ReferenceFileModel):
    """An ordinary page's embedding (``capture:<capture id>``): one that looks like none of the brands."""

    source: str = Field(pattern=_SOURCE_FIELD_PATTERN)
    embedding: tuple[float, ...]


class DefaultPageEmbedding(_ReferenceFileModel):
    """A default page reference's embedding (``capture:<capture id>``), with the kind of page and whose."""

    source: str = Field(pattern=_SOURCE_FIELD_PATTERN)
    kind: DefaultPageKind
    product_name: str | None
    embedding: tuple[float, ...]

    @property
    def default_page(self) -> DefaultPage:
        return DefaultPage(kind=self.kind, product_name=self.product_name)


class BrandReferenceFile(_ReferenceFileModel):
    """Everything the matcher needs besides the encoder, tied to the encoder it was built with."""

    schema_version: Literal[2]
    matcher_version: str
    encoder_sha256: str
    built_at: str
    thresholds: MatchThresholds
    references: tuple[ReferenceEmbedding, ...]
    unbranded_pages: tuple[UnbrandedEmbedding, ...]
    default_pages: tuple[DefaultPageEmbedding, ...]

    @classmethod
    def read(cls, folder: Path) -> Self:
        path = folder / REFERENCE_FILE_NAME
        try:
            reference_file = cls.model_validate_json(path.read_bytes())
        except (OSError, ValidationError, InvalidValueError) as error:
            raise ConfigurationError(f"no readable brand reference file at {path}") from error
        sizes = (
            {len(entry.embedding) for entry in reference_file.references}
            | {len(entry.embedding) for entry in reference_file.unbranded_pages}
            | {len(entry.embedding) for entry in reference_file.default_pages}
        )
        if not reference_file.references or len(sizes) != 1:
            raise ConfigurationError(f"{path} needs references, and embeddings of one size")
        if reference_file.default_pages and reference_file.thresholds.min_default_page_similarity is None:
            raise ConfigurationError(f"{path} has default pages but no min_default_page_similarity")
        return reference_file

    def write(self, folder: Path) -> Path:
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / REFERENCE_FILE_NAME
        with tempfile.NamedTemporaryFile(
            "w", dir=folder, suffix=".tmp", delete=False, encoding="utf-8"
        ) as handle:
            handle.write(self.model_dump_json())
            temporary_path = Path(handle.name)
        temporary_path.chmod(0o644)
        temporary_path.replace(path)
        return path


def matcher_version_for(
    *,
    encoder_sha256: str,
    thresholds: MatchThresholds,
    references: tuple[ReferenceEmbedding, ...],
    unbranded_pages: tuple[UnbrandedEmbedding, ...],
    default_pages: tuple[DefaultPageEmbedding, ...],
) -> str:
    """A version that changes whenever the encoder, the thresholds or any reference does."""
    threshold_values = {
        name: value for name, value in dataclasses.asdict(thresholds).items() if value is not None
    }
    hashed: dict[str, object] = {
        "encoder_sha256": encoder_sha256,
        "thresholds": threshold_values,
        "references": [entry.model_dump() for entry in references],
        "unbranded_pages": [entry.model_dump() for entry in unbranded_pages],
    }
    if default_pages:
        hashed["default_pages"] = [entry.model_dump(mode="json") for entry in default_pages]
    content = json.dumps(hashed, sort_keys=True)
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    return f"{MATCHER_VERSION_PREFIX}{digest[:_VERSION_HASH_LENGTH]}"
