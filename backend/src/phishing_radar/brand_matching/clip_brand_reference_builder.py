import dataclasses
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

import numpy as np

from phishing_radar.brand_matching.brand_reference_file import (
    BrandReferenceFile,
    DefaultPageEmbedding,
    ReferenceEmbedding,
    UnbrandedEmbedding,
    matcher_version_for,
)
from phishing_radar.brand_matching.clip_screenshot_embedder import ClipScreenshotEmbedder
from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.brand_matching.models.visual_closeness import DefaultPageCloseness
from phishing_radar.brand_matching.visual_match_rule import EmbeddingMatrix, VisualMatchRule
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.evidence.models.default_page import DefaultPage, DefaultPageKind

EMBEDDING_DECIMALS: Final = 6


@dataclass(frozen=True, slots=True, kw_only=True)
class ReferenceScreenshot:
    """A screenshot of one of a brand's own pages, and where it came from."""

    brand_id: BrandId
    source: str
    png_bytes: bytes


@dataclass(frozen=True, slots=True, kw_only=True)
class UnbrandedScreenshot:
    """A screenshot of an ordinary page that looks like none of the brands, and where it came from."""

    source: str
    png_bytes: bytes


@dataclass(frozen=True, slots=True, kw_only=True)
class DefaultPageScreenshot:
    """A screenshot of a default page, where it came from, and which default page it shows."""

    source: str
    default_page: DefaultPage
    png_bytes: bytes


@dataclass(frozen=True, slots=True, kw_only=True)
class BrandReferenceReport:
    """What a build produced, and its self-check."""

    matcher_version: str
    reference_count_by_brand_id: dict[BrandId, int]
    unbranded_count: int
    default_page_count_by_kind: dict[DefaultPageKind, int]
    ordinary_sources_that_match: tuple[str, ...]
    unbranded_sources_that_look_default: tuple[str, ...]

    def describe(self) -> str:
        brands = ", ".join(
            f"{brand_id} {count}" for brand_id, count in sorted(self.reference_count_by_brand_id.items())
        )
        default_pages = ", ".join(
            f"{kind.value} {count}" for kind, count in sorted(self.default_page_count_by_kind.items())
        )
        lines = [
            f"matcher version {self.matcher_version}",
            f"references by brand: {brands}",
            f"unbranded pages: {self.unbranded_count}",
            f"default pages: {sum(self.default_page_count_by_kind.values())} ({default_pages or 'none'})",
            f"ordinary pages that match a brand when left out: {len(self.ordinary_sources_that_match)}",
            *(f"  {source}" for source in self.ordinary_sources_that_match),
            f"unbranded pages that look like a default page: {len(self.unbranded_sources_that_look_default)}",
            *(f"  {source}" for source in self.unbranded_sources_that_look_default),
        ]
        return "\n".join(lines)


class ClipBrandReferenceBuilder:
    """Embeds the screenshots with the installed encoder and writes them, with the thresholds, as one file."""

    def __init__(self, embedder: ClipScreenshotEmbedder, clock: Clock) -> None:
        self._embedder = embedder
        self._clock = clock

    def build(
        self,
        references: Sequence[ReferenceScreenshot],
        unbranded: Sequence[UnbrandedScreenshot],
        default_pages: Sequence[DefaultPageScreenshot],
        thresholds: MatchThresholds,
    ) -> BrandReferenceFile:
        if not references:
            raise ConfigurationError("a brand reference file needs at least one reference screenshot")
        if default_pages and thresholds.min_default_page_similarity is None:
            raise ConfigurationError("default pages need a min_default_page_similarity")
        metadata = self._embedder.read_metadata()
        reference_embeddings = self._embedder.embed([screenshot.png_bytes for screenshot in references])
        unbranded_embeddings = (
            self._embedder.embed([screenshot.png_bytes for screenshot in unbranded]) if unbranded else None
        )
        default_page_embeddings = (
            self._embedder.embed([screenshot.png_bytes for screenshot in default_pages])
            if default_pages
            else None
        )
        reference_entries = tuple(
            ReferenceEmbedding(
                brand_id=screenshot.brand_id, source=screenshot.source, embedding=_rounded(row)
            )
            for screenshot, row in zip(references, reference_embeddings, strict=True)
        )
        unbranded_entries = (
            ()
            if unbranded_embeddings is None
            else tuple(
                UnbrandedEmbedding(source=screenshot.source, embedding=_rounded(row))
                for screenshot, row in zip(unbranded, unbranded_embeddings, strict=True)
            )
        )
        default_page_entries = (
            ()
            if default_page_embeddings is None
            else tuple(
                DefaultPageEmbedding(
                    source=screenshot.source,
                    kind=screenshot.default_page.kind,
                    product_name=screenshot.default_page.product_name,
                    embedding=_rounded(row),
                )
                for screenshot, row in zip(default_pages, default_page_embeddings, strict=True)
            )
        )
        return BrandReferenceFile(
            schema_version=2,
            matcher_version=matcher_version_for(
                encoder_sha256=metadata.encoder_sha256,
                thresholds=thresholds,
                references=reference_entries,
                unbranded_pages=unbranded_entries,
                default_pages=default_page_entries,
            ),
            encoder_sha256=metadata.encoder_sha256,
            built_at=self._clock.now().isoformat(),
            thresholds=thresholds,
            references=reference_entries,
            unbranded_pages=unbranded_entries,
            default_pages=default_page_entries,
        )

    def check(self, reference_file: BrandReferenceFile) -> BrandReferenceReport:
        rule = VisualMatchRule(reference_file.model_copy(update={"unbranded_pages": (), "default_pages": ()}))
        unbranded_pages = reference_file.unbranded_pages
        default_pages = reference_file.default_pages
        width = len(reference_file.references[0].embedding)
        unbranded = _embedding_matrix([entry.embedding for entry in unbranded_pages], width)
        defaults = _embedding_matrix([entry.embedding for entry in default_pages], width)
        ordinary = np.vstack([unbranded, defaults])
        unbranded_similarities = ordinary @ unbranded.T
        default_similarities = ordinary @ defaults.T
        for index in range(len(unbranded_pages)):
            unbranded_similarities[index, index] = -np.inf
        for index in range(len(default_pages)):
            default_similarities[len(unbranded_pages) + index, index] = -np.inf
        sources = [entry.source for entry in unbranded_pages] + [entry.source for entry in default_pages]
        matching_sources: list[str] = []
        looking_default_sources: list[str] = []
        for index, closeness in enumerate(rule.compare(ordinary) if len(ordinary) else []):
            unbranded_index = _find_closest(unbranded_similarities[index])
            default_index = _find_closest(default_similarities[index])
            left_out = dataclasses.replace(
                closeness,
                unbranded_similarity_ratio=None
                if unbranded_index is None
                else _clip(float(unbranded_similarities[index, unbranded_index])),
                unbranded_source=None if unbranded_index is None else unbranded_pages[unbranded_index].source,
                default_page=None
                if default_index is None
                else DefaultPageCloseness(
                    source=default_pages[default_index].source,
                    default_page=default_pages[default_index].default_page,
                    similarity_ratio=_clip(float(default_similarities[index, default_index])),
                ),
            )
            if left_out.find_match() is not None:
                matching_sources.append(sources[index])
            if index < len(unbranded_pages) and left_out.find_default_page() is not None:
                looking_default_sources.append(sources[index])
        return BrandReferenceReport(
            matcher_version=reference_file.matcher_version,
            reference_count_by_brand_id=dict(
                Counter(BrandId(entry.brand_id) for entry in reference_file.references)
            ),
            unbranded_count=len(unbranded_pages),
            default_page_count_by_kind=dict(Counter(entry.kind for entry in default_pages)),
            ordinary_sources_that_match=tuple(matching_sources),
            unbranded_sources_that_look_default=tuple(looking_default_sources),
        )


def _embedding_matrix(rows: Sequence[tuple[float, ...]], width: int) -> EmbeddingMatrix:
    if not rows:
        return np.zeros((0, width), dtype=np.float32)
    return np.array(rows, dtype=np.float32)


def _find_closest(similarities: np.ndarray[tuple[int], np.dtype[np.float32]]) -> int | None:
    if not len(similarities):
        return None
    index = int(np.argmax(similarities))
    return None if np.isneginf(similarities[index]) else index


def _clip(similarity: float) -> float:
    return min(1.0, max(-1.0, similarity))


def _rounded(row: np.ndarray[tuple[int], np.dtype[np.float32]]) -> tuple[float, ...]:
    return tuple(round(float(value), EMBEDDING_DECIMALS) for value in row)
