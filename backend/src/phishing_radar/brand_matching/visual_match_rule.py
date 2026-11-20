from collections.abc import Sequence

import numpy as np
from numpy.typing import NDArray

from phishing_radar.brand_matching.brand_reference_file import BrandReferenceFile
from phishing_radar.brand_matching.models.match_thresholds import MatchThresholds
from phishing_radar.brand_matching.models.visual_closeness import (
    BrandCloseness,
    DefaultPageCloseness,
    VisualCloseness,
)
from phishing_radar.brands.models.brand import BrandId
from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.evidence.models.evidence import VisualBrandMatch

type EmbeddingMatrix = NDArray[np.float32]


class VisualMatchRule:
    """Compares embeddings with the references, and decides whether each looks like a brand."""

    def __init__(self, reference_file: BrandReferenceFile) -> None:
        self._thresholds: MatchThresholds = reference_file.thresholds
        self._reference_brand_ids = tuple(BrandId(entry.brand_id) for entry in reference_file.references)
        self._reference_sources = tuple(entry.source for entry in reference_file.references)
        self._unbranded_sources = tuple(entry.source for entry in reference_file.unbranded_pages)
        self._references = _matrix([entry.embedding for entry in reference_file.references])
        self._unbranded = _matrix(
            [entry.embedding for entry in reference_file.unbranded_pages], width=self._references.shape[1]
        )
        self._default_page_sources = tuple(entry.source for entry in reference_file.default_pages)
        self._default_pages = tuple(entry.default_page for entry in reference_file.default_pages)
        self._default_page_embeddings = _matrix(
            [entry.embedding for entry in reference_file.default_pages], width=self._references.shape[1]
        )

    def compare(self, embeddings: EmbeddingMatrix) -> list[VisualCloseness]:
        reference_similarities = embeddings @ self._references.T
        unbranded_similarities = embeddings @ self._unbranded.T
        default_page_similarities = embeddings @ self._default_page_embeddings.T
        return [
            self._closeness(reference_row, unbranded_row, default_page_row)
            for reference_row, unbranded_row, default_page_row in zip(
                reference_similarities, unbranded_similarities, default_page_similarities, strict=True
            )
        ]

    def match(self, embeddings: EmbeddingMatrix) -> list[VisualBrandMatch | None]:
        return [closeness.find_match() for closeness in self.compare(embeddings)]

    def compare_with_reference(
        self, embeddings: EmbeddingMatrix, reference: BrandCloseness
    ) -> NDArray[np.float32]:
        for index, (brand_id, source) in enumerate(
            zip(self._reference_brand_ids, self._reference_sources, strict=True)
        ):
            if (brand_id, source) == (reference.brand_id, reference.reference_source):
                similarities: NDArray[np.float32] = embeddings @ self._references[index]
                return similarities
        raise ConfigurationError(
            f"no installed reference page {reference.reference_source!r} of brand {reference.brand_id!r}"
        )

    def _closeness(
        self,
        reference_row: NDArray[np.float32],
        unbranded_row: NDArray[np.float32],
        default_page_row: NDArray[np.float32],
    ) -> VisualCloseness:
        best_index_by_brand_id: dict[BrandId, int] = {}
        for index, brand_id in enumerate(self._reference_brand_ids):
            best_index = best_index_by_brand_id.get(brand_id)
            if best_index is None or reference_row[index] > reference_row[best_index]:
                best_index_by_brand_id[brand_id] = index
        brands = sorted(
            (
                BrandCloseness(
                    brand_id=brand_id,
                    reference_source=self._reference_sources[index],
                    similarity_ratio=_clip(float(reference_row[index])),
                )
                for brand_id, index in best_index_by_brand_id.items()
            ),
            key=lambda closeness: (-closeness.similarity_ratio, closeness.brand_id),
        )
        unbranded_index = int(np.argmax(unbranded_row)) if len(unbranded_row) else None
        return VisualCloseness(
            brands=tuple(brands),
            unbranded_similarity_ratio=None
            if unbranded_index is None
            else _clip(float(unbranded_row[unbranded_index])),
            unbranded_source=None if unbranded_index is None else self._unbranded_sources[unbranded_index],
            thresholds=self._thresholds,
            default_page=self._closest_default_page(default_page_row),
        )

    def _closest_default_page(self, default_page_row: NDArray[np.float32]) -> DefaultPageCloseness | None:
        if not len(default_page_row):
            return None
        index = int(np.argmax(default_page_row))
        return DefaultPageCloseness(
            source=self._default_page_sources[index],
            default_page=self._default_pages[index],
            similarity_ratio=_clip(float(default_page_row[index])),
        )


def _matrix(rows: Sequence[tuple[float, ...]], *, width: int | None = None) -> EmbeddingMatrix:
    if not rows:
        return np.zeros((0, width or 0), dtype=np.float32)
    return np.array(rows, dtype=np.float32)


def _clip(similarity: float) -> float:
    return min(1.0, max(-1.0, similarity))
