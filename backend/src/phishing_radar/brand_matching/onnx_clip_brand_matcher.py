import logging
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Final, override

from phishing_radar.brand_matching.brand_reference_file import REFERENCE_FILE_NAME, BrandReferenceFile
from phishing_radar.brand_matching.clip_screenshot_embedder import (
    ENCODER_FILE_NAME,
    ENCODER_METADATA_FILE_NAME,
    ClipScreenshotEmbedder,
    EncoderSessionFactory,
)
from phishing_radar.brand_matching.cover_window_grid import CoverWindowGrid
from phishing_radar.brand_matching.interfaces.screenshot_brand_matcher import ScreenshotBrandMatcher
from phishing_radar.brand_matching.models.resemblance_map import ResemblanceMap
from phishing_radar.brand_matching.models.visual_closeness import VisualCloseness
from phishing_radar.brand_matching.visual_match_rule import VisualMatchRule
from phishing_radar.common.models.errors import ConfigurationError

COVER_WINDOW_GRID: Final = CoverWindowGrid(column_count=8, row_count=5, window_side=2)
DROP_DECIMALS: Final = 4
_LOGGER: Final = logging.getLogger(__name__)


class OnnxClipBrandMatcher(ScreenshotBrandMatcher):
    """Embeds screenshots with ``ClipScreenshotEmbedder`` and measures them with ``VisualMatchRule``."""

    def __init__(self, model_folder: Path, *, session_factory: EncoderSessionFactory | None = None) -> None:
        self._model_folder = model_folder
        self._embedder = ClipScreenshotEmbedder(model_folder, session_factory=session_factory)
        self._file_states: tuple[_FileState, ...] | None = None
        self._reference_file: BrandReferenceFile | None = None

    @contextmanager
    def keep_model_loaded(self) -> Iterator[None]:
        with self._embedder.keep_encoder_loaded():
            yield

    @property
    @override
    def version(self) -> str | None:
        reference_file = self._current_reference_file()
        return None if reference_file is None else reference_file.matcher_version

    @override
    def compare_screenshots(self, screenshots: Sequence[bytes]) -> list[VisualCloseness]:
        reference_file = self._require_reference_file()
        if not screenshots:
            return []
        return VisualMatchRule(reference_file).compare(self._embedder.embed(screenshots))

    @override
    def map_resemblance(self, screenshot: bytes, closeness: VisualCloseness) -> ResemblanceMap:
        rule = VisualMatchRule(self._require_reference_file())
        grid = COVER_WINDOW_GRID
        closest = closeness.closest
        embeddings = self._embedder.embed_covered(screenshot, grid.find_boxes())
        similarities = rule.compare_with_reference(embeddings, closest)
        window_drops = [float(similarities[0] - similarity) for similarity in similarities[1:]]
        return ResemblanceMap(
            brand_id=closest.brand_id,
            reference_source=closest.reference_source,
            column_count=grid.column_count,
            row_count=grid.row_count,
            similarity_drops=tuple(round(drop, DROP_DECIMALS) for drop in grid.spread_drops(window_drops)),
        )

    def _require_reference_file(self) -> BrandReferenceFile:
        reference_file = self._current_reference_file()
        if reference_file is None:
            raise ConfigurationError("brand matching is off: no CLIP encoder and references are installed")
        return reference_file

    def _current_reference_file(self) -> BrandReferenceFile | None:
        file_states = tuple(
            _file_state(self._model_folder / name)
            for name in (ENCODER_FILE_NAME, ENCODER_METADATA_FILE_NAME, REFERENCE_FILE_NAME)
        )
        if file_states != self._file_states:
            self._file_states = file_states
            self._reference_file = _read_matching_references(self._embedder, self._model_folder)
        return self._reference_file


type _FileState = tuple[int, int] | None


def _file_state(path: Path) -> _FileState:
    try:
        status = path.stat()
    except OSError:
        return None
    return (status.st_mtime_ns, status.st_size)


def _read_matching_references(
    embedder: ClipScreenshotEmbedder, model_folder: Path
) -> BrandReferenceFile | None:
    try:
        metadata = embedder.read_metadata()
        reference_file = BrandReferenceFile.read(model_folder)
    except ConfigurationError as error:
        _LOGGER.warning("brand matching is off: %s", error)
        return None
    if reference_file.encoder_sha256 != metadata.encoder_sha256:
        _LOGGER.warning(
            "brand matching is off: the references in %s were built with another encoder", model_folder
        )
        return None
    return reference_file
