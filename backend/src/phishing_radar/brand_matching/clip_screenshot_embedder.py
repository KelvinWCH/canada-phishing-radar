import io
import os
import struct
import zlib
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Final, Literal, Protocol

import numpy as np
from numpy.typing import NDArray
from PIL import Image
from pydantic import BaseModel, ConfigDict, ValidationError

from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError

ENCODER_FILE_NAME: Final = "image-encoder.onnx"
ENCODER_METADATA_FILE_NAME: Final = "image-encoder.json"
MAX_SCREENSHOT_WIDTH: Final = 1600
MAX_SCREENSHOT_HEIGHT: Final = 1200
PAGE_WIDTH_PER_HEIGHT: Final = 16 / 10
BACKGROUND_DIFFERENCE: Final = 24
MIN_CONTENT_LINE_SHARE: Final = 0.004
MIN_CONTENT_AREA_SHARE: Final = 0.01
CONTENT_MARGIN_PIXELS: Final = 16
BATCH_SIZE: Final = 8
THREAD_COUNT: Final = 2
VIEW_COUNT: Final = 2
TELEMETRY_SWITCH: Final = "ORT_DISABLE_TELEMETRY"
_PNG_FORMAT: Final = "PNG"
_INPUT_NAME: Final = "pixels"
_OUTPUT_NAME: Final = "embeddings"
_IMAGE_ERRORS: Final = (
    OSError,
    SyntaxError,
    ValueError,
    EOFError,
    struct.error,
    zlib.error,
    Image.DecompressionBombError,
)

type PixelBatch = NDArray[np.float32]
type EmbeddingMatrix = NDArray[np.float32]
type CoverBox = tuple[float, float, float, float]


class EncoderSession(Protocol):
    """The part of ``onnxruntime.InferenceSession`` used here; onnxruntime ships no type information."""

    def run(self, output_names: list[str], input_feed: dict[str, PixelBatch]) -> list[EmbeddingMatrix]: ...


type EncoderSessionFactory = Callable[[Path, int], EncoderSession]


class EncoderMetadata(BaseModel):
    """``image-encoder.json``, written by deploy/jetson/scripts/export_clip_model.py next to the encoder."""

    model_config = ConfigDict(frozen=True, strict=True, extra="forbid")

    schema_version: Literal[1]
    model_name: str
    source: str
    source_revision: str
    source_license: str
    weights_sha256: str
    encoder_sha256: str
    exported_at: str
    image_size: int
    embedding_size: int
    pixel_mean: tuple[float, float, float]
    pixel_std: tuple[float, float, float]
    min_agreement_with_pytorch: float
    versions: dict[str, str]


class ClipScreenshotEmbedder:
    """Embeds screenshots with CLIP ViT-B/32, looking at each one two ways."""

    def __init__(
        self,
        model_folder: Path,
        *,
        thread_count: int = THREAD_COUNT,
        session_factory: EncoderSessionFactory | None = None,
    ) -> None:
        self._model_folder = model_folder
        self._thread_count = thread_count
        self._session_factory = open_cpu_session if session_factory is None else session_factory
        self._loaded_scope_count = 0
        self._kept_session: EncoderSession | None = None

    @property
    def encoder_path(self) -> Path:
        return self._model_folder / ENCODER_FILE_NAME

    def read_metadata(self) -> EncoderMetadata:
        metadata_path = self._model_folder / ENCODER_METADATA_FILE_NAME
        try:
            metadata = EncoderMetadata.model_validate_json(metadata_path.read_bytes())
        except (OSError, ValidationError) as error:
            raise ConfigurationError(f"no readable CLIP encoder metadata at {metadata_path}") from error
        if not self.encoder_path.is_file():
            raise ConfigurationError(f"no CLIP encoder at {self.encoder_path}")
        return metadata

    @contextmanager
    def keep_encoder_loaded(self) -> Iterator[None]:
        self._loaded_scope_count += 1
        try:
            yield
        finally:
            self._loaded_scope_count -= 1
            if self._loaded_scope_count == 0:
                self._kept_session = None

    def embed(self, screenshots: Sequence[bytes]) -> EmbeddingMatrix:
        metadata = self.read_metadata()
        return self._embed_images([_decode(screenshot) for screenshot in screenshots], metadata)

    def embed_covered(self, screenshot: bytes, boxes: Sequence[CoverBox]) -> EmbeddingMatrix:
        for box in boxes:
            left, top, right, bottom = box
            if not (0.0 <= left < right <= 1.0 and 0.0 <= top < bottom <= 1.0):
                raise InvalidValueError(f"a covered box must lie within the page: {box!r}")
        metadata = self.read_metadata()
        page = _crop_top(_decode(screenshot))
        background = _background_color(page)
        covered = [_cover(page, _to_pixel_box(box, page.size), background) for box in boxes]
        return self._embed_images([page, *covered], metadata)

    def _embed_images(self, images: Sequence[Image.Image], metadata: EncoderMetadata) -> EmbeddingMatrix:
        pixels = np.stack([view for image in images for view in _views(image, metadata)])
        session = self._find_session()
        view_embeddings = np.concatenate(
            [_run(session, pixels[start : start + BATCH_SIZE]) for start in range(0, len(pixels), BATCH_SIZE)]
        )
        del session
        joined: EmbeddingMatrix = view_embeddings.reshape(len(images), VIEW_COUNT * metadata.embedding_size)
        scaled: EmbeddingMatrix = (joined / np.float32(np.sqrt(VIEW_COUNT))).astype(np.float32)
        return scaled

    def _find_session(self) -> EncoderSession:
        if self._loaded_scope_count == 0:
            return self._session_factory(self.encoder_path, self._thread_count)
        if self._kept_session is None:
            self._kept_session = self._session_factory(self.encoder_path, self._thread_count)
        return self._kept_session


def open_cpu_session(encoder_path: Path, thread_count: int) -> EncoderSession:
    """An ONNX Runtime session on the CPU, without the memory arena that would keep its peak allocation."""
    os.environ[TELEMETRY_SWITCH] = "1"
    import onnxruntime  # noqa: PLC0415

    onnxruntime.disable_telemetry_events()
    options = onnxruntime.SessionOptions()
    options.enable_cpu_mem_arena = False
    options.intra_op_num_threads = thread_count
    session: EncoderSession = onnxruntime.InferenceSession(
        str(encoder_path), options, providers=["CPUExecutionProvider"]
    )
    return session


def _run(session: EncoderSession, pixels: PixelBatch) -> EmbeddingMatrix:
    embeddings = np.asarray(session.run([_OUTPUT_NAME], {_INPUT_NAME: pixels})[0], dtype=np.float32)
    norms = np.linalg.norm(embeddings, axis=1, keepdims=True)
    return (embeddings / np.maximum(norms, 1e-12)).astype(np.float32)


def _decode(png_bytes: bytes) -> Image.Image:
    try:
        with Image.open(io.BytesIO(png_bytes), formats=[_PNG_FORMAT]) as image:
            width, height = image.size
            if not (0 < width <= MAX_SCREENSHOT_WIDTH and 0 < height <= MAX_SCREENSHOT_HEIGHT):
                raise InvalidValueError(
                    f"screenshot must be at most {MAX_SCREENSHOT_WIDTH}x{MAX_SCREENSHOT_HEIGHT} pixels"
                )
            return image.convert("RGB")
    except _IMAGE_ERRORS as error:
        raise InvalidValueError("screenshot is not a usable PNG") from error


def _views(image: Image.Image, metadata: EncoderMetadata) -> list[PixelBatch]:
    top = _crop_top(image)
    background = _background_color(top)
    return [
        _to_pixels(_pad_square(view, background), metadata)
        for view in (top, _crop_to_content(top, background))
    ]


def _crop_top(image: Image.Image) -> Image.Image:
    width, height = image.size
    return image.crop((0, 0, width, min(height, round(width / PAGE_WIDTH_PER_HEIGHT))))


def _background_color(image: Image.Image) -> tuple[int, int, int]:
    pixels = np.asarray(image, dtype=np.int16)
    border = np.concatenate([pixels[0], pixels[-1], pixels[:, 0], pixels[:, -1]])
    red, green, blue = (int(value) for value in np.median(border, axis=0))
    return red, green, blue


def _crop_to_content(image: Image.Image, background: tuple[int, int, int]) -> Image.Image:
    pixels = np.asarray(image, dtype=np.int16)
    height, width = pixels.shape[:2]
    is_content = np.abs(pixels - np.array(background, dtype=np.int16)).max(axis=2) > BACKGROUND_DIFFERENCE
    rows = np.flatnonzero(is_content.sum(axis=1) > max(2.0, width * MIN_CONTENT_LINE_SHARE))
    columns = np.flatnonzero(is_content.sum(axis=0) > max(2.0, height * MIN_CONTENT_LINE_SHARE))
    if rows.size == 0 or columns.size == 0:
        return image
    top, bottom, left, right = int(rows[0]), int(rows[-1]), int(columns[0]), int(columns[-1])
    if (bottom - top) * (right - left) < MIN_CONTENT_AREA_SHARE * width * height:
        return image
    return image.crop(
        (
            max(0, left - CONTENT_MARGIN_PIXELS),
            max(0, top - CONTENT_MARGIN_PIXELS),
            min(width, right + CONTENT_MARGIN_PIXELS),
            min(height, bottom + CONTENT_MARGIN_PIXELS),
        )
    )


def _to_pixel_box(box: CoverBox, size: tuple[int, int]) -> tuple[int, int, int, int]:
    width, height = size
    left, top, right, bottom = box
    return round(left * width), round(top * height), round(right * width), round(bottom * height)


def _cover(image: Image.Image, box: tuple[int, int, int, int], color: tuple[int, int, int]) -> Image.Image:
    covered = image.copy()
    left, top, right, bottom = box
    if right > left and bottom > top:
        covered.paste(Image.new("RGB", (right - left, bottom - top), color), (left, top))
    return covered


def _pad_square(image: Image.Image, background: tuple[int, int, int]) -> Image.Image:
    width, height = image.size
    side = max(width, height)
    square = Image.new("RGB", (side, side), background)
    square.paste(image, ((side - width) // 2, (side - height) // 2))
    return square


def _to_pixels(image: Image.Image, metadata: EncoderMetadata) -> PixelBatch:
    resized = image.resize((metadata.image_size, metadata.image_size), Image.Resampling.BICUBIC)
    scaled = np.asarray(resized, dtype=np.float32) / 255.0
    normalized = (scaled - np.array(metadata.pixel_mean, dtype=np.float32)) / np.array(
        metadata.pixel_std, dtype=np.float32
    )
    return normalized.transpose(2, 0, 1).astype(np.float32)
