import hashlib
import io
import shutil
from collections.abc import Sequence
from pathlib import Path
from typing import Final

from PIL import Image

from phishing_radar.brand_matching.clip_screenshot_embedder import (
    ENCODER_FILE_NAME,
    ENCODER_METADATA_FILE_NAME,
    EncoderMetadata,
)

TINY_ENCODER_PATH: Final = (
    Path(__file__).resolve().parents[1] / "fixtures" / "detection" / "tiny-image-encoder.onnx"
)
TINY_EMBEDDING_SIZE: Final = 8
TINY_IMAGE_SIZE: Final = 32

type Color = tuple[int, int, int]
type Box = tuple[int, int, int, int]

WHITE: Final[Color] = (255, 255, 255)
RED: Final[Color] = (200, 30, 40)
BLUE: Final[Color] = (20, 60, 200)
GREEN: Final[Color] = (30, 160, 60)


def install_tiny_encoder(folder: Path) -> EncoderMetadata:
    """Copy the tiny encoder into ``folder`` and write metadata for it, as the export script would."""
    folder.mkdir(parents=True, exist_ok=True)
    encoder_path = folder / ENCODER_FILE_NAME
    shutil.copyfile(TINY_ENCODER_PATH, encoder_path)
    metadata = EncoderMetadata(
        schema_version=1,
        model_name="tiny-test-encoder",
        source="tests/fixtures/detection",
        source_revision="1",
        source_license="MIT",
        weights_sha256="0" * 64,
        encoder_sha256=hashlib.sha256(encoder_path.read_bytes()).hexdigest(),
        exported_at="2026-12-10T00:00:00+00:00",
        image_size=TINY_IMAGE_SIZE,
        embedding_size=TINY_EMBEDDING_SIZE,
        pixel_mean=(0.48145466, 0.4578275, 0.40821073),
        pixel_std=(0.26862954, 0.26130258, 0.27577711),
        min_agreement_with_pytorch=1.0,
        versions={"onnx": "1.23.2"},
    )
    (folder / ENCODER_METADATA_FILE_NAME).write_text(metadata.model_dump_json(), encoding="utf-8")
    return metadata


def page_png(
    *,
    size: tuple[int, int] = (320, 200),
    background: Color = WHITE,
    boxes: Sequence[tuple[Box, Color]] = (),
    image_format: str = "PNG",
) -> bytes:
    """A flat page in ``background`` with filled ``boxes`` (left, top, right, bottom) drawn on it."""
    image = Image.new("RGB", size, background)
    for box, color in boxes:
        image.paste(color, box)
    buffer = io.BytesIO()
    image.save(buffer, format=image_format)
    return buffer.getvalue()
