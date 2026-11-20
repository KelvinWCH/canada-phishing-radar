import gc
import os
import subprocess
import sys
import weakref
from pathlib import Path

import numpy as np
import pytest

from phishing_radar.brand_matching.clip_screenshot_embedder import (
    ENCODER_FILE_NAME,
    ENCODER_METADATA_FILE_NAME,
    ClipScreenshotEmbedder,
    EmbeddingMatrix,
    EncoderSession,
    PixelBatch,
)
from phishing_radar.common.models.errors import ConfigurationError, InvalidValueError
from tests.examples.clip_model_files import (
    BLUE,
    RED,
    TINY_EMBEDDING_SIZE,
    WHITE,
    install_tiny_encoder,
    page_png,
)

SMALL_RED_CARD = page_png(boxes=[((130, 70, 190, 130), RED)])
LARGE_RED_CARD = page_png(boxes=[((20, 10, 300, 190), RED)])
SMALL_BLUE_CARD = page_png(boxes=[((130, 70, 190, 130), BLUE)])


@pytest.fixture
def embedder(tmp_path: Path) -> ClipScreenshotEmbedder:
    install_tiny_encoder(tmp_path)
    return ClipScreenshotEmbedder(tmp_path, thread_count=1)


def test_each_screenshot_becomes_one_row_of_length_one_joining_its_two_views(
    embedder: ClipScreenshotEmbedder,
) -> None:
    embeddings = embedder.embed([SMALL_RED_CARD, SMALL_BLUE_CARD, LARGE_RED_CARD])

    assert embeddings.shape == (3, 2 * TINY_EMBEDDING_SIZE)
    assert embeddings.dtype == np.float32
    np.testing.assert_allclose(np.linalg.norm(embeddings, axis=1), 1.0, rtol=1e-5)


def test_the_same_screenshot_always_gets_the_same_embedding(embedder: ClipScreenshotEmbedder) -> None:
    first, second = embedder.embed([SMALL_RED_CARD, SMALL_RED_CARD])

    np.testing.assert_array_equal(first, second)


def test_a_small_card_looks_closer_to_the_same_card_large_than_to_another_color(
    embedder: ClipScreenshotEmbedder,
) -> None:
    small_red, large_red, small_blue = embedder.embed([SMALL_RED_CARD, LARGE_RED_CARD, SMALL_BLUE_CARD])

    assert float(small_red @ large_red) > float(small_red @ small_blue)


def test_a_tall_screenshot_is_cut_to_the_window_shape_from_the_top(embedder: ClipScreenshotEmbedder) -> None:
    top_only = page_png(size=(320, 200), boxes=[((130, 70, 190, 130), RED)])
    tall = page_png(size=(320, 600), boxes=[((130, 70, 190, 130), RED), ((0, 200, 320, 600), BLUE)])

    first, second = embedder.embed([top_only, tall])

    np.testing.assert_allclose(first, second, atol=1e-6)


def test_a_blank_page_embeds_without_a_content_crop(embedder: ClipScreenshotEmbedder) -> None:
    embeddings = embedder.embed([page_png(background=WHITE)])

    assert np.isfinite(embeddings).all()


@pytest.mark.parametrize(
    "screenshot",
    [
        pytest.param(b"not an image", id="not-an-image"),
        pytest.param(SMALL_RED_CARD[:60], id="cut-short"),
        pytest.param(page_png(image_format="JPEG"), id="jpeg"),
        pytest.param(page_png(size=(1601, 40)), id="too-wide"),
        pytest.param(page_png(size=(40, 1201)), id="too-tall"),
    ],
)
def test_an_unusable_screenshot_is_rejected(embedder: ClipScreenshotEmbedder, screenshot: bytes) -> None:
    with pytest.raises(InvalidValueError, match="screenshot"):
        embedder.embed([screenshot])


def test_covering_boxes_gives_the_page_first_then_one_row_per_covered_box(
    embedder: ClipScreenshotEmbedder,
) -> None:
    rows = embedder.embed_covered(SMALL_RED_CARD, [(0.0, 0.0, 0.25, 0.25), (0.25, 0.25, 0.75, 0.75)])
    (plain,) = embedder.embed([SMALL_RED_CARD])

    assert rows.shape == (3, 2 * TINY_EMBEDDING_SIZE)
    np.testing.assert_allclose(rows[0], plain, atol=1e-6)
    np.testing.assert_allclose(rows[1], plain, atol=1e-6)
    assert float(rows[2] @ plain) < 0.999


@pytest.mark.parametrize(
    "box",
    [
        pytest.param((0.5, 0.0, 0.5, 1.0), id="no-width"),
        pytest.param((0.0, 0.0, 1.2, 1.0), id="past-the-right-edge"),
        pytest.param((-0.1, 0.0, 0.5, 1.0), id="before-the-left-edge"),
    ],
)
def test_a_box_outside_the_page_cannot_be_covered(
    embedder: ClipScreenshotEmbedder, box: tuple[float, float, float, float]
) -> None:
    with pytest.raises(InvalidValueError, match="within the page"):
        embedder.embed_covered(SMALL_RED_CARD, [box])


class _ConstantSession:
    """An encoder session that gives every input the same embedding, without onnxruntime."""

    def run(self, output_names: list[str], input_feed: dict[str, PixelBatch]) -> list[EmbeddingMatrix]:
        (pixels,) = input_feed.values()
        return [np.ones((len(pixels), TINY_EMBEDDING_SIZE), dtype=np.float32) for _ in output_names]


class _CountingSessionFactory:
    """Opens ``_ConstantSession``s, counting the opens and keeping track of which sessions are still held."""

    def __init__(self) -> None:
        self.open_count = 0
        self._opened: list[weakref.ref[_ConstantSession]] = []

    def __call__(self, encoder_path: Path, thread_count: int) -> EncoderSession:
        assert encoder_path.name == ENCODER_FILE_NAME
        assert thread_count == 1
        self.open_count += 1
        session = _ConstantSession()
        self._opened.append(weakref.ref(session))
        return session

    @property
    def held_count(self) -> int:
        gc.collect()
        return sum(1 for reference in self._opened if reference() is not None)


@pytest.fixture
def session_factory() -> _CountingSessionFactory:
    return _CountingSessionFactory()


@pytest.fixture
def counted_embedder(tmp_path: Path, session_factory: _CountingSessionFactory) -> ClipScreenshotEmbedder:
    install_tiny_encoder(tmp_path)
    return ClipScreenshotEmbedder(tmp_path, thread_count=1, session_factory=session_factory)


def test_each_call_outside_keep_encoder_loaded_opens_a_session_and_releases_it(
    counted_embedder: ClipScreenshotEmbedder, session_factory: _CountingSessionFactory
) -> None:
    counted_embedder.embed([SMALL_RED_CARD])
    counted_embedder.embed([SMALL_RED_CARD, SMALL_BLUE_CARD])
    counted_embedder.embed_covered(SMALL_RED_CARD, [(0.0, 0.0, 0.5, 0.5)])

    assert session_factory.open_count == 3
    assert session_factory.held_count == 0


def test_calls_inside_keep_encoder_loaded_share_one_session_released_when_it_ends(
    counted_embedder: ClipScreenshotEmbedder, session_factory: _CountingSessionFactory
) -> None:
    with counted_embedder.keep_encoder_loaded():
        counted_embedder.embed([SMALL_RED_CARD, SMALL_BLUE_CARD])
        for _ in range(3):
            counted_embedder.embed_covered(SMALL_RED_CARD, [(0.0, 0.0, 0.5, 0.5), (0.5, 0.5, 1.0, 1.0)])
        assert session_factory.held_count == 1

    assert session_factory.open_count == 1
    assert session_factory.held_count == 0
    counted_embedder.embed([SMALL_RED_CARD])
    assert session_factory.open_count == 2


def test_keep_encoder_loaded_opens_nothing_until_something_is_embedded(
    counted_embedder: ClipScreenshotEmbedder, session_factory: _CountingSessionFactory
) -> None:
    with counted_embedder.keep_encoder_loaded():
        pass

    assert session_factory.open_count == 0


def test_a_nested_keep_encoder_loaded_block_leaves_the_session_to_the_outer_one(
    counted_embedder: ClipScreenshotEmbedder, session_factory: _CountingSessionFactory
) -> None:
    with counted_embedder.keep_encoder_loaded():
        with counted_embedder.keep_encoder_loaded():
            counted_embedder.embed([SMALL_RED_CARD])
        counted_embedder.embed([SMALL_BLUE_CARD])
        assert session_factory.held_count == 1

    assert session_factory.open_count == 1
    assert session_factory.held_count == 0


def test_a_failed_call_inside_keep_encoder_loaded_still_releases_the_session(
    counted_embedder: ClipScreenshotEmbedder, session_factory: _CountingSessionFactory
) -> None:
    def embed_then_fail() -> None:
        with counted_embedder.keep_encoder_loaded():
            counted_embedder.embed([SMALL_RED_CARD])
            counted_embedder.embed([b"not an image"])

    with pytest.raises(InvalidValueError):
        embed_then_fail()

    assert session_factory.open_count == 1
    assert session_factory.held_count == 0


@pytest.mark.parametrize("missing_file", [ENCODER_FILE_NAME, ENCODER_METADATA_FILE_NAME])
def test_without_the_encoder_or_its_metadata_there_is_nothing_to_embed_with(
    tmp_path: Path, missing_file: str
) -> None:
    install_tiny_encoder(tmp_path)
    (tmp_path / missing_file).unlink()

    with pytest.raises(ConfigurationError):
        ClipScreenshotEmbedder(tmp_path).embed([SMALL_RED_CARD])


def test_metadata_with_unknown_fields_is_refused(tmp_path: Path) -> None:
    install_tiny_encoder(tmp_path)
    metadata_path = tmp_path / ENCODER_METADATA_FILE_NAME
    metadata_path.write_text(metadata_path.read_text()[:-1] + ', "quantization": "int8"}')

    with pytest.raises(ConfigurationError, match="metadata"):
        ClipScreenshotEmbedder(tmp_path).read_metadata()


BACKEND_FOLDER = Path(__file__).resolve().parents[3]
EMBED_ONE_PAGE = """
import os, sys
from pathlib import Path
from phishing_radar.brand_matching.clip_screenshot_embedder import ClipScreenshotEmbedder
from tests.examples.clip_model_files import install_tiny_encoder, page_png
print("loaded on import:", "onnxruntime" in sys.modules)
folder = Path(sys.argv[1])
install_tiny_encoder(folder)
ClipScreenshotEmbedder(folder, thread_count=1).embed([page_png()])
print("switch:", os.environ.get("ORT_DISABLE_TELEMETRY"))
"""


def test_onnxruntime_loads_only_to_embed_and_never_starts_its_usage_reporting(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    environment = {
        name: value
        for name, value in os.environ.items()
        if name not in {"ORT_DISABLE_TELEMETRY", "XDG_CACHE_HOME", "HOME"}
    }

    completed = subprocess.run(  # noqa: S603
        [sys.executable, "-c", EMBED_ONE_PAGE, str(tmp_path / "model")],
        cwd=BACKEND_FOLDER,
        env={**environment, "HOME": str(home)},
        capture_output=True,
        text=True,
        check=True,
        timeout=120,
    )

    assert completed.stdout.splitlines() == ["loaded on import: False", "switch: 1"]
    assert list(home.rglob("*")) == []
