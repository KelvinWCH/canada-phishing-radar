import logging

import pytest

from phishing_radar.evidence.models.evidence import CaptureId
from phishing_radar.site.published_candidate import PublishedCandidateSelector
from phishing_radar.site.screenshot_collector import (
    ScreenshotCollector,
    screenshot_file_name,
    screenshot_path,
)
from tests.examples.site_snapshot_examples import (
    COMBO_CAPTURE_ID,
    HOMOGLYPH_CAPTURE_ID,
    THRESHOLDS,
    FakeScreenshotStore,
    build_site_snapshot,
    make_png,
)
from tests.fakes.fake_candidate_assessor import FakeCandidateAssessor

CANDIDATES = PublishedCandidateSelector(THRESHOLDS, FakeCandidateAssessor()).select(build_site_snapshot())
CAPTURE_IDS = sorted([COMBO_CAPTURE_ID, HOMOGLYPH_CAPTURE_ID])


class RecordingScreenshotFolder:
    """Keeps written PNGs by file name, and logs every read and write in the order they happen."""

    def __init__(self, store: FakeScreenshotStore) -> None:
        self._store = store
        self.png_bytes_by_file_name: dict[str, bytes] = {}
        self.events: list[str] = []

    def read_screenshot_png(self, capture_id: CaptureId) -> bytes | None:
        self.events.append(f"read {capture_id}")
        return self._store.read_screenshot_png(capture_id)

    def write_screenshot_png(self, file_name: str, png_bytes: bytes) -> None:
        self.events.append(f"write {file_name}")
        self.png_bytes_by_file_name[file_name] = png_bytes


def _collect(
    store: FakeScreenshotStore, published_file_names: frozenset[str] = frozenset()
) -> tuple[frozenset[CaptureId], RecordingScreenshotFolder]:
    folder = RecordingScreenshotFolder(store)
    held_capture_ids = ScreenshotCollector(folder.read_screenshot_png).collect(
        CANDIDATES,
        published_file_names=published_file_names,
        write_screenshot_png=folder.write_screenshot_png,
    )
    return held_capture_ids, folder


def test_screenshots_are_read_only_for_captured_candidates_in_capture_id_order() -> None:
    store = FakeScreenshotStore({COMBO_CAPTURE_ID: make_png(), HOMOGLYPH_CAPTURE_ID: make_png(1280, 800)})

    held_capture_ids, folder = _collect(store)

    assert held_capture_ids == frozenset(CAPTURE_IDS)
    assert store.requested_capture_ids == CAPTURE_IDS
    assert folder.png_bytes_by_file_name == {
        f"{COMBO_CAPTURE_ID}.png": make_png(),
        f"{HOMOGLYPH_CAPTURE_ID}.png": make_png(1280, 800),
    }
    assert screenshot_path(COMBO_CAPTURE_ID) == f"screenshots/{COMBO_CAPTURE_ID}.png"


def test_each_new_screenshot_is_written_before_the_next_one_is_read() -> None:
    store = FakeScreenshotStore({COMBO_CAPTURE_ID: make_png(), HOMOGLYPH_CAPTURE_ID: make_png()})

    _, folder = _collect(store)

    assert folder.events == [
        event
        for capture_id in CAPTURE_IDS
        for event in (f"read {capture_id}", f"write {screenshot_file_name(capture_id)}")
    ]


def test_a_screenshot_already_published_is_kept_without_reading_or_writing_it_again() -> None:
    store = FakeScreenshotStore({COMBO_CAPTURE_ID: make_png(), HOMOGLYPH_CAPTURE_ID: make_png()})

    held_capture_ids, folder = _collect(store, frozenset({screenshot_file_name(COMBO_CAPTURE_ID)}))

    assert held_capture_ids == frozenset(CAPTURE_IDS)
    assert store.requested_capture_ids == [HOMOGLYPH_CAPTURE_ID]
    assert list(folder.png_bytes_by_file_name) == [screenshot_file_name(HOMOGLYPH_CAPTURE_ID)]


def test_a_capture_without_a_screenshot_is_neither_written_nor_held() -> None:
    store = FakeScreenshotStore({COMBO_CAPTURE_ID: make_png()})

    held_capture_ids, folder = _collect(store)

    assert held_capture_ids == frozenset({COMBO_CAPTURE_ID})
    assert list(folder.png_bytes_by_file_name) == [screenshot_file_name(COMBO_CAPTURE_ID)]


@pytest.mark.parametrize(
    "png_bytes",
    [
        make_png(1281, 800),
        make_png(1280, 801),
        b"GIF89a" + bytes(30),
        b"\x89PNG\r\n\x1a\n" + bytes(30),
    ],
)
def test_anything_but_a_png_within_1280_by_800_is_skipped(
    png_bytes: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    store = FakeScreenshotStore({COMBO_CAPTURE_ID: png_bytes})

    with caplog.at_level(logging.WARNING):
        held_capture_ids, folder = _collect(store)

    assert held_capture_ids == frozenset()
    assert folder.png_bytes_by_file_name == {}
    assert COMBO_CAPTURE_ID in caplog.text
