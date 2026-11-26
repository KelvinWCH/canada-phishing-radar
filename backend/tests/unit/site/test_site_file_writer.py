from pathlib import Path

import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.site import contract
from phishing_radar.site.site_file_writer import SiteFileWriter
from tests.examples.demo_dataset import build_demo

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16


def test_writer_writes_every_file_and_the_manifest_last(tmp_path: Path) -> None:
    demo = build_demo()

    written = SiteFileWriter(tmp_path).write(demo.model_by_file_name, demo.png_bytes_by_file_name)

    assert written[-1] == "manifest.json"
    assert {path.name for path in tmp_path.glob("*.json")} == set(demo.model_by_file_name)
    assert not list(tmp_path.rglob(".tmp-*"))


def test_writer_accepts_a_set_without_model_json_before_a_model_is_trained(tmp_path: Path) -> None:
    demo = build_demo()
    models = dict(demo.model_by_file_name)
    del models["model.json"]

    written = SiteFileWriter(tmp_path).write(models, {})

    assert written[-1] == "manifest.json"
    assert "model.json" not in written
    assert not (tmp_path / "model.json").exists()


def test_writer_refuses_an_incomplete_set_of_files(tmp_path: Path) -> None:
    demo = build_demo()
    models = dict(demo.model_by_file_name)
    del models["graph.json"]

    with pytest.raises(InvalidValueError, match=r"graph\.json"):
        SiteFileWriter(tmp_path).write(models, {})
    assert not (tmp_path / "manifest.json").exists()


def test_writer_refuses_a_model_under_the_wrong_name(tmp_path: Path) -> None:
    demo = build_demo()
    models = dict(demo.model_by_file_name)
    models["graph.json"] = models["brands.json"]

    with pytest.raises(InvalidValueError):
        SiteFileWriter(tmp_path).write(models, {})


@pytest.mark.parametrize(
    ("file_name", "content"),
    [
        ("../escape.png", PNG_BYTES),
        ("abc.png.exe", PNG_BYTES),
        ("ABC.png", PNG_BYTES),
        ("abc123.png", b"GIF89a"),
    ],
)
def test_writer_refuses_unsafe_screenshots(tmp_path: Path, file_name: str, content: bytes) -> None:
    demo = build_demo()

    with pytest.raises(InvalidValueError):
        SiteFileWriter(tmp_path).write(demo.model_by_file_name, {file_name: content})


def test_writer_deletes_the_single_details_file_the_split_files_replaced(tmp_path: Path) -> None:
    demo = build_demo()
    retired = tmp_path / "candidate-details.json"
    retired.write_text('{"candidates": []}', encoding="utf-8")

    written = SiteFileWriter(tmp_path).write(demo.model_by_file_name, {})

    assert not retired.exists()
    assert "candidate-details.json" not in written
    assert all((tmp_path / file_name).is_file() for file_name in contract.CANDIDATE_DETAILS_FILE_NAMES)


def test_old_screenshots_can_be_removed(tmp_path: Path) -> None:
    demo = build_demo()
    writer = SiteFileWriter(tmp_path)
    writer.write(demo.model_by_file_name, {"aa.png": PNG_BYTES, "bb.png": PNG_BYTES})

    removed_count = writer.remove_screenshots_except(frozenset({"aa.png"}))

    assert removed_count == 1
    assert [path.name for path in (tmp_path / "screenshots").iterdir()] == ["aa.png"]


def test_one_screenshot_is_written_into_the_screenshots_folder(tmp_path: Path) -> None:
    writer = SiteFileWriter(tmp_path)

    writer.write_screenshot("aa.png", PNG_BYTES)

    assert (tmp_path / "screenshots" / "aa.png").read_bytes() == PNG_BYTES
    assert not list(tmp_path.rglob(".tmp-*"))


@pytest.mark.parametrize(
    ("file_name", "content"),
    [("../escape.png", PNG_BYTES), ("ABC.png", PNG_BYTES), ("abc123.png", b"GIF89a")],
)
def test_writing_one_unsafe_screenshot_is_refused(tmp_path: Path, file_name: str, content: bytes) -> None:
    with pytest.raises(InvalidValueError):
        SiteFileWriter(tmp_path).write_screenshot(file_name, content)
    assert not list(tmp_path.rglob("*.png"))


def test_the_screenshots_already_published_are_found_but_empty_files_are_left_out(tmp_path: Path) -> None:
    writer = SiteFileWriter(tmp_path)
    assert writer.find_screenshot_file_names() == frozenset()
    writer.write_screenshot("aa.png", PNG_BYTES)
    (tmp_path / "screenshots" / "bb.png").write_bytes(b"")
    (tmp_path / "screenshots" / ".tmp-cc").write_bytes(PNG_BYTES)

    assert writer.find_screenshot_file_names() == frozenset({"aa.png"})
