import json
import os
import stat
from datetime import timedelta
from pathlib import Path

import pytest

from captures.capture_errors import ResultNotWrittenError
from captures.capture_progress import CaptureProgress
from captures.capture_result import SCREENSHOT_FILE_NAME, CaptureStatus
from captures.result_writer import (
    MAX_SCREENSHOT_BYTES,
    PNG_SIGNATURE,
    RESULT_FILE_NAME,
    ResultWriter,
)
from tests.fakes import START


def _empty_progress() -> CaptureProgress:
    return CaptureProgress(capture_id=None, candidate_id=None, requested_url=None, started_at=START)


def test_write_result_writes_json_readable_by_everyone(tmp_path: Path) -> None:
    result = _empty_progress().to_result(
        status=CaptureStatus.TIMEOUT,
        error="capture deadline reached",
        finished_at=START + timedelta(seconds=30),
    )

    ResultWriter(tmp_path).write_result(result)

    result_file = tmp_path / RESULT_FILE_NAME
    assert json.loads(result_file.read_text(encoding="ascii"))["status"] == "timeout"
    assert stat.S_IMODE(result_file.stat().st_mode) == 0o644
    assert sorted(path.name for path in tmp_path.iterdir()) == [RESULT_FILE_NAME]


def test_write_result_replaces_nothing_but_its_own_file(tmp_path: Path) -> None:
    writer = ResultWriter(tmp_path)
    progress = _empty_progress()
    writer.write_result(progress.to_result(status=CaptureStatus.ERROR, error="first", finished_at=START))
    writer.write_result(progress.to_result(status=CaptureStatus.ERROR, error="second", finished_at=START))

    assert json.loads((tmp_path / RESULT_FILE_NAME).read_text(encoding="ascii"))["error"] == "second"
    assert len(list(tmp_path.iterdir())) == 1


def test_write_screenshot_saves_png_bytes(tmp_path: Path) -> None:
    png_bytes = PNG_SIGNATURE + b"rest of the image"

    file_name = ResultWriter(tmp_path).write_screenshot(png_bytes)

    assert file_name == SCREENSHOT_FILE_NAME
    assert (tmp_path / SCREENSHOT_FILE_NAME).read_bytes() == png_bytes


@pytest.mark.parametrize("png_bytes", [b"GIF89a", b"", PNG_SIGNATURE + b"\x00" * MAX_SCREENSHOT_BYTES])
def test_write_screenshot_refuses_anything_but_a_sensible_png(tmp_path: Path, png_bytes: bytes) -> None:
    with pytest.raises(ResultNotWrittenError):
        ResultWriter(tmp_path).write_screenshot(png_bytes)

    assert list(tmp_path.iterdir()) == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores folder permissions")
def test_unwritable_folder_raises_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    folder = tmp_path / "read-only"
    folder.mkdir()
    folder.chmod(0o555)
    try:
        with pytest.raises(ResultNotWrittenError):
            ResultWriter(folder).write_screenshot(PNG_SIGNATURE)
        assert list(folder.iterdir()) == []
    finally:
        folder.chmod(0o755)


def test_remove_temporary_files_deletes_only_half_written_files(tmp_path: Path) -> None:
    (tmp_path / ".result.json.abc123.tmp").write_text("{", encoding="ascii")
    (tmp_path / RESULT_FILE_NAME).write_text("{}", encoding="ascii")

    ResultWriter(tmp_path).remove_temporary_files()

    assert sorted(path.name for path in tmp_path.iterdir()) == [RESULT_FILE_NAME]
