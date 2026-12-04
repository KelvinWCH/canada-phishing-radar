import os
from pathlib import Path

import pytest

from preflight.filesystem_check import FilesystemCheck, is_writable


def test_is_writable_leaves_no_file_behind(tmp_path: Path) -> None:
    assert is_writable(tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_missing_folder_is_not_writable(tmp_path: Path) -> None:
    assert not is_writable(tmp_path / "missing")


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores folder permissions")
def test_read_only_folders_pass_and_a_writable_output_folder_passes(tmp_path: Path) -> None:
    read_only = tmp_path / "read-only"
    read_only.mkdir()
    read_only.chmod(0o555)
    output = tmp_path / "out"
    output.mkdir()
    try:
        unwritable_check, output_check = FilesystemCheck(
            unwritable_folders=(read_only, tmp_path / "missing"), output_folder=output
        ).run()
    finally:
        read_only.chmod(0o755)

    assert unwritable_check.has_passed, unwritable_check.detail
    assert unwritable_check.detail.endswith(f"({tmp_path / 'missing'} not mounted)")
    assert output_check.has_passed


def test_writable_folder_fails_and_a_missing_output_folder_fails(tmp_path: Path) -> None:
    unwritable_check, output_check = FilesystemCheck(
        unwritable_folders=(tmp_path,), output_folder=tmp_path / "missing"
    ).run()

    assert not unwritable_check.has_passed
    assert unwritable_check.detail == f"{tmp_path} is writable"
    assert not output_check.has_passed
