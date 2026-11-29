from pathlib import Path

from phishing_radar.storage.folder_storage_meter import FolderStorageMeter


def test_adds_up_regular_files_in_every_subfolder_without_following_links(tmp_path: Path) -> None:
    (tmp_path / "parquet" / "day=2026-12-09").mkdir(parents=True)
    (tmp_path / "parquet" / "day=2026-12-09" / "part-1.parquet").write_bytes(b"x" * 300)
    (tmp_path / "site-data").mkdir()
    (tmp_path / "site-data" / "manifest.json").write_bytes(b"y" * 50)
    outside = tmp_path.parent / f"{tmp_path.name}-outside.bin"
    outside.write_bytes(b"z" * 10_000)
    (tmp_path / "link.bin").symlink_to(outside)

    meter = FolderStorageMeter(tmp_path)

    assert meter.measure_data_bytes() == 350
    assert meter.measure_free_bytes() > 0


def test_a_missing_folder_measures_as_empty(tmp_path: Path) -> None:
    meter = FolderStorageMeter(tmp_path / "missing")

    assert meter.measure_data_bytes() == 0
    assert meter.measure_free_bytes() == 0
