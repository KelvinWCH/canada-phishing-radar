from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Final

import pyarrow.parquet as pq

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.storage.parquet_table import (
    DATA_FILE_SUFFIX,
    REPLACED_FILES_KEY,
    SCHEMA_VERSION_KEY,
    ParquetTable,
)
from phishing_radar.storage.record_codec import CellValue, Row
from phishing_radar.storage.unsupported_schema_version_error import UnsupportedSchemaVersionError
from phishing_radar.storage.visual_brand_check_codec import VISUAL_BRAND_CHECKS_TABLE

UPGRADED_SCHEMA_VERSION: Final = 2
_UPGRADED_VERSION_TEXT: Final = str(UPGRADED_SCHEMA_VERSION).encode("ascii")
_CURRENT_SCHEMA_VERSION: Final = str(VISUAL_BRAND_CHECKS_TABLE.schema_version).encode("ascii")


def upgrade_visual_brand_checks(data_folder: Path, clock: Clock) -> int:
    """Rewrite every version 2 file of ``visual_brand_checks`` in version 3; return how many checks moved."""
    table = ParquetTable(VISUAL_BRAND_CHECKS_TABLE, data_folder=data_folder, clock=clock)
    upgraded_count = 0
    for day in table.find_days():
        day_folder = data_folder / VISUAL_BRAND_CHECKS_TABLE.name / f"day={day.isoformat()}"
        metadata_by_path: dict[Path, Mapping[bytes, bytes]] = {
            path: pq.read_schema(path).metadata or {}
            for path in sorted(day_folder.glob(f"*{DATA_FILE_SUFFIX}"))
        }
        old_paths = [
            path
            for path, metadata in metadata_by_path.items()
            if _version_of(path, metadata) == UPGRADED_SCHEMA_VERSION
        ]
        if not old_paths:
            continue
        rewritten_names = _replaced_names(
            metadata
            for metadata in metadata_by_path.values()
            if metadata.get(SCHEMA_VERSION_KEY) == _CURRENT_SCHEMA_VERSION
        )
        for path in old_paths:
            if path.name in rewritten_names:
                path.unlink()
        pending_paths = [path for path in old_paths if path.name not in rewritten_names]
        if not pending_paths:
            continue
        compacted_names = _replaced_names(metadata_by_path[path] for path in pending_paths)
        rows = [
            _upgraded_row(row)
            for path in pending_paths
            if path.name not in compacted_names
            for row in pq.read_table(path).to_pylist()
        ]
        table.replace_files(day, rows, pending_paths)
        upgraded_count += len(rows)
    return upgraded_count


def _version_of(path: Path, metadata: Mapping[bytes, bytes]) -> int:
    version = metadata.get(SCHEMA_VERSION_KEY, b"")
    if version == _UPGRADED_VERSION_TEXT:
        return UPGRADED_SCHEMA_VERSION
    if version == _CURRENT_SCHEMA_VERSION:
        return VISUAL_BRAND_CHECKS_TABLE.schema_version
    version_text = version.decode("ascii", errors="replace") or "none"
    raise UnsupportedSchemaVersionError(f"{path.parent.name}/{path.name} has schema version {version_text}")


def _replaced_names(metadata_list: Iterable[Mapping[bytes, bytes]]) -> frozenset[str]:
    names: set[str] = set()
    for metadata in metadata_list:
        text = metadata.get(REPLACED_FILES_KEY, b"").decode("utf-8")
        names.update(name for name in text.split("\n") if name)
    return frozenset(names)


def _upgraded_row(row: Mapping[str, CellValue]) -> Row:
    closeness = row["closeness"]
    thresholds = closeness.get("thresholds") if isinstance(closeness, Mapping) else None
    if not isinstance(closeness, Mapping) or not isinstance(thresholds, Mapping):
        raise UnsupportedSchemaVersionError("a version 2 visual brand check has no closeness with thresholds")
    return {
        **row,
        "closeness": {
            **closeness,
            "thresholds": {**thresholds, "min_default_page_similarity": None},
            "default_page": None,
        },
    }
