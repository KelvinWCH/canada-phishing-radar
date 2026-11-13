import contextlib
import logging
import os
import secrets
import threading
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from datetime import UTC, date
from pathlib import Path
from typing import BinaryIO, Final

import pyarrow as pa
import pyarrow.parquet as pq

from phishing_radar.common.interfaces.clock import Clock
from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.storage.compaction_lock import CompactionLock
from phishing_radar.storage.record_codec import Row
from phishing_radar.storage.table_definition import TableDefinition
from phishing_radar.storage.unsupported_schema_version_error import UnsupportedSchemaVersionError

SCHEMA_VERSION_KEY: Final = b"phishing_radar.schema_version"

REPLACED_FILES_KEY: Final = b"phishing_radar.replaces"

DAY_FOLDER_PREFIX: Final = "day="
DATA_FILE_SUFFIX: Final = ".parquet"
TEMP_FILE_SUFFIX: Final = ".tmp"
LOCK_FILE_NAME: Final = ".compaction.lock"
COMPRESSION: Final = "zstd"
MIN_FILES_TO_COMPACT: Final = 2
MERGED_ROW_GROUP_ROW_COUNT: Final = 128 * 1024
MAX_LISTING_ATTEMPTS: Final = 5
_RANDOM_BYTE_COUNT: Final = 8
_LOGGER: Final = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class _FileFacts:
    """What a data file's footer says, once its schema version has been checked."""

    replaced_file_names: frozenset[str]


class ParquetTable:
    """One table's files: ``<data folder>/<table>/day=YYYY-MM-DD/<UTC timestamp>-<random>.parquet``."""

    def __init__(self, definition: TableDefinition, *, data_folder: Path, clock: Clock) -> None:
        self._definition = definition
        self._folder = data_folder / definition.name
        self._clock = clock
        self._cache_lock = threading.Lock()
        self._facts_by_name_by_folder: dict[Path, dict[str, _FileFacts]] = {}

    @property
    def definition(self) -> TableDefinition:
        return self._definition

    def append(self, day: date, rows: Sequence[Row]) -> None:
        if not rows:
            return
        arrow_table = pa.Table.from_pylist(list(rows), schema=self._file_schema(replaced_file_names=()))
        self._write_file(
            self._day_folder(day), lambda handle: pq.write_table(arrow_table, handle, compression=COMPRESSION)
        )

    def replace_files(self, day: date, rows: Sequence[Row], replaced_paths: Sequence[Path]) -> None:
        folder = self._day_folder(day)
        arrow_table = pa.Table.from_pylist(
            list(rows), schema=self._file_schema(replaced_file_names=[path.name for path in replaced_paths])
        )
        self._write_file(folder, lambda handle: pq.write_table(arrow_table, handle, compression=COMPRESSION))
        for path in replaced_paths:
            path.unlink(missing_ok=True)
        _sync_folder(folder)

    def find_readable_files(self, first_day: date | None = None) -> list[Path]:
        attempts_left = MAX_LISTING_ATTEMPTS
        while True:
            try:
                return self._list_readable_files(first_day)
            except FileNotFoundError:
                attempts_left -= 1
                if not attempts_left:
                    raise

    def find_days(self) -> list[date]:
        return [day for day, _ in self._day_folders(first_day=None)]

    def compact(self, day: date) -> int:
        today = self._clock.now().astimezone(UTC).date()
        if day >= today:
            raise InvalidValueError(f"only days before {today} are finished and can be compacted, not {day}")
        folder = self._day_folder(day)
        if not folder.is_dir():
            return 0
        lock = CompactionLock(self._folder / LOCK_FILE_NAME, clock=self._clock)
        if not lock.acquire():
            _LOGGER.info(
                "Skipped compacting %s %s: another compaction holds the lock", self._definition.name, day
            )
            return 0
        try:
            return self._compact_folder(folder)
        finally:
            lock.release()

    def compact_finished_days(self) -> int:
        today = self._clock.now().astimezone(UTC).date()
        return sum(self.compact(day) for day in self.find_days() if day < today)

    def _compact_folder(self, folder: Path) -> int:
        paths = _data_files(folder)
        replaced_names = _replaced_names(self._facts_for(folder, paths).values())
        for path in paths:
            if path.name in replaced_names:
                path.unlink(missing_ok=True)
        inputs = [path for path in paths if path.name not in replaced_names]
        if len(inputs) < MIN_FILES_TO_COMPACT:
            return 0
        schema = self._file_schema(replaced_file_names=[path.name for path in inputs])
        self._write_file(folder, lambda handle: self._merge_files(inputs, handle, schema))
        for path in inputs:
            path.unlink(missing_ok=True)
        _sync_folder(folder)
        _LOGGER.info("Compacted %d files of %s in %s", len(inputs), self._definition.name, folder.name)
        return len(inputs)

    def _merge_files(self, inputs: Sequence[Path], handle: BinaryIO, schema: pa.Schema) -> None:
        with pq.ParquetWriter(handle, schema=schema, compression=COMPRESSION) as writer:
            pending: list[pa.RecordBatch] = []
            pending_row_count = 0
            for batch in _plain_batches(inputs):
                pending.append(batch)
                pending_row_count += batch.num_rows
                if pending_row_count >= MERGED_ROW_GROUP_ROW_COUNT:
                    writer.write_table(pa.Table.from_batches(pending, schema=self._definition.schema))
                    pending, pending_row_count = [], 0
            if pending:
                writer.write_table(pa.Table.from_batches(pending, schema=self._definition.schema))

    def _list_readable_files(self, first_day: date | None) -> list[Path]:
        readable: list[Path] = []
        for _, folder in self._day_folders(first_day):
            paths = _data_files(folder)
            replaced_names = _replaced_names(self._facts_for(folder, paths).values())
            readable.extend(path for path in paths if path.name not in replaced_names)
        return readable

    def _facts_for(self, folder: Path, paths: Sequence[Path]) -> dict[str, _FileFacts]:
        with self._cache_lock:
            known_facts_by_name = self._facts_by_name_by_folder.get(folder, {})
        facts_by_name: dict[str, _FileFacts] = {}
        for path in paths:
            known_facts = known_facts_by_name.get(path.name)
            facts_by_name[path.name] = self._read_facts(path) if known_facts is None else known_facts
        with self._cache_lock:
            self._facts_by_name_by_folder[folder] = facts_by_name
        return facts_by_name

    def _read_facts(self, path: Path) -> _FileFacts:
        try:
            schema = pq.read_schema(path)
        except pa.ArrowInvalid as error:
            raise UnsupportedSchemaVersionError(f"{self._describe(path)} has no readable footer") from error
        metadata = schema.metadata or {}
        expected_version = str(self._definition.schema_version)
        stored_version = metadata.get(SCHEMA_VERSION_KEY, b"").decode("ascii", errors="replace")
        if stored_version != expected_version:
            raise UnsupportedSchemaVersionError(
                f"{self._describe(path)} has schema version {stored_version or 'none'}; "
                f"this build reads version {expected_version} only"
            )
        if not schema.equals(self._definition.schema, check_metadata=False):
            raise UnsupportedSchemaVersionError(
                f"{self._describe(path)} doesn't have the columns of schema version {expected_version}"
            )
        replaced_text = metadata.get(REPLACED_FILES_KEY, b"").decode("utf-8")
        return _FileFacts(frozenset(replaced_text.split("\n")) if replaced_text else frozenset())

    def _day_folders(self, first_day: date | None) -> list[tuple[date, Path]]:
        if not self._folder.is_dir():
            return []
        day_folders: list[tuple[date, Path]] = []
        for child in self._folder.iterdir():
            day = _parse_day_folder_name(child.name)
            if day is not None and (first_day is None or day >= first_day) and child.is_dir():
                day_folders.append((day, child))
        return sorted(day_folders)

    def _day_folder(self, day: date) -> Path:
        return self._folder / f"{DAY_FOLDER_PREFIX}{day.isoformat()}"

    def _file_schema(self, *, replaced_file_names: Sequence[str]) -> pa.Schema:
        metadata = {SCHEMA_VERSION_KEY: str(self._definition.schema_version).encode("ascii")}
        if replaced_file_names:
            metadata[REPLACED_FILES_KEY] = "\n".join(replaced_file_names).encode("utf-8")
        return self._definition.schema.with_metadata(metadata)

    def _write_file(self, folder: Path, write: Callable[[BinaryIO], None]) -> None:
        folder.mkdir(parents=True, exist_ok=True)
        final_path = folder / self._new_file_name()
        temp_path = folder / f".{final_path.name}{TEMP_FILE_SUFFIX}"
        try:
            with temp_path.open("xb") as handle:
                write(handle)
                handle.flush()
                os.fsync(handle.fileno())
            temp_path.replace(final_path)
        except BaseException:
            temp_path.unlink(missing_ok=True)
            raise
        _sync_folder(folder)

    def _new_file_name(self) -> str:
        written_at = self._clock.now().astimezone(UTC)
        return f"{written_at:%Y%m%dT%H%M%S%f}Z-{secrets.token_hex(_RANDOM_BYTE_COUNT)}{DATA_FILE_SUFFIX}"

    def _describe(self, path: Path) -> str:
        return f"{self._definition.name}/{path.parent.name}/{path.name}"


def _parse_day_folder_name(name: str) -> date | None:
    if not name.startswith(DAY_FOLDER_PREFIX):
        return None
    try:
        day = date.fromisoformat(name.removeprefix(DAY_FOLDER_PREFIX))
    except ValueError:
        return None
    return day if name == f"{DAY_FOLDER_PREFIX}{day.isoformat()}" else None


def _data_files(folder: Path) -> list[Path]:
    return sorted(folder.glob(f"*{DATA_FILE_SUFFIX}"))


def _replaced_names(facts: Iterable[_FileFacts]) -> frozenset[str]:
    return frozenset(name for file_facts in facts for name in file_facts.replaced_file_names)


def _plain_batches(paths: Sequence[Path]) -> Iterator[pa.RecordBatch]:
    for path in paths:
        with pq.ParquetFile(path) as parquet_file:
            for batch in parquet_file.iter_batches():
                yield batch.replace_schema_metadata(None)


def _sync_folder(folder: Path) -> None:
    try:
        descriptor = os.open(folder, os.O_RDONLY)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(descriptor)
    finally:
        os.close(descriptor)
