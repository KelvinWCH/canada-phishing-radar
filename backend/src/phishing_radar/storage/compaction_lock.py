import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Final

from phishing_radar.common.interfaces.clock import Clock

STALE_LOCK_AGE: Final = timedelta(hours=1)


class CompactionLock:
    """An exclusive lock file, created with ``O_EXCL`` so that only one process can create it."""

    def __init__(self, path: Path, *, clock: Clock) -> None:
        self._path = path
        self._clock = clock

    def acquire(self) -> bool:
        if self._try_create():
            return True
        if not self._is_stale():
            return False
        self._path.unlink(missing_ok=True)
        return self._try_create()

    def release(self) -> None:
        self._path.unlink(missing_ok=True)

    def _try_create(self) -> bool:
        try:
            descriptor = os.open(self._path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError:
            return False
        os.close(descriptor)
        return True

    def _is_stale(self) -> bool:
        try:
            modified_at = datetime.fromtimestamp(self._path.stat().st_mtime, tz=UTC)
        except FileNotFoundError:
            return True
        return self._clock.now() - modified_at > STALE_LOCK_AGE
