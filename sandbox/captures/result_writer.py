import contextlib
import os
import secrets
from pathlib import Path
from typing import Final

from captures.capture_errors import ResultNotWrittenError
from captures.capture_result import SCREENSHOT_FILE_NAME, CaptureResult

RESULT_FILE_NAME: Final = "result.json"
FILE_MODE: Final = 0o644
PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"
MAX_SCREENSHOT_BYTES: Final = 16 * 1024 * 1024
TEMPORARY_SUFFIX: Final = ".tmp"
_OPEN_FLAGS: Final = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC


class ResultWriter:
    """Writes ``screenshot.png`` and ``result.json`` into one folder, never leaving a half-written file."""

    def __init__(self, output_folder: Path) -> None:
        self._output_folder = output_folder

    @property
    def output_folder(self) -> Path:
        return self._output_folder

    def write_screenshot(self, png_bytes: bytes) -> str:
        if not png_bytes.startswith(PNG_SIGNATURE) or len(png_bytes) > MAX_SCREENSHOT_BYTES:
            raise ResultNotWrittenError("screenshot is not a PNG of a sensible size")
        self._write_atomically(SCREENSHOT_FILE_NAME, png_bytes)
        return SCREENSHOT_FILE_NAME

    def write_result(self, result: CaptureResult) -> None:
        self._write_atomically(RESULT_FILE_NAME, result.to_json_bytes())

    def remove_temporary_files(self) -> None:
        with contextlib.suppress(OSError):
            for path in self._output_folder.glob(f".*{TEMPORARY_SUFFIX}"):
                path.unlink(missing_ok=True)

    def _write_atomically(self, file_name: str, content: bytes) -> None:
        temporary_path = self._output_folder / f".{file_name}.{secrets.token_hex(6)}{TEMPORARY_SUFFIX}"
        try:
            descriptor = os.open(temporary_path, _OPEN_FLAGS, FILE_MODE)
            try:
                os.fchmod(descriptor, FILE_MODE)
                _write_all(descriptor, content)
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            temporary_path.replace(self._output_folder / file_name)
        except OSError as error:
            with contextlib.suppress(OSError):
                temporary_path.unlink(missing_ok=True)
            raise ResultNotWrittenError(f"cannot write {file_name}") from error


def _write_all(descriptor: int, content: bytes) -> None:
    written = 0
    while written < len(content):
        written += os.write(descriptor, content[written:])
