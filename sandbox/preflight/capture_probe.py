import contextlib
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Final, Self

from captures.capture_errors import InvalidValueError
from captures.capture_result import MAX_RESULT_BYTES, SCREENSHOT_FILE_NAME
from captures.result_writer import PNG_SIGNATURE, RESULT_FILE_NAME

PROBE_EXIT_LIMIT_SECONDS: Final = 40.0
PNG_HEADER_BYTES: Final = 24
PROC_FOLDER: Final = Path("/proc")
LEFTOVER_PROCESS_MARKERS: Final = (b"/ms-playwright/", b"playwright/driver")


@dataclass(frozen=True, slots=True, kw_only=True)
class ProbeResultFacts:
    """The parts of a capture's result.json the preflight checks."""

    status: str
    error: str | None
    final_url: str | None
    has_login_form: bool | None
    form_action_domain_names: tuple[str, ...]
    html_sha256: str | None
    duration_seconds: float

    @classmethod
    def read(cls, path: Path) -> Self | None:
        try:
            with path.open("rb") as result_file:
                raw = result_file.read(MAX_RESULT_BYTES + 1)
            if len(raw) > MAX_RESULT_BYTES:
                return None
            result: object = json.loads(raw)
            return cls._parse(result)
        except (OSError, ValueError, TypeError, InvalidValueError):
            return None

    @classmethod
    def _parse(cls, result: object) -> Self:
        if not isinstance(result, dict):
            raise InvalidValueError("result is not an object")
        status, error, has_login_form = (
            result.get("status"),
            result.get("error"),
            result.get("has_login_form"),
        )
        domain_names, html_sha256 = result.get("form_action_domain_names"), result.get("html_sha256")
        final_url = result.get("final_url")
        if not (final_url is None or isinstance(final_url, str)):
            raise InvalidValueError("result has a malformed final URL")
        started_at, finished_at = result.get("started_at"), result.get("finished_at")
        if not isinstance(status, str) or not (error is None or isinstance(error, str)):
            raise InvalidValueError("result has no status")
        if not (has_login_form is None or isinstance(has_login_form, bool)):
            raise InvalidValueError("result has a malformed login-form flag")
        if not isinstance(domain_names, list) or not all(isinstance(name, str) for name in domain_names):
            raise InvalidValueError("result has malformed form action domain names")
        if not (html_sha256 is None or isinstance(html_sha256, str)):
            raise InvalidValueError("result has a malformed HTML hash")
        if not isinstance(started_at, str) or not isinstance(finished_at, str):
            raise InvalidValueError("result has no timestamps")
        duration = datetime.fromisoformat(finished_at) - datetime.fromisoformat(started_at)
        return cls(
            status=status,
            error=error,
            final_url=final_url,
            has_login_form=has_login_form,
            form_action_domain_names=tuple(domain_names),
            html_sha256=html_sha256,
            duration_seconds=duration.total_seconds(),
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class CaptureProbeRun:
    """How one capture of a canary page ended."""

    page_path: str
    exit_code: int | None
    elapsed_seconds: float
    result: ProbeResultFacts | None
    result_byte_count: int | None
    output_file_names: tuple[str, ...]
    screenshot_size: tuple[int, int] | None


class CaptureProbe:
    """Starts ``python -m preflight.canary_capture`` for one page at a time and waits for it."""

    def __init__(self, *, code_folder: Path, canary_port: int, work_folder: Path) -> None:
        self._code_folder = code_folder
        self._canary_port = canary_port
        self._work_folder = work_folder

    def run(self, page_path: str) -> CaptureProbeRun:
        job_folder = Path(tempfile.mkdtemp(prefix="job-", dir=self._work_folder))
        output_folder = Path(tempfile.mkdtemp(prefix="out-", dir=self._work_folder))
        command = [
            sys.executable,
            "-m",
            "preflight.canary_capture",
            "--page-path",
            page_path,
            "--canary-port",
            str(self._canary_port),
            "--job-folder",
            str(job_folder),
            "--output-folder",
            str(output_folder),
        ]
        started = time.monotonic()
        process = subprocess.Popen(  # noqa: S603
            command,
            cwd=self._code_folder,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            start_new_session=True,
        )
        exit_code = _wait_or_kill(process)
        elapsed_seconds = time.monotonic() - started
        kill_leftover_browsers()
        return CaptureProbeRun(
            page_path=page_path,
            exit_code=exit_code,
            elapsed_seconds=elapsed_seconds,
            result=ProbeResultFacts.read(output_folder / RESULT_FILE_NAME),
            result_byte_count=_find_file_size(output_folder / RESULT_FILE_NAME),
            output_file_names=tuple(sorted(path.name for path in output_folder.iterdir())),
            screenshot_size=read_png_size(output_folder / SCREENSHOT_FILE_NAME),
        )


def _find_file_size(path: Path) -> int | None:
    try:
        return path.stat().st_size
    except OSError:
        return None


def _wait_or_kill(process: subprocess.Popen[bytes]) -> int | None:
    try:
        return process.wait(timeout=PROBE_EXIT_LIMIT_SECONDS)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, signal.SIGKILL)
        process.wait()
        return None


def kill_leftover_browsers() -> None:
    """Kill browser and driver processes left by a capture child (Playwright starts them detached)."""
    own_process_id = os.getpid()
    for process_folder in PROC_FOLDER.iterdir():
        if not process_folder.name.isdecimal() or int(process_folder.name) == own_process_id:
            continue
        try:
            command_line = (process_folder / "cmdline").read_bytes()
        except OSError:
            continue
        if any(marker in command_line for marker in LEFTOVER_PROCESS_MARKERS):
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(int(process_folder.name), signal.SIGKILL)


def read_png_size(path: Path) -> tuple[int, int] | None:
    """A PNG file's width and height from its header, or ``None`` when it isn't a readable PNG."""
    try:
        with path.open("rb") as png_file:
            header = png_file.read(PNG_HEADER_BYTES)
    except OSError:
        return None
    if len(header) < PNG_HEADER_BYTES or not header.startswith(PNG_SIGNATURE) or header[12:16] != b"IHDR":
        return None
    return int.from_bytes(header[16:20], "big"), int.from_bytes(header[20:24], "big")
