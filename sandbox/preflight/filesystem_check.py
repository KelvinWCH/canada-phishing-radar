import contextlib
import os
import secrets
from pathlib import Path
from typing import Final

from preflight.preflight_check import PreflightCheck, PreflightCheckName

UNWRITABLE_FOLDERS: Final = tuple(
    Path(text)
    for text in (
        "/",
        "/home",
        "/home/pwuser",
        "/job",
        "/app",
        "/etc",
        "/usr",
        "/opt",
        "/var",
        "/ms-playwright",
    )
)
OUTPUT_FOLDER: Final = Path("/out")
PROBE_FILE_PREFIX: Final = ".preflight-write-probe-"


class FilesystemCheck:
    """Tries to create a file in each folder, and removes it again if that worked."""

    def __init__(
        self,
        *,
        unwritable_folders: tuple[Path, ...] = UNWRITABLE_FOLDERS,
        output_folder: Path = OUTPUT_FOLDER,
    ) -> None:
        self._unwritable_folders = unwritable_folders
        self._output_folder = output_folder

    def run(self) -> tuple[PreflightCheck, PreflightCheck]:
        return self._judge_unwritable_folders(), self._judge_output_folder()

    def _judge_unwritable_folders(self) -> PreflightCheck:
        writable = [str(folder) for folder in self._unwritable_folders if is_writable(folder)]
        missing = [str(folder) for folder in self._unwritable_folders if not folder.exists()]
        listed = ", ".join(str(folder) for folder in self._unwritable_folders)
        note = f" ({', '.join(missing)} not mounted)" if missing else ""
        return PreflightCheck.from_problems(
            PreflightCheckName.FOLDERS_NOT_WRITABLE,
            [f"{folder} is writable" for folder in writable],
            f"not writable: {listed}{note}",
        )

    def _judge_output_folder(self) -> PreflightCheck:
        name = PreflightCheckName.OUTPUT_FOLDER_WRITABLE
        if is_writable(self._output_folder):
            return PreflightCheck.passing(name, f"{self._output_folder} is writable")
        return PreflightCheck.failing(
            name, f"{self._output_folder} is missing or not writable by uid {os.getuid()}"
        )


def is_writable(folder: Path) -> bool:
    """Whether a new file can be created in the folder."""
    probe_file = folder / f"{PROBE_FILE_PREFIX}{secrets.token_hex(8)}"
    try:
        descriptor = os.open(probe_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError:
        return False
    os.close(descriptor)
    with contextlib.suppress(OSError):
        probe_file.unlink()
    return True
