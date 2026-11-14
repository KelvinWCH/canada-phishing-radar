import os
import shutil
import stat
from pathlib import Path
from typing import override

from phishing_radar.storage.interfaces.storage_meter import StorageMeter


class FolderStorageMeter(StorageMeter):
    """Adds up the sizes of the regular files under one folder, without following symbolic links."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder

    @override
    def measure_data_bytes(self) -> int:
        total_bytes = 0
        for folder_path, _, file_names in os.walk(self._folder):
            for file_name in file_names:
                try:
                    status = (Path(folder_path) / file_name).lstat()
                except OSError:
                    continue
                if stat.S_ISREG(status.st_mode):
                    total_bytes += status.st_size
        return total_bytes

    @override
    def measure_free_bytes(self) -> int:
        try:
            return shutil.disk_usage(self._folder).free
        except OSError:
            return 0
