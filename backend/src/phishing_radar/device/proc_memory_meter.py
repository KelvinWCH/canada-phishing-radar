from pathlib import Path
from typing import Final, override

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.device.interfaces.memory_meter import MemoryMeter
from phishing_radar.device.models.device_memory import DeviceMemory

MEMINFO_PATH: Final = Path("/proc/meminfo")
_BYTES_PER_KIBIBYTE: Final = 1024
_TOTAL_KEY: Final = "MemTotal"
_AVAILABLE_KEY: Final = "MemAvailable"
_UNIT: Final = "kB"
_FIELDS_PER_LINE: Final = 2


class ProcMemoryMeter(MemoryMeter):
    """Reads ``MemTotal`` and ``MemAvailable``."""

    def __init__(self, meminfo_path: Path = MEMINFO_PATH) -> None:
        self._meminfo_path = meminfo_path

    @override
    def measure(self) -> DeviceMemory | None:
        try:
            text = self._meminfo_path.read_text(encoding="ascii")
        except (OSError, UnicodeDecodeError):
            return None
        kibibytes_by_key = _read_kibibytes(text)
        total = kibibytes_by_key.get(_TOTAL_KEY)
        available = kibibytes_by_key.get(_AVAILABLE_KEY)
        if total is None or available is None:
            return None
        try:
            return DeviceMemory(
                total_bytes=total * _BYTES_PER_KIBIBYTE, available_bytes=available * _BYTES_PER_KIBIBYTE
            )
        except InvalidValueError:
            return None


def _read_kibibytes(text: str) -> dict[str, int]:
    kibibytes_by_key: dict[str, int] = {}
    for line in text.splitlines():
        key, separator, rest = line.partition(":")
        fields = rest.split()
        if separator and len(fields) == _FIELDS_PER_LINE and fields[0].isdigit() and fields[1] == _UNIT:
            kibibytes_by_key[key.strip()] = int(fields[0])
    return kibibytes_by_key
