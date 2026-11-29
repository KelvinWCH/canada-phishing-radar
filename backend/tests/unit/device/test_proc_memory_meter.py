from pathlib import Path

import pytest

from phishing_radar.device.models.device_memory import DeviceMemory
from phishing_radar.device.proc_memory_meter import ProcMemoryMeter

MEMINFO = """MemTotal:        7802780 kB
MemFree:           91116 kB
MemAvailable:    1300104 kB
Buffers:           24080 kB
HugePages_Total:       0
"""


def test_reads_the_total_and_available_memory_in_bytes(tmp_path: Path) -> None:
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(MEMINFO, encoding="ascii")

    memory = ProcMemoryMeter(meminfo).measure()

    assert memory == DeviceMemory(total_bytes=7_990_046_720, available_bytes=1_331_306_496)


@pytest.mark.parametrize(
    "text",
    [
        "MemTotal:        7802780 kB\n",
        "MemTotal:        7802780 kB\nMemAvailable:    lots kB\n",
        "MemTotal:        1000 kB\nMemAvailable:    2000 kB\n",
        "",
    ],
)
def test_measures_nothing_from_a_file_without_both_lines(tmp_path: Path, text: str) -> None:
    meminfo = tmp_path / "meminfo"
    meminfo.write_text(text, encoding="ascii")

    assert ProcMemoryMeter(meminfo).measure() is None


def test_measures_nothing_without_the_file(tmp_path: Path) -> None:
    assert ProcMemoryMeter(tmp_path / "missing").measure() is None
