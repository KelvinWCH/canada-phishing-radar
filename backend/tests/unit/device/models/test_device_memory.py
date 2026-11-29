import pytest

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.device.models.device_memory import DeviceMemory


def test_used_memory_is_what_is_not_available() -> None:
    memory = DeviceMemory(total_bytes=8_000, available_bytes=1_500)

    assert memory.used_bytes == 6_500


@pytest.mark.parametrize(("total_bytes", "available_bytes"), [(0, 0), (-1, 0), (8_000, -1), (8_000, 8_001)])
def test_refuses_impossible_memory(total_bytes: int, available_bytes: int) -> None:
    with pytest.raises(InvalidValueError):
        DeviceMemory(total_bytes=total_bytes, available_bytes=available_bytes)
