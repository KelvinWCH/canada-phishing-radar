from dataclasses import dataclass

from phishing_radar.common.models.errors import InvalidValueError


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceMemory:
    """The machine's memory: its total and what is available to new work, as the kernel counts them."""

    total_bytes: int
    available_bytes: int

    def __post_init__(self) -> None:
        if self.total_bytes <= 0:
            raise InvalidValueError(f"total memory must be positive, got {self.total_bytes}")
        if not 0 <= self.available_bytes <= self.total_bytes:
            raise InvalidValueError(
                f"available memory must be between 0 and {self.total_bytes}, got {self.available_bytes}"
            )

    @property
    def used_bytes(self) -> int:
        return self.total_bytes - self.available_bytes
