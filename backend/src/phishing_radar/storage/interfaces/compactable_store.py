from abc import ABC, abstractmethod


class CompactableStore(ABC):
    """A store whose finished days can be merged into one file each, so reads open fewer files."""

    @abstractmethod
    def compact_finished_days(self) -> int: ...
