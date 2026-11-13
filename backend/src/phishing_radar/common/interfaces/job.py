from abc import ABC, abstractmethod
from datetime import datetime

from phishing_radar.common.models.job_run import JobOutcome


class Job(ABC):
    """A pipeline stage such as collecting feeds or publishing the site data."""

    @property
    @abstractmethod
    def name(self) -> str: ...

    @abstractmethod
    def run(self, *, last_success_at: datetime | None) -> JobOutcome: ...
