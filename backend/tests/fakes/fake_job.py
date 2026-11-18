from collections.abc import Callable
from datetime import datetime
from typing import override

from phishing_radar.common.interfaces.job import Job
from phishing_radar.common.models.job_run import JobOutcome


class FakeJob(Job):
    """Returns ``JobOutcome(item_count=...)`` or raises ``error``; remembers each ``last_success_at``."""

    def __init__(
        self,
        name: str,
        *,
        item_count: int = 1,
        error: Exception | None = None,
        on_run: Callable[[], None] | None = None,
    ) -> None:
        self._name = name
        self.item_count = item_count
        self.error = error
        self._on_run = on_run
        self.last_success_ats: list[datetime | None] = []

    @property
    @override
    def name(self) -> str:
        return self._name

    @property
    def run_count(self) -> int:
        return len(self.last_success_ats)

    @override
    def run(self, *, last_success_at: datetime | None) -> JobOutcome:
        self.last_success_ats.append(last_success_at)
        if self._on_run is not None:
            self._on_run()
        if self.error is not None:
            raise self.error
        return JobOutcome(item_count=self.item_count)
