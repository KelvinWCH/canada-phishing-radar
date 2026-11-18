from collections.abc import Iterator, Sequence
from typing import override

from phishing_radar.certificates.interfaces.certificate_stream import CertificateStream
from phishing_radar.certificates.models.certificate import Certificate
from tests.fakes.fake_clock import FakeClock


class FakeCertificateStream(CertificateStream):
    """Yields ``batches`` in order, moving ``clock`` on by ``seconds_per_batch`` after each one."""

    def __init__(
        self, batches: Sequence[Sequence[Certificate]], clock: FakeClock, *, seconds_per_batch: float
    ) -> None:
        self._batches = [list(batch) for batch in batches]
        self._clock = clock
        self._seconds_per_batch = seconds_per_batch
        self.is_closed = False

    @override
    def read_batches(self, *, max_batch_size: int, max_wait_seconds: float) -> Iterator[list[Certificate]]:
        for batch in self._batches:
            if self.is_closed:
                return
            yield batch[:max_batch_size]
            self._clock.advance(self._seconds_per_batch)

    @override
    def close(self) -> None:
        self.is_closed = True
