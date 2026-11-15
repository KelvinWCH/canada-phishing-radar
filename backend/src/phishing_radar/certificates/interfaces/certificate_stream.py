from abc import ABC, abstractmethod
from collections.abc import Iterator

from phishing_radar.certificates.models.certificate import Certificate


class CertificateStream(ABC):
    """Delivers certificates as they appear, in batches, reconnecting after errors."""

    @abstractmethod
    def read_batches(
        self, *, max_batch_size: int, max_wait_seconds: float
    ) -> Iterator[list[Certificate]]: ...

    @abstractmethod
    def close(self) -> None: ...
