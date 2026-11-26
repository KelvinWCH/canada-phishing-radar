from abc import ABC, abstractmethod

from phishing_radar.public_site.models.bucket_object import BucketObject
from phishing_radar.public_site.models.public_file import PublicFile


class PublicBucket(ABC):
    """Stores the public copy's files under their keys, each served with its own content type and caching."""

    @abstractmethod
    def list_objects(self) -> list[BucketObject]: ...

    @abstractmethod
    def put_object(self, public_file: PublicFile) -> None: ...

    @abstractmethod
    def delete_object(self, key: str) -> None: ...
