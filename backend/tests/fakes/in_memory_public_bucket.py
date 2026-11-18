from typing import override

from phishing_radar.common.models.errors import SourceUnavailableError
from phishing_radar.public_site.interfaces.public_bucket import PublicBucket
from phishing_radar.public_site.models.bucket_object import BucketObject
from phishing_radar.public_site.models.public_file import PublicFile


class InMemoryPublicBucket(PublicBucket):
    """Holds objects by key."""

    def __init__(self) -> None:
        self.file_by_key: dict[str, PublicFile] = {}
        self.foreign_md5_by_key: dict[str, str | None] = {}
        self.foreign_size_by_key: dict[str, int] = {}
        self.put_keys: list[str] = []
        self.deleted_keys: list[str] = []
        self.failing_keys: set[str] = set()
        self.list_count = 0

    @override
    def list_objects(self) -> list[BucketObject]:
        self.list_count += 1
        return [
            BucketObject(key=key, md5_hex=public_file.md5_hex, size_bytes=len(public_file.body))
            for key, public_file in self.file_by_key.items()
        ] + [
            BucketObject(key=key, md5_hex=md5_hex, size_bytes=self.foreign_size_by_key.get(key, 0))
            for key, md5_hex in self.foreign_md5_by_key.items()
        ]

    @override
    def put_object(self, public_file: PublicFile) -> None:
        if public_file.key in self.failing_keys:
            raise SourceUnavailableError(f"the bucket refused {public_file.key}")
        self.file_by_key[public_file.key] = public_file
        self.foreign_md5_by_key.pop(public_file.key, None)
        self.put_keys.append(public_file.key)

    @override
    def delete_object(self, key: str) -> None:
        self.file_by_key.pop(key, None)
        self.foreign_md5_by_key.pop(key, None)
        self.deleted_keys.append(key)

    def count_held_bytes(self) -> int:
        return sum(len(public_file.body) for public_file in self.file_by_key.values()) + sum(
            self.foreign_size_by_key.get(key, 0) for key in self.foreign_md5_by_key
        )
