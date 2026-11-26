import hashlib
from pathlib import Path
from typing import override

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.public_site.interfaces.public_bucket import PublicBucket
from phishing_radar.public_site.models.bucket_object import BucketObject
from phishing_radar.public_site.models.public_file import PublicFile, is_public_site_key
from phishing_radar.site.site_file_writer import write_atomically


class FolderPublicBucket(PublicBucket):
    """Keeps each object as a file under its key in ``folder``, so the upload can run with no network."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder

    @override
    def list_objects(self) -> list[BucketObject]:
        if not self._folder.is_dir():
            return []
        return [
            BucketObject(
                key=path.relative_to(self._folder).as_posix(),
                md5_hex=hashlib.md5(path.read_bytes(), usedforsecurity=False).hexdigest(),
                size_bytes=path.stat().st_size,
            )
            for path in sorted(self._folder.rglob("*"))
            if path.is_file() and not path.name.startswith(".")
        ]

    @override
    def put_object(self, public_file: PublicFile) -> None:
        write_atomically(self._folder / public_file.key, public_file.body)

    @override
    def delete_object(self, key: str) -> None:
        if not is_public_site_key(key):
            raise InvalidValueError(f"{key!r} is not a public site file name")
        (self._folder / key).unlink(missing_ok=True)
