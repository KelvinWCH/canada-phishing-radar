from phishing_radar.public_site.interfaces.public_bucket import PublicBucket
from phishing_radar.public_site.interfaces.public_site_files import PublicSiteFiles


class LiveActivityUpload:
    """Uploads ``live.json`` whenever the certificate watcher has rewritten it since the last upload."""

    def __init__(self, *, files: PublicSiteFiles, bucket: PublicBucket) -> None:
        self._files = files
        self._bucket = bucket
        self._uploaded_md5_hex: str | None = None

    def upload_if_changed(self) -> bool:
        live_activity_file = self._files.read_live_activity_file()
        if live_activity_file is None or live_activity_file.md5_hex == self._uploaded_md5_hex:
            return False
        self._bucket.put_object(live_activity_file)
        self._uploaded_md5_hex = live_activity_file.md5_hex
        return True
