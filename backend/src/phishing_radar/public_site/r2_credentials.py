import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final, Self

from phishing_radar.common.models.errors import ConfigurationError

ACCOUNT_ID_NAME: Final = "R2_ACCOUNT_ID"
ACCESS_KEY_ID_NAME: Final = "R2_ACCESS_KEY_ID"
SECRET_ACCESS_KEY_NAME: Final = "R2_SECRET_ACCESS_KEY"  # noqa: S105
BUCKET_NAME_NAME: Final = "R2_BUCKET"
_ACCOUNT_ID_PATTERN: Final = re.compile(r"[0-9a-f]{32}")
_BUCKET_NAME_PATTERN: Final = re.compile(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]")
_KEY_PATTERN: Final = re.compile(r"[A-Za-z0-9]{16,128}")


@dataclass(frozen=True, slots=True, kw_only=True)
class R2Credentials:
    """The account, the bucket and an access key pair that may write it (and only it)."""

    account_id: str
    access_key_id: str
    secret_access_key: str = field(repr=False)
    bucket_name: str

    def __post_init__(self) -> None:
        if _ACCOUNT_ID_PATTERN.fullmatch(self.account_id) is None:
            raise ConfigurationError(f"{ACCOUNT_ID_NAME} must be the account's 32 hex characters")
        if _BUCKET_NAME_PATTERN.fullmatch(self.bucket_name) is None:
            raise ConfigurationError(
                f"{BUCKET_NAME_NAME} must be a bucket name: lowercase letters, digits, hyphens"
            )
        for name, value in (
            (ACCESS_KEY_ID_NAME, self.access_key_id),
            (SECRET_ACCESS_KEY_NAME, self.secret_access_key),
        ):
            if _KEY_PATTERN.fullmatch(value) is None:
                raise ConfigurationError(f"{name} must be the API token's key, letters and digits only")

    @property
    def endpoint(self) -> str:
        return f"https://{self.account_id}.r2.cloudflarestorage.com"

    @classmethod
    def read(cls, path: Path) -> Self:
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            raise ConfigurationError(f"can't read the R2 credentials file {path}") from error
        value_by_name: dict[str, str] = {}
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            name, separator, value = stripped.partition("=")
            if not separator:
                raise ConfigurationError(f"{path}: every line must be NAME=value")
            value_by_name[name.strip()] = value.strip().strip("'\"")
        missing = [
            name
            for name in (ACCOUNT_ID_NAME, ACCESS_KEY_ID_NAME, SECRET_ACCESS_KEY_NAME, BUCKET_NAME_NAME)
            if not value_by_name.get(name)
        ]
        if missing:
            raise ConfigurationError(f"{path} lacks {', '.join(missing)}")
        return cls(
            account_id=value_by_name[ACCOUNT_ID_NAME],
            access_key_id=value_by_name[ACCESS_KEY_ID_NAME],
            secret_access_key=value_by_name[SECRET_ACCESS_KEY_NAME],
            bucket_name=value_by_name[BUCKET_NAME_NAME],
        )
