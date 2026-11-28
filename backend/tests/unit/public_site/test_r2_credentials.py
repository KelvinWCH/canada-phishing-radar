from pathlib import Path
from typing import Final

import pytest

from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.public_site.r2_credentials import R2Credentials

ACCOUNT_ID: Final = "0123456789abcdef0123456789abcdef"
ACCESS_KEY_ID: Final = "fedcba9876543210fedcba9876543210"
SECRET_ACCESS_KEY: Final = "a1" * 32


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "r2.env"
    path.write_text(text, encoding="utf-8")
    return path


def test_read_parses_the_four_settings_skipping_comments_and_quotes(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        f"# R2 token for the public bucket\nR2_ACCOUNT_ID={ACCOUNT_ID}\n\n"
        f"R2_ACCESS_KEY_ID='{ACCESS_KEY_ID}'\n"
        f'R2_SECRET_ACCESS_KEY="{SECRET_ACCESS_KEY}"\nR2_BUCKET=radar-data\n',
    )

    credentials = R2Credentials.read(path)

    assert credentials.account_id == ACCOUNT_ID
    assert credentials.access_key_id == ACCESS_KEY_ID
    assert credentials.secret_access_key == SECRET_ACCESS_KEY
    assert credentials.bucket_name == "radar-data"
    assert credentials.endpoint == f"https://{ACCOUNT_ID}.r2.cloudflarestorage.com"


def test_read_names_missing_settings_without_quoting_values(tmp_path: Path) -> None:
    path = _write(tmp_path, f"R2_ACCOUNT_ID={ACCOUNT_ID}\nR2_ACCESS_KEY_ID={ACCESS_KEY_ID}\n")

    with pytest.raises(ConfigurationError, match="R2_SECRET_ACCESS_KEY, R2_BUCKET") as caught:
        R2Credentials.read(path)

    assert ACCESS_KEY_ID not in str(caught.value)


def test_read_refuses_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError, match="can't read"):
        R2Credentials.read(tmp_path / "absent.env")


def test_credentials_refuse_malformed_values_without_quoting_them() -> None:
    with pytest.raises(ConfigurationError) as caught:
        R2Credentials(
            account_id=ACCOUNT_ID,
            access_key_id=ACCESS_KEY_ID,
            secret_access_key=SECRET_ACCESS_KEY + "!",
            bucket_name="radar-data",
        )

    assert SECRET_ACCESS_KEY not in str(caught.value)
    with pytest.raises(ConfigurationError):
        R2Credentials(
            account_id="not-an-account",
            access_key_id=ACCESS_KEY_ID,
            secret_access_key=SECRET_ACCESS_KEY,
            bucket_name="radar-data",
        )
    with pytest.raises(ConfigurationError):
        R2Credentials(
            account_id=ACCOUNT_ID,
            access_key_id=ACCESS_KEY_ID,
            secret_access_key=SECRET_ACCESS_KEY,
            bucket_name="Radar_Data",
        )


def test_credentials_repr_hides_the_secret() -> None:
    credentials = R2Credentials(
        account_id=ACCOUNT_ID,
        access_key_id=ACCESS_KEY_ID,
        secret_access_key=SECRET_ACCESS_KEY,
        bucket_name="radar-data",
    )

    assert SECRET_ACCESS_KEY not in repr(credentials)
