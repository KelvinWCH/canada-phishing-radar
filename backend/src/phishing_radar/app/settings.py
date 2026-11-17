from pathlib import Path
from typing import Final

from pydantic_settings import BaseSettings, SettingsConfigDict

from phishing_radar.public_site.models.public_bucket_limit import (
    DEFAULT_MAX_BUCKET_BYTES,
    DEFAULT_MAX_SCREENSHOT_COUNT,
)
from phishing_radar.public_site.models.public_screenshot_policy import PublicScreenshotPolicy
from phishing_radar.vpn.models.socket_address import SocketAddress

DEFAULT_FORBIDDEN_ADDRESSES: Final = "192.0.2.1:80,192.0.2.3:22,198.51.100.1:22"


class Settings(BaseSettings):
    """Every setting the command-line entry points use."""

    model_config = SettingsConfigDict(
        env_prefix="PHISHING_RADAR_", env_file=".env", extra="ignore", frozen=True
    )

    data_folder: Path = Path("data")
    config_folder: Path = Path("config")
    trained_models_folder: Path = Path("trained_models")
    tunnel_interface_name: str = "wg0"
    vpn_control_folder: Path = Path("/control")
    certstream_url: str = "ws://127.0.0.1:8080/"
    forbidden_addresses: str = DEFAULT_FORBIDDEN_ADDRESSES
    interfaces_folder: Path = Path("/sys/class/net")
    device_name: str | None = None
    r2_credentials_file: Path = Path("/run/secrets/r2")
    public_screenshots: PublicScreenshotPolicy = PublicScreenshotPolicy.NONE
    max_public_bucket_bytes: int = DEFAULT_MAX_BUCKET_BYTES
    max_public_screenshot_count: int = DEFAULT_MAX_SCREENSHOT_COUNT
    public_upload_tick_seconds: float = 30.0

    @property
    def preflight_folder(self) -> Path:
        return self.data_folder / "preflight"

    @property
    def parquet_folder(self) -> Path:
        return self.data_folder / "parquet"

    @property
    def http_cache_folder(self) -> Path:
        return self.data_folder / "cache" / "http"

    @property
    def brand_catalog_path(self) -> Path:
        return self.config_folder / "brands.toml"

    @property
    def brand_reference_list_path(self) -> Path:
        return self.config_folder / "brand_references.toml"

    @property
    def clip_model_folder(self) -> Path:
        return self.data_folder / "models" / "clip-vit-b-32"

    @property
    def candidate_review_log_path(self) -> Path:
        return self.config_folder / "candidate_reviews.toml"

    @property
    def popular_domain_list_path(self) -> Path:
        return self.data_folder / "reference" / "tranco-top-100k.csv"

    @property
    def site_data_folder(self) -> Path:
        return self.data_folder / "site-data"

    @property
    def live_activity_folder(self) -> Path:
        return self.data_folder / "site-live"

    @property
    def training_folder(self) -> Path:
        return self.data_folder / "training"

    @property
    def capture_queue_folder(self) -> Path:
        return self.data_folder / "sandbox-queue"

    @property
    def capture_results_folder(self) -> Path:
        return self.data_folder / "sandbox-results"

    def parse_forbidden_addresses(self) -> tuple[SocketAddress, ...]:
        return SocketAddress.parse_list(self.forbidden_addresses)
