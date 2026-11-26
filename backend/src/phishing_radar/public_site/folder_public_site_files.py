import hashlib
from datetime import datetime
from pathlib import Path
from typing import Final, override

from pydantic import ValidationError

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.public_site.interfaces.public_site_files import PublicSiteFiles
from phishing_radar.public_site.models.public_file import LIVE_ACTIVITY_KEY, MANIFEST_KEY, PublicFile
from phishing_radar.public_site.models.public_screenshot import (
    PublicScreenshot,
    find_public_screenshot_key,
    find_site_screenshot_path,
    is_public_screenshot_key,
)
from phishing_radar.public_site.models.public_screenshot_policy import PublicScreenshotPolicy
from phishing_radar.public_site.models.public_site_file_set import PublicSiteFileSet
from phishing_radar.public_site.private_detail_scanner import PrivateDetailScanner
from phishing_radar.public_site.public_site_redactor import PublicSiteRedactor
from phishing_radar.public_site.webp_screenshot_encoder import WebpScreenshotEncoder
from phishing_radar.site import contract

JSON_CONTENT_TYPE: Final = "application/json; charset=utf-8"
WEBP_CONTENT_TYPE: Final = "image/webp"
DATA_CACHE_CONTROL: Final = "public, max-age=60"
LIVE_ACTIVITY_CACHE_CONTROL: Final = "public, max-age=10"
SCREENSHOT_CACHE_CONTROL: Final = "public, max-age=31536000, immutable"
MAX_READ_ATTEMPT_COUNT: Final = 3
CANDIDATE_FACT_FILE_NAMES: Final = frozenset(
    {
        "candidates.json",
        "campaigns.json",
        "graph.json",
        LIVE_ACTIVITY_KEY,
        *contract.CANDIDATE_DETAILS_FILE_NAMES,
    }
)
CANDIDATES_FILE_NAME: Final = "candidates.json"


class FolderPublicSiteFiles(PublicSiteFiles):
    """Reads ``site_data_folder`` (the scheduled publish) and ``live_activity_folder`` (the live.json)."""

    def __init__(  # noqa: PLR0913
        self,
        *,
        site_data_folder: Path,
        live_activity_folder: Path,
        redactor: PublicSiteRedactor,
        scanner: PrivateDetailScanner,
        screenshot_policy: PublicScreenshotPolicy,
        screenshot_encoder: WebpScreenshotEncoder,
    ) -> None:
        self._site_data_folder = site_data_folder
        self._live_activity_folder = live_activity_folder
        self._redactor = redactor
        self._scanner = scanner
        self._screenshot_policy = screenshot_policy
        self._screenshot_encoder = screenshot_encoder

    @override
    def find_publish_fingerprint(self) -> str | None:
        manifest_bytes = _read_optional(self._site_data_folder / MANIFEST_KEY)
        return None if manifest_bytes is None else hashlib.sha256(manifest_bytes).hexdigest()

    @override
    def find_screenshots(self) -> list[PublicScreenshot]:
        if self._screenshot_policy is PublicScreenshotPolicy.NONE:
            return []
        if _read_optional(self._site_data_folder / MANIFEST_KEY) is None:
            return []
        raw = _read_optional(self._site_data_folder / CANDIDATES_FILE_NAME)
        if raw is None:
            return []
        candidates_file = _parse(CANDIDATES_FILE_NAME, raw)
        if not isinstance(candidates_file, contract.CandidatesFile):
            raise InvalidValueError(f"{CANDIDATES_FILE_NAME} must hold a CandidatesFile")
        captured_at_by_key: dict[str, datetime | None] = {}
        for candidate in candidates_file.candidates:
            page = candidate.page
            if page is None or page.screenshot is None:
                continue
            key = find_public_screenshot_key(page.screenshot)
            if key is not None and _size_or_zero(self._site_data_folder / page.screenshot) > 0:
                captured_at_by_key[key] = page.captured_at
        return [
            PublicScreenshot(key=key, captured_at=captured_at)
            for key, captured_at in sorted(captured_at_by_key.items())
        ]

    @override
    def read_site_files(self, *, screenshot_keys: frozenset[str]) -> PublicSiteFileSet | None:
        if self._screenshot_policy is PublicScreenshotPolicy.NONE:
            screenshot_keys = frozenset()
        manifest_path = self._site_data_folder / MANIFEST_KEY
        for _ in range(MAX_READ_ATTEMPT_COUNT):
            manifest_bytes = _read_optional(manifest_path)
            if manifest_bytes is None:
                return None
            file_set = self._build_file_set(manifest_bytes, screenshot_keys)
            if _read_optional(manifest_path) == manifest_bytes:
                return file_set
        raise InvalidValueError(f"the site data changed {MAX_READ_ATTEMPT_COUNT} times while it was read")

    @override
    def read_screenshot(self, key: str) -> PublicFile:
        site_path = find_site_screenshot_path(key)
        if site_path is None or self._screenshot_policy is PublicScreenshotPolicy.NONE:
            raise InvalidValueError(f"{key!r} is not a public screenshot key")
        png_bytes = _read_optional(self._site_data_folder / site_path)
        if png_bytes is None:
            raise InvalidValueError(f"{site_path} is no longer in the site data")
        try:
            webp_bytes = self._screenshot_encoder.encode(png_bytes)
        except InvalidValueError as error:
            raise InvalidValueError(f"{site_path}: {error}") from error
        return PublicFile(
            key=key, body=webp_bytes, content_type=WEBP_CONTENT_TYPE, cache_control=SCREENSHOT_CACHE_CONTROL
        )

    @override
    def read_live_activity_file(self) -> PublicFile | None:
        raw = _read_optional(self._live_activity_folder / LIVE_ACTIVITY_KEY)
        if raw is None:
            return None
        model = _parse(LIVE_ACTIVITY_KEY, raw)
        return self._to_public_file(LIVE_ACTIVITY_KEY, model, LIVE_ACTIVITY_CACHE_CONTROL)

    def _build_file_set(self, manifest_bytes: bytes, screenshot_keys: frozenset[str]) -> PublicSiteFileSet:
        manifest = _parse(MANIFEST_KEY, manifest_bytes)
        if not isinstance(manifest, contract.SiteManifest):
            raise InvalidValueError(f"{MANIFEST_KEY} must hold a SiteManifest")
        data_files: list[PublicFile] = []
        shown_screenshot_keys: frozenset[str] = frozenset()
        for file_name in manifest.files:
            if file_name == LIVE_ACTIVITY_KEY:
                continue
            raw = _read_optional(self._site_data_folder / file_name)
            if raw is None:
                raise InvalidValueError(f"the manifest lists {file_name}, which isn't there")
            public_model = self._redactor.redact(_parse(file_name, raw), screenshot_keys=screenshot_keys)
            data_files.append(self._to_public_file(file_name, public_model, DATA_CACHE_CONTROL))
            if isinstance(public_model, contract.CandidatesFile):
                shown_screenshot_keys = _find_screenshot_keys(public_model)
        public_manifest = self._to_public_file(
            MANIFEST_KEY, self._redactor.redact(manifest, screenshot_keys=screenshot_keys), DATA_CACHE_CONTROL
        )
        return PublicSiteFileSet(
            manifest=public_manifest, data_files=tuple(data_files), screenshot_keys=shown_screenshot_keys
        )

    def _to_public_file(
        self, file_name: str, model: contract.ContractModel, cache_control: str
    ) -> PublicFile:
        text = model.model_dump_json()
        private_details = self._scanner.find_private_details(
            text, is_about_candidates=file_name in CANDIDATE_FACT_FILE_NAMES
        )
        if private_details:
            raise InvalidValueError(f"the public copy of {file_name} would hold {', '.join(private_details)}")
        return PublicFile(
            key=file_name,
            body=text.encode("utf-8"),
            content_type=JSON_CONTENT_TYPE,
            cache_control=cache_control,
        )


def _find_screenshot_keys(candidates_file: contract.CandidatesFile) -> frozenset[str]:
    return frozenset(
        candidate.page.screenshot
        for candidate in candidates_file.candidates
        if candidate.page is not None
        and candidate.page.screenshot is not None
        and is_public_screenshot_key(candidate.page.screenshot)
    )


def _parse(file_name: str, raw: bytes) -> contract.ContractModel:
    model_class = contract.FILE_MODEL_BY_NAME.get(file_name)
    if model_class is None:
        raise InvalidValueError(f"{file_name} is not a contract file")
    try:
        return model_class.model_validate_json(raw)
    except ValidationError as error:
        raise InvalidValueError(f"{file_name} doesn't match the contract") from error


def _read_optional(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _size_or_zero(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0
