import os
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Final

from phishing_radar.common.models.errors import InvalidValueError
from phishing_radar.site.contract import FILE_MODEL_BY_NAME, ContractModel

MANIFEST_FILE_NAME: Final = "manifest.json"
MODEL_FILE_NAME: Final = "model.json"
MODEL_INSIGHTS_FILE_NAME: Final = "model-insights.json"
COMBINED_SCORE_FILE_NAME: Final = "combined-score.json"
LIVE_ACTIVITY_FILE_NAME: Final = "live.json"
REVIEWS_FILE_NAME: Final = "reviews.json"
OPTIONAL_FILE_NAMES: Final = frozenset(
    {
        MODEL_FILE_NAME,
        MODEL_INSIGHTS_FILE_NAME,
        COMBINED_SCORE_FILE_NAME,
        LIVE_ACTIVITY_FILE_NAME,
        REVIEWS_FILE_NAME,
    }
)
RETIRED_FILE_NAMES: Final = frozenset({"candidate-details.json"})
SCREENSHOT_FOLDER_NAME: Final = "screenshots"
_PNG_SIGNATURE: Final = b"\x89PNG\r\n\x1a\n"


class SiteFileWriter:
    """Writes site files atomically into one folder: data files first, the manifest last."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder

    def write(
        self,
        model_by_file_name: Mapping[str, ContractModel],
        png_bytes_by_file_name: Mapping[str, bytes],
    ) -> list[str]:
        self._check_models(model_by_file_name)
        (self._folder / SCREENSHOT_FOLDER_NAME).mkdir(parents=True, exist_ok=True)
        written: list[str] = []
        for file_name, png_bytes in sorted(png_bytes_by_file_name.items()):
            self.write_screenshot(file_name, png_bytes)
            written.append(f"{SCREENSHOT_FOLDER_NAME}/{file_name}")
        for file_name, model in model_by_file_name.items():
            if file_name != MANIFEST_FILE_NAME:
                write_atomically(self._folder / file_name, model.model_dump_json().encode("utf-8"))
                written.append(file_name)
        manifest = model_by_file_name[MANIFEST_FILE_NAME]
        write_atomically(self._folder / MANIFEST_FILE_NAME, manifest.model_dump_json().encode("utf-8"))
        written.append(MANIFEST_FILE_NAME)
        for file_name in sorted(RETIRED_FILE_NAMES):
            (self._folder / file_name).unlink(missing_ok=True)
        return written

    def write_screenshot(self, file_name: str, png_bytes: bytes) -> None:
        _check_screenshot_name(file_name, png_bytes)
        write_atomically(self._folder / SCREENSHOT_FOLDER_NAME / file_name, png_bytes)

    def find_screenshot_file_names(self) -> frozenset[str]:
        screenshot_folder = self._folder / SCREENSHOT_FOLDER_NAME
        if not screenshot_folder.is_dir():
            return frozenset()
        return frozenset(path.name for path in screenshot_folder.glob("*.png") if path.stat().st_size > 0)

    def remove_screenshots_except(self, kept_file_names: frozenset[str]) -> int:
        screenshot_folder = self._folder / SCREENSHOT_FOLDER_NAME
        if not screenshot_folder.is_dir():
            return 0
        removed_count = 0
        for path in screenshot_folder.glob("*.png"):
            if path.name not in kept_file_names:
                path.unlink(missing_ok=True)
                removed_count += 1
        return removed_count

    @staticmethod
    def _check_models(model_by_file_name: Mapping[str, ContractModel]) -> None:
        missing = sorted(set(FILE_MODEL_BY_NAME) - OPTIONAL_FILE_NAMES - set(model_by_file_name))
        extra = sorted(set(model_by_file_name) - set(FILE_MODEL_BY_NAME))
        if missing or extra:
            raise InvalidValueError(f"site files don't match the contract: missing {missing}, extra {extra}")
        for file_name, model in model_by_file_name.items():
            if not isinstance(model, FILE_MODEL_BY_NAME[file_name]):
                raise InvalidValueError(f"{file_name} must hold a {FILE_MODEL_BY_NAME[file_name].__name__}")


def _check_screenshot_name(file_name: str, png_bytes: bytes) -> None:
    stem = file_name.removesuffix(".png")
    if not file_name.endswith(".png") or not stem or not all(char in "0123456789abcdef" for char in stem):
        raise InvalidValueError(f"screenshot names are <hex id>.png, not {file_name!r}")
    if not png_bytes.startswith(_PNG_SIGNATURE):
        raise InvalidValueError(f"screenshot {file_name} is not a PNG")


def write_atomically(path: Path, content: bytes) -> None:
    """Replace ``path`` whole with ``content``, readable by everyone (nginx runs as another user)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temp_name = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    temp_path = Path(temp_name)
    try:
        with os.fdopen(descriptor, "wb") as temp_file:
            temp_file.write(content)
        temp_path.chmod(0o644)
        temp_path.replace(path)
    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise
