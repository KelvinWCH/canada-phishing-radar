import io
import json
from pathlib import Path

from PIL import Image, ImageDraw

RESULT_FILE_NAME = "result.json"
SCREENSHOT_FILE_NAME = "screenshot.png"


def make_png(width: int = 320, height: int = 200, *, shade: int = 0) -> bytes:
    """A deterministic test screenshot: a gradient with a few blocks, like a page with a header and a form."""
    image = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(image)
    for x in range(width):
        level = (x * 255 // max(1, width - 1) + shade) % 256
        draw.line([(x, 0), (x, height // 5)], fill=(level, 40, 255 - level))
    draw.rectangle([width // 4, height // 3, 3 * width // 4, height // 2], fill=(30, 30, 30))
    draw.rectangle([width // 4, 3 * height // 5, width // 2, 4 * height // 5], fill=(0, 90, 200))
    return encode_png(image)


def encode_png(image: Image.Image, *, compress_level: int = 6) -> bytes:
    """``image`` saved as PNG bytes."""
    buffer = io.BytesIO()
    image.save(buffer, format="PNG", compress_level=compress_level)
    return buffer.getvalue()


def make_jpeg(width: int = 64, height: int = 40) -> bytes:
    """A JPEG, for checking that a file named .png must really be a PNG."""
    buffer = io.BytesIO()
    Image.new("RGB", (width, height), (10, 20, 30)).save(buffer, format="JPEG")
    return buffer.getvalue()


def result_fields(capture_id: str, candidate_id: str) -> dict[str, object]:
    """A valid schema-1 result for a capture that finished at 2026-12-09 04:00:20 UTC."""
    return {
        "schema_version": 1,
        "capture_id": capture_id,
        "candidate_id": candidate_id,
        "status": "ok",
        "error": None,
        "requested_url": "https://examplebank-login.test/",
        "final_url": "https://examplebank-login.test/secure/login",
        "title": "Example Bank | Sign In",
        "has_login_form": True,
        "form_action_domain_names": ["collect.example.net"],
        "html_sha256": "ab" * 32,
        "perceptual_hash": None,
        "screenshot_file": SCREENSHOT_FILE_NAME,
        "started_at": "2026-12-09T04:00:00Z",
        "finished_at": "2026-12-09T04:00:20Z",
    }


def page_code_result_fields(capture_id: str, candidate_id: str) -> dict[str, object]:
    """A valid schema-2 result: ``result_fields`` with what the sandbox found in the page's code."""
    fields = result_fields(capture_id, candidate_id)
    fields["schema_version"] = 2
    fields["page_code_signs"] = ["sends_to_chat_app", "blocks_right_click"]
    fields["loaded_from_domain_names"] = ["cdn.example.net", "examplebank-login.test", "www.example.com"]
    return fields


def page_visit_result_fields(capture_id: str, candidate_id: str) -> dict[str, object]:
    """A valid schema-3 result: ``page_code_result_fields`` with its redirects and site builders."""
    fields = page_code_result_fields(capture_id, candidate_id)
    fields["schema_version"] = 3
    fields["site_builders"] = ["lovable", "wix"]
    fields["redirect_steps"] = [
        {"host": "www.examplebank-login.test", "method": "http", "status": 301},
        {"host": "www.example.com", "method": "page", "status": None},
    ]
    return fields


def write_result(
    results_folder: Path, capture_id: str, fields: dict[str, object], *, screenshot: bytes | None = None
) -> Path:
    """Write ``<results_folder>/<capture_id>/result.json`` and any screenshot; return the folder."""
    capture_folder = results_folder / capture_id
    capture_folder.mkdir(parents=True, exist_ok=True)
    (capture_folder / RESULT_FILE_NAME).write_text(json.dumps(fields), encoding="utf-8")
    if screenshot is not None:
        (capture_folder / SCREENSHOT_FILE_NAME).write_bytes(screenshot)
    return capture_folder
