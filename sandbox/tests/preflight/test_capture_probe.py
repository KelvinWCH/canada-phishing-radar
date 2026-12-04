import json
import struct
from datetime import timedelta
from pathlib import Path

import pytest

from captures.capture_id import CandidateId, CaptureId
from captures.capture_progress import CaptureProgress
from captures.capture_result import MAX_RESULT_BYTES, CaptureStatus
from captures.result_writer import PNG_SIGNATURE, RESULT_FILE_NAME, ResultWriter
from preflight.capture_probe import ProbeResultFacts, read_png_size
from tests.fakes import START


def test_result_facts_read_back_what_the_capture_wrote(tmp_path: Path) -> None:
    progress = CaptureProgress(
        capture_id=CaptureId("0123456789abcdef"),
        candidate_id=CandidateId("a1b2c3d4e5f6"),
        requested_url="http://127.0.0.1:41000/pages/login.html",
        started_at=START,
    )
    progress.final_url = "http://127.0.0.1:41000/pages/login.html"
    progress.has_login_form = True
    progress.form_action_domain_names = ("login.example.com",)
    progress.page_code_signs = ("asks_for_card_number",)
    progress.loaded_from_domain_names = ("cdn.example.com", "login.example.com")
    progress.html_sha256 = "b" * 64
    ResultWriter(tmp_path).write_result(
        progress.to_result(status=CaptureStatus.OK, error=None, finished_at=START + timedelta(seconds=3))
    )

    facts = ProbeResultFacts.read(tmp_path / RESULT_FILE_NAME)

    assert facts == ProbeResultFacts(
        status="ok",
        error=None,
        final_url="http://127.0.0.1:41000/pages/login.html",
        has_login_form=True,
        form_action_domain_names=("login.example.com",),
        html_sha256="b" * 64,
        duration_seconds=3.0,
    )


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"[]",
        b'{"status": "ok"}',
        b'{"status": 1, "error": null, "has_login_form": null, "form_action_domain_names": [], '
        b'"html_sha256": null, "started_at": "2026-12-09T06:00:00Z", "finished_at": "2026-12-09T06:00:01Z"}',
        b'{"status": "ok", "error": null, "has_login_form": null, "form_action_domain_names": [], '
        b'"html_sha256": null, "started_at": "2026-12-09T06:00:00Z", "finished_at": "2026-12-09T06:00:01"}',
        b'{"status": "ok", "error": null, "final_url": 7, "has_login_form": null, '
        b'"form_action_domain_names": [], "html_sha256": null, '
        b'"started_at": "2026-12-09T06:00:00Z", "finished_at": "2026-12-09T06:00:01Z"}',
    ],
)
def test_result_facts_are_none_for_a_broken_result(tmp_path: Path, content: bytes) -> None:
    result_file = tmp_path / RESULT_FILE_NAME
    result_file.write_bytes(content)

    assert ProbeResultFacts.read(result_file) is None


def test_result_facts_are_none_for_a_result_larger_than_its_readers_accept(tmp_path: Path) -> None:
    result: dict[str, str | list[str] | None] = {
        "status": "ok",
        "error": None,
        "final_url": "http://127.0.0.1:41000/?" + "a" * MAX_RESULT_BYTES,
        "has_login_form": None,
        "form_action_domain_names": [],
        "html_sha256": None,
        "started_at": "2026-12-09T06:00:00Z",
        "finished_at": "2026-12-09T06:00:01Z",
    }
    result_file = tmp_path / RESULT_FILE_NAME
    result_file.write_text(json.dumps(result), encoding="ascii")

    assert ProbeResultFacts.read(result_file) is None

    result["final_url"] = "http://127.0.0.1:41000/"
    result_file.write_text(json.dumps(result), encoding="ascii")

    assert ProbeResultFacts.read(result_file) is not None


def test_result_facts_are_none_without_a_result(tmp_path: Path) -> None:
    assert ProbeResultFacts.read(tmp_path / RESULT_FILE_NAME) is None


def test_read_png_size_reads_the_header(tmp_path: Path) -> None:
    png_file = tmp_path / "screenshot.png"
    png_file.write_bytes(
        PNG_SIGNATURE + struct.pack(">I", 13) + b"IHDR" + struct.pack(">II", 1280, 800) + b"rest"
    )

    assert read_png_size(png_file) == (1280, 800)


@pytest.mark.parametrize(
    "content", [b"", b"GIF89a" + b"\x00" * 30, PNG_SIGNATURE + b"\x00\x00\x00\x0dIDAT" + bytes(8)]
)
def test_read_png_size_is_none_for_anything_else(tmp_path: Path, content: bytes) -> None:
    png_file = tmp_path / "screenshot.png"
    png_file.write_bytes(content)

    assert read_png_size(png_file) is None
