#!/usr/bin/env python3
"""File work for sandbox-batch.sh: picks queued capture jobs, sets up their folders and writes the report.

Runs on the Jetson host with its system Python (3.10, standard library only), as the deploy user. It never
opens a URL: a job's URL is only checked, copied into that capture's own job folder and logged defanged.

    next-jobs [--limit 10]        the valid queued jobs' capture ids, oldest first. An invalid job file is
                                  retired (deleted) and named on stderr
    prepare <capture_id>          stage the job as job.json for /job and create the empty results folder for
                                  /out; prints the defanged host. Exit 3: it already has results. Exit 4:
                                  the job is invalid. Either way the caller retires it
    finish <capture_id> --exit-code N --seconds S [--timed-out] [--over-size-limit]
                                  close the results folder, drop the staged job and retire the queue file.
                                  Exit 1 when the capture didn't end normally. A results folder holding more
                                  than a capture writes is removed, and that is never normal
    check-out-folder <capture_id> exit 1 when the capture's results folder holds more than a capture writes
    retire <capture_id>           drop the staged job and the queue file without a capture
    record-check --name N (--passed | --failed) --detail D
    record-network-report <vpn.json> --not-before EPOCH
                                  add sandbox-preflight's checks, and keep its Mullvad exit for the report
    record-canary <stdout file> --exit-code N
                                  add the browser canary's checks, from its one-line JSON summary
    write-report                  write data/preflight/sandbox.json from this run's checks. Exit 0 only if
                                  every required check ran and passed
    prune-results [--dry-run] [--brand-references PATH]
                                  remove capture folders nothing reads any more (docs/OPERATIONS.md, "Disk").
                                  Exit 1, removing nothing, when that can't be told

The report is published on the site's System page, so every IPv4 address in a detail is masked except
loopback ones (D30). The run's checks live in data/sandbox-batch/run/ (--run-folder).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime
import ipaddress
import json
import os
import re
import shutil
import stat
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

REPOSITORY_FOLDER = Path(__file__).resolve().parents[3]
DEFAULT_DATA_FOLDER = REPOSITORY_FOLDER / "data"
DEFAULT_BRAND_REFERENCES_PATH = REPOSITORY_FOLDER / "backend" / "config" / "brand_references.toml"
JOB_FILE_NAME = "job.json"
RESULT_FILE_NAME = "result.json"
SCREENSHOT_FILE_NAME = "screenshot.png"
SITE_MANIFEST_FILE_NAME = "manifest.json"
CHECKS_FILE_NAME = "checks.jsonl"
EXIT_FILE_NAME = "exit.json"
MAX_JOB_BYTES = 16_000
MAX_RESULT_BYTES = 64_000
MAX_REPORT_BYTES = 256_000
MAX_CANARY_OUTPUT_BYTES = 1_000_000
MAX_BRAND_REFERENCES_BYTES = 1_000_000
MAX_SCREENSHOT_BYTES = 16 * 1024 * 1024
MAX_OUT_FOLDER_BYTES = 64 * 1024 * 1024
MAX_OUT_FOLDER_ENTRIES = 4
MAX_URL_LENGTH = 2000
MAX_NAME_LENGTH = 100
MAX_DETAIL_LENGTH = 300
MAX_PLACE_LENGTH = 100
MAX_LISTED_NAMES = 6
DEFAULT_JOB_LIMIT = 10
EXIT_ALREADY_CAPTURED = 3
EXIT_INVALID_JOB = 4
SECONDS_PER_DAY = 86_400
RESULT_KEEP_DAYS = 14
PUBLISHED_AFTER_SECONDS = SECONDS_PER_DAY
JOB_FIELDS = ("schema_version", "capture_id", "candidate_id", "url", "queued_at")
CAPTURE_ID_PATTERN = re.compile(r"[0-9a-f]{16}")
TEMPORARY_FILE_PATTERN = re.compile(r"\.(?:result\.json|screenshot\.png)\.[0-9a-f]{12}\.tmp")
LISTED_CAPTURE_ID_PATTERN = re.compile(r"(?<![0-9a-f])[0-9a-f]{16}(?![0-9a-f])")
CANDIDATE_ID_PATTERN = re.compile(r"[0-9a-f]{12}")
QUEUED_AT_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z")
URL_PATTERN = re.compile(r"(https?)://([a-z0-9.-]{1,253})(?::(\d{1,5}))?(/[\x21-\x5b\x5d-\x7e]*)")
LABEL_PATTERN = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
NUMBER_LABEL_PATTERN = re.compile(r"[0-9]+|0x[0-9a-f]*")
LOCAL_NAME_SUFFIXES = (".localhost", ".local", ".localdomain", ".internal", ".home.arpa")
IPV4_PATTERN = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
MASKED_ADDRESS = "[address]"
STATUS_BY_EXIT_CODE = {0: "ok", 1: "error", 3: "timeout", 4: "blocked"}
OUT_OF_MEMORY_EXIT_CODE = 137

HOST_CHECK_NAMES = (
    "Earlier capture containers removed",
    "sandbox-vpn healthy",
    "Capture image present",
    "Sandbox exit differs from the home IP",
    "sandbox-vpn isolation",
    "Capture container hardening",
    "Canary container removed",
)
NETWORK_CHECK_NAMES = (
    "Tunnel up",
    "Mullvad exit",
    "DNS through the tunnel",
    "Kill switch",
    "LAN and host unreachable",
)
CANARY_CHECK_NAMES = (
    "runs_as_non_root",
    "capabilities_dropped",
    "no_new_privileges",
    "seccomp_filter_active",
    "memory_limited",
    "process_count_limited",
    "folders_not_writable",
    "output_folder_writable",
    "tunnel_control_out_of_reach",
    "canary_page_loaded",
    "loopback_blocked",
    "lan_and_host_blocked",
    "control_server_blocked_in_browser",
    "udp_blocked",
    "file_urls_blocked",
    "downloads_blocked",
    "popups_blocked",
    "permissions_denied",
    "service_workers_blocked",
    "dialogs_dismissed",
    "capture_writes_result",
    "never_finishing_page_cut_off",
    "busy_page_cut_off",
    "memory_hog_contained",
    "navigation_to_local_blocked",
    "download_page_saves_nothing",
    "result_size_bounded",
)
REQUIRED_CHECK_NAMES = HOST_CHECK_NAMES + NETWORK_CHECK_NAMES + CANARY_CHECK_NAMES
NETWORK_REPORT_CHECK_NAME = "Sandbox network preflight"
CANARY_CHECK_NAME = "Browser canary"
MISSING_CHECKS_NAME = "Every check ran"


class InvalidJobError(ValueError):
    """A queued job file that isn't exactly what the pipeline writes."""


class UnreadableFileError(ValueError):
    """A file that is missing, not a plain file, too large or not in its expected format."""


@dataclass(frozen=True)
class CaptureJob:
    """One queued capture job, checked field by field."""

    capture_id: str
    candidate_id: str
    url: str
    queued_at: str

    @property
    def defanged_host(self) -> str:
        match = URL_PATTERN.fullmatch(self.url)
        host = match.group(2) if match else "?"
        return host.replace(".", "[.]")

    def to_json_text(self) -> str:
        return json.dumps(
            {
                "schema_version": 1,
                "capture_id": self.capture_id,
                "candidate_id": self.candidate_id,
                "url": self.url,
                "queued_at": self.queued_at,
            },
            separators=(",", ":"),
        )


@dataclass(frozen=True)
class DataFolders:
    """The data folders the batch works in."""

    data_folder: Path

    @property
    def queue_folder(self) -> Path:
        return self.data_folder / "sandbox-queue"

    @property
    def results_folder(self) -> Path:
        return self.data_folder / "sandbox-results"

    @property
    def batch_folder(self) -> Path:
        return self.data_folder / "sandbox-batch"

    @property
    def staged_jobs_folder(self) -> Path:
        return self.batch_folder / "jobs"

    @property
    def report_path(self) -> Path:
        return self.data_folder / "preflight" / "sandbox.json"

    @property
    def site_data_folder(self) -> Path:
        return self.data_folder / "site-data"


def parse_job(raw: bytes, capture_id: str) -> CaptureJob:
    """A job file's bytes as a CaptureJob, or InvalidJobError."""
    if len(raw) > MAX_JOB_BYTES:
        raise InvalidJobError("job file is too large")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=_refuse_duplicate_fields)
    except (UnicodeDecodeError, ValueError) as error:
        raise InvalidJobError("job file is not JSON") from error
    if not isinstance(document, dict) or sorted(document) != sorted(JOB_FIELDS):
        raise InvalidJobError("job file does not have exactly the five job fields")
    schema_version = document["schema_version"]
    if type(schema_version) is not int or schema_version != 1:
        raise InvalidJobError("unknown schema version")
    if document["capture_id"] != capture_id or not CAPTURE_ID_PATTERN.fullmatch(capture_id):
        raise InvalidJobError("capture id does not match the file name")
    if not _is_text_matching(document["candidate_id"], CANDIDATE_ID_PATTERN):
        raise InvalidJobError("invalid candidate id")
    if not is_valid_url(document["url"]):
        raise InvalidJobError("URL is not an http(s) URL of a domain name")
    queued_at = document["queued_at"]
    if not _is_text_matching(queued_at, QUEUED_AT_PATTERN) or _parse_utc(queued_at) is None:
        raise InvalidJobError("invalid queued_at")
    return CaptureJob(
        capture_id=capture_id,
        candidate_id=document["candidate_id"],
        url=document["url"],
        queued_at=document["queued_at"],
    )


def is_valid_url(value: object) -> bool:
    """Whether ``value`` is an http(s) URL of a domain name, with a printable path and a sane port."""
    if not isinstance(value, str) or len(value) > MAX_URL_LENGTH:
        return False
    match = URL_PATTERN.fullmatch(value)
    if match is None:
        return False
    host = match.group(2)
    labels = host.split(".")
    if len(labels) < 2 or not all(LABEL_PATTERN.fullmatch(label) for label in labels):
        return False
    if NUMBER_LABEL_PATTERN.fullmatch(labels[-1]):
        return False
    if any(f".{host}".endswith(suffix) for suffix in LOCAL_NAME_SUFFIXES):
        return False
    port = match.group(3)
    return port is None or 1 <= int(port) <= 65535


def find_queued_jobs(folders: DataFolders) -> list[CaptureJob]:
    """Valid queued jobs, oldest first."""
    jobs: list[CaptureJob] = []
    try:
        names = sorted(os.listdir(folders.queue_folder))
    except FileNotFoundError:
        return []
    for name in names:
        capture_id = name[: -len(".json")] if name.endswith(".json") else ""
        if name.startswith(".") or not CAPTURE_ID_PATTERN.fullmatch(capture_id):
            continue
        try:
            jobs.append(read_job(folders, capture_id))
        except (InvalidJobError, UnreadableFileError) as error:
            _remove_file(folders.queue_folder / name)
            print(f"retired invalid job {capture_id}: {error}", file=sys.stderr)
    return sorted(jobs, key=lambda job: (job.queued_at, job.capture_id))


def read_job(folders: DataFolders, capture_id: str) -> CaptureJob:
    """The queued job for ``capture_id``, read without following links."""
    try:
        raw = read_plain_file(folders.queue_folder / f"{capture_id}.json", MAX_JOB_BYTES)
    except FileNotFoundError as error:
        raise InvalidJobError("job file is gone") from error
    return parse_job(raw, capture_id)


def prepare(folders: DataFolders, capture_id: str) -> int:
    """Stage the job and create the capture's empty results folder; print the defanged host."""
    if not CAPTURE_ID_PATTERN.fullmatch(capture_id):
        print("not a capture id", file=sys.stderr)
        return EXIT_INVALID_JOB
    try:
        job = read_job(folders, capture_id)
    except (InvalidJobError, UnreadableFileError) as error:
        print(f"invalid job {capture_id}: {error}", file=sys.stderr)
        return EXIT_INVALID_JOB
    ensure_private_folder(folders.results_folder)
    ensure_private_folder(folders.batch_folder)
    results_folder = folders.results_folder / capture_id
    if os.path.lexists(results_folder):
        print(f"capture {capture_id} already has a results folder", file=sys.stderr)
        return EXIT_ALREADY_CAPTURED
    stage_job(folders, job)
    os.mkdir(results_folder, 0o700)
    _change_folder_mode(results_folder, 0o777)
    print(job.defanged_host)
    return 0


def stage_job(folders: DataFolders, job: CaptureJob) -> None:
    """Write the checked job to <staged jobs>/<capture_id>/job.json, readable by the capture's user."""
    folders.staged_jobs_folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    staging_folder = folders.staged_jobs_folder / job.capture_id
    remove_staged_job(folders, job.capture_id)
    os.mkdir(staging_folder, 0o700)
    descriptor = os.open(
        staging_folder / JOB_FILE_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as file:
        file.write(job.to_json_text() + "\n")
        os.fchmod(file.fileno(), 0o644)
    _change_folder_mode(staging_folder, 0o755)


def finish(
    folders: DataFolders,
    capture_id: str,
    *,
    exit_code: int,
    seconds: int,
    is_timed_out: bool,
    is_over_size_limit: bool = False,
) -> int:
    """Close the results folder, retire the job, and say how the capture ended."""
    if not CAPTURE_ID_PATTERN.fullmatch(capture_id):
        print("not a capture id", file=sys.stderr)
        return 1
    host = _find_defanged_host(folders, capture_id)
    results_folder = folders.results_folder / capture_id
    is_plain_folder = os.path.isdir(results_folder) and not os.path.islink(results_folder)
    if is_plain_folder:
        _change_folder_mode(results_folder, 0o755)
    problem = find_out_folder_problem(results_folder) if is_plain_folder else None
    if problem is None and is_over_size_limit:
        problem = "it wrote more than a capture writes while it ran"
    retire(folders, capture_id)
    if problem is not None:
        removal = _remove_results_folder(results_folder)
        print(f"capture {capture_id} ({host}): results folder {removal}: {problem}; exit code {exit_code}")
        return 1
    remove_temporary_files(results_folder)
    status = read_result_status(results_folder)
    is_normal, outcome = judge_capture(exit_code=exit_code, status=status, is_timed_out=is_timed_out)
    print(f"capture {capture_id} ({host}): {outcome}; exit code {exit_code} after {seconds} s")
    return 0 if is_normal else 1


def find_out_folder_problem(results_folder: Path) -> str | None:
    """Why the capture's results folder holds more than a capture writes, or None when it doesn't."""
    try:
        with os.scandir(results_folder) as entries:
            measured = [(entry.name, entry.stat(follow_symlinks=False)) for entry in entries]
    except FileNotFoundError:
        return None
    except OSError:
        return "the folder can't be listed"
    if len(measured) > MAX_OUT_FOLDER_ENTRIES:
        return f"{len(measured)} entries"
    total_bytes = 0
    for name, status in measured:
        max_bytes = _find_out_file_max_bytes(name)
        if max_bytes is None:
            return "a file or folder a capture never writes"
        if not stat.S_ISREG(status.st_mode):
            return "an entry that is not a regular file"
        size_bytes = max(status.st_size, status.st_blocks * 512)
        if size_bytes > max_bytes:
            return f"a file over {max_bytes} bytes"
        total_bytes += size_bytes
    if total_bytes > MAX_OUT_FOLDER_BYTES:
        return f"over {MAX_OUT_FOLDER_BYTES} bytes in all"
    return None


def remove_temporary_files(results_folder: Path) -> None:
    """Delete the half-written files a killed capture left; find_out_folder_problem allowed only those."""
    try:
        names = os.listdir(results_folder)
    except OSError:
        return
    for name in names:
        if TEMPORARY_FILE_PATTERN.fullmatch(name):
            _remove_file(results_folder / name)


def _find_out_file_max_bytes(name: str) -> int | None:
    if name == RESULT_FILE_NAME:
        return MAX_RESULT_BYTES
    if name == SCREENSHOT_FILE_NAME or TEMPORARY_FILE_PATTERN.fullmatch(name):
        return MAX_SCREENSHOT_BYTES
    return None


def _remove_results_folder(results_folder: Path) -> str:
    try:
        shutil.rmtree(results_folder)
    except FileNotFoundError:
        return "removed"
    except OSError:
        return "NOT fully removed (remove it by hand)"
    return "removed"


def judge_capture(*, exit_code: int, status: str | None, is_timed_out: bool) -> tuple[bool, str]:
    """Whether a capture ended normally, and how, from its exit code and its result's status."""
    if is_timed_out:
        return False, "cut off by the batch's time limit"
    if exit_code == OUT_OF_MEMORY_EXIT_CODE:
        return True, "killed, most likely at the memory limit"
    expected_status = STATUS_BY_EXIT_CODE.get(exit_code)
    if expected_status is None:
        return False, "the container did not run or ended abnormally"
    if status is None:
        return False, "ended without a readable result"
    if status != expected_status:
        return False, f"result says {status}, which does not match the exit code"
    return True, status


def read_result_status(results_folder: Path) -> str | None:
    """The status in the capture's result.json, or None."""
    try:
        raw = read_plain_file(results_folder / RESULT_FILE_NAME, MAX_RESULT_BYTES)
        document = json.loads(raw.decode("utf-8"))
    except (OSError, UnreadableFileError, UnicodeDecodeError, ValueError):
        return None
    status = document.get("status") if isinstance(document, dict) else None
    return status if status in STATUS_BY_EXIT_CODE.values() else None


def retire(folders: DataFolders, capture_id: str) -> None:
    """Drop the staged job and the queue file, so the job never runs again."""
    remove_staged_job(folders, capture_id)
    _remove_file(folders.queue_folder / f"{capture_id}.json")


def remove_staged_job(folders: DataFolders, capture_id: str) -> None:
    """Remove a capture's staging folder, whatever an earlier run left there."""
    staging_folder = folders.staged_jobs_folder / capture_id
    if os.path.islink(staging_folder) or os.path.isfile(staging_folder):
        os.unlink(staging_folder)
    elif os.path.isdir(staging_folder):
        shutil.rmtree(staging_folder)


def _find_defanged_host(folders: DataFolders, capture_id: str) -> str:
    staged_path = folders.staged_jobs_folder / capture_id / JOB_FILE_NAME
    for path in (staged_path, folders.queue_folder / f"{capture_id}.json"):
        try:
            return parse_job(read_plain_file(path, MAX_JOB_BYTES), capture_id).defanged_host
        except (OSError, InvalidJobError, UnreadableFileError):
            continue
    return "unknown host"


def prune_results(folders: DataFolders, *, brand_references_path: Path, now: float, is_dry_run: bool) -> int:
    """Remove the capture folders nothing reads any more and print how many."""
    try:
        listed_capture_ids = read_listed_capture_ids(brand_references_path)
    except (OSError, UnreadableFileError) as error:
        print(f"nothing pruned: the brand reference list can't be read ({error})")
        return 1
    published_at = _find_modified_at(folders.site_data_folder / SITE_MANIFEST_FILE_NAME)
    if published_at is None:
        print("nothing pruned: the site has not been published yet")
        return 1
    changed_before = min(now - RESULT_KEEP_DAYS * SECONDS_PER_DAY, published_at - PUBLISHED_AFTER_SECONDS)
    capture_ids = find_removable_results(folders, listed_capture_ids, changed_before=changed_before)
    if is_dry_run:
        for capture_id in capture_ids:
            print(f"would remove {capture_id}")
        print(f"would remove {len(capture_ids)} capture folders")
        return 0
    left_capture_ids = []
    for capture_id in capture_ids:
        try:
            shutil.rmtree(folders.results_folder / capture_id)
        except OSError:
            left_capture_ids.append(capture_id)
    removed_count = len(capture_ids) - len(left_capture_ids)
    print(f"removed {removed_count} capture folders older than {RESULT_KEEP_DAYS} days")
    if left_capture_ids:
        print(f"could not remove {len(left_capture_ids)}: {', '.join(left_capture_ids[:MAX_LISTED_NAMES])}")
        return 1
    return 0


def find_removable_results(
    folders: DataFolders, listed_capture_ids: set[str], *, changed_before: float
) -> list[str]:
    """Capture folders last changed before ``changed_before`` that nothing reads any more, sorted."""
    try:
        names = sorted(os.listdir(folders.results_folder))
    except FileNotFoundError:
        return []
    removable = []
    for name in names:
        if not CAPTURE_ID_PATTERN.fullmatch(name) or name in listed_capture_ids:
            continue
        folder = folders.results_folder / name
        try:
            status = os.lstat(folder)
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(status.st_mode) or status.st_mtime >= changed_before:
            continue
        if os.path.lexists(folder / SCREENSHOT_FILE_NAME) and not _has_published_copy(folders, name):
            continue
        removable.append(name)
    return removable


def read_listed_capture_ids(brand_references_path: Path) -> set[str]:
    """Every capture id in the brand reference list."""
    raw = read_plain_file(brand_references_path, MAX_BRAND_REFERENCES_BYTES)
    capture_ids = set(LISTED_CAPTURE_ID_PATTERN.findall(raw.decode("utf-8", "replace")))
    if not capture_ids:
        raise UnreadableFileError(f"{brand_references_path.name} names no capture")
    return capture_ids


def _has_published_copy(folders: DataFolders, capture_id: str) -> bool:
    try:
        status = os.lstat(folders.site_data_folder / "screenshots" / f"{capture_id}.png")
    except FileNotFoundError:
        return False
    return stat.S_ISREG(status.st_mode) and status.st_size > 0


def _find_modified_at(path: Path) -> float | None:
    try:
        status = os.lstat(path)
    except FileNotFoundError:
        return None
    return status.st_mtime if stat.S_ISREG(status.st_mode) else None


def append_check(run_folder: Path, name: str, *, passed: bool, detail: str) -> None:
    """Add one check to the run's checks file."""
    run_folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (run_folder / CHECKS_FILE_NAME).open("a", encoding="utf-8") as file:
        file.write(json.dumps({"name": name, "passed": passed, "detail": detail}) + "\n")


def record_network_report(run_folder: Path, report_path: Path, *, not_before: float) -> None:
    """Add sandbox-preflight's checks."""
    try:
        report = parse_preflight_report(read_plain_file(report_path, MAX_REPORT_BYTES))
    except FileNotFoundError:
        append_check(run_folder, NETWORK_REPORT_CHECK_NAME, passed=False, detail="no report: it did not run")
        return
    except (OSError, UnreadableFileError) as error:
        detail = f"unreadable report: {error}"
        append_check(run_folder, NETWORK_REPORT_CHECK_NAME, passed=False, detail=detail)
        return
    if report["checked_at"].timestamp() < not_before:
        detail = "the report is from an earlier run"
        append_check(run_folder, NETWORK_REPORT_CHECK_NAME, passed=False, detail=detail)
        return
    for check in report["checks"]:
        append_check(run_folder, check["name"], passed=check["passed"], detail=check["detail"])
    has_passed = bool(report["checks"]) and all(check["passed"] for check in report["checks"])
    if has_passed and report["exit_ip"]:
        exit_fields = {key: report[key] for key in ("exit_ip", "exit_city", "exit_country")}
        (run_folder / EXIT_FILE_NAME).write_text(json.dumps(exit_fields) + "\n", encoding="utf-8")


def parse_preflight_report(raw: bytes) -> dict:
    """A preflight report file (the format of data/preflight/*.json), checked field by field."""
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise UnreadableFileError("not JSON") from error
    expected_fields = {"schema_version", "checked_at", "exit_ip", "exit_city", "exit_country", "checks"}
    if not isinstance(document, dict) or set(document) != expected_fields:
        raise UnreadableFileError("not a preflight report")
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise UnreadableFileError("unknown schema version")
    checked_at = _parse_utc(document["checked_at"]) if isinstance(document["checked_at"], str) else None
    if checked_at is None:
        raise UnreadableFileError("checked_at is not a UTC time")
    exit_ip = document["exit_ip"]
    if exit_ip is not None and not _is_ip_address(exit_ip):
        raise UnreadableFileError("exit_ip is not an IP address")
    if not _are_places(document["exit_city"], document["exit_country"]):
        raise UnreadableFileError("exit place is not short text")
    checks = parse_check_list(document["checks"])
    return {**document, "checked_at": checked_at, "checks": checks}


def parse_check_list(value: object) -> list[dict]:
    """A list of {name, passed, detail} checks, or UnreadableFileError."""
    if not isinstance(value, list):
        raise UnreadableFileError("checks is not a list")
    checks: list[dict] = []
    for item in value:
        if not isinstance(item, dict) or set(item) != {"name", "passed", "detail"}:
            raise UnreadableFileError("a check is not {name, passed, detail}")
        name, passed, detail = item["name"], item["passed"], item["detail"]
        if not isinstance(name, str) or not name.strip() or len(name) > MAX_NAME_LENGTH:
            raise UnreadableFileError("a check has no usable name")
        if not isinstance(passed, bool) or not (detail is None or isinstance(detail, str)):
            raise UnreadableFileError("a check has the wrong types")
        checks.append({"name": name.strip(), "passed": passed, "detail": detail or ""})
    return checks


def record_canary(run_folder: Path, output_path: Path, *, exit_code: int) -> None:
    """Add the canary's checks from the last JSON summary line it printed."""
    try:
        text = read_plain_file(output_path, MAX_CANARY_OUTPUT_BYTES).decode("utf-8", "replace")
    except (OSError, UnreadableFileError):
        text = ""
    summary = _find_canary_summary(text)
    if summary is None:
        detail = f"no summary line; exit code {exit_code}"
        append_check(run_folder, CANARY_CHECK_NAME, passed=False, detail=detail)
        return
    has_passed, checks = summary
    for check in checks:
        append_check(run_folder, check["name"], passed=check["passed"], detail=check["detail"])
    all_passed = bool(checks) and all(check["passed"] for check in checks)
    if exit_code != 0 or has_passed != all_passed:
        detail = f"exit code {exit_code}, summary says passed={has_passed}"
        append_check(run_folder, CANARY_CHECK_NAME, passed=False, detail=detail)


def _find_canary_summary(text: str) -> tuple[bool, list[dict]] | None:
    for line in reversed(text.splitlines()):
        try:
            document = json.loads(line)
        except ValueError:
            continue
        if not isinstance(document, dict) or set(document) != {"passed", "checks"}:
            continue
        if not isinstance(document["passed"], bool):
            return None
        try:
            return document["passed"], parse_check_list(document["checks"])
        except UnreadableFileError:
            return None
    return None


def write_report(folders: DataFolders, run_folder: Path) -> int:
    """Write the sandbox report from the run's checks; exit 0 only if every required check ran and passed."""
    checks = _read_run_checks(run_folder)
    seen_names = {check["name"] for check in checks}
    missing = [name for name in REQUIRED_CHECK_NAMES if name not in seen_names]
    if missing:
        listed = ", ".join(missing[:MAX_LISTED_NAMES])
        more = f" and {len(missing) - MAX_LISTED_NAMES} more" if len(missing) > MAX_LISTED_NAMES else ""
        checks.append({"name": MISSING_CHECKS_NAME, "passed": False, "detail": f"not run: {listed}{more}"})
    exit_fields = _read_exit_fields(run_folder)
    report = {
        "schema_version": 1,
        "checked_at": _format_utc(datetime.datetime.now(datetime.timezone.utc)),
        **exit_fields,
        "checks": [
            {"name": check["name"], "passed": check["passed"], "detail": mask_detail(check["detail"])}
            for check in checks
        ],
    }
    _write_atomically(folders.report_path, json.dumps(report, indent=2) + "\n")
    failed = [check["name"] for check in checks if not check["passed"]]
    if checks and not failed:
        print(f"sandbox preflight passed ({len(checks)} checks)")
        return 0
    print(f"sandbox preflight FAILED: {', '.join(failed[:MAX_LISTED_NAMES])}")
    return 1


def mask_detail(detail: str) -> str:
    """The detail with non-loopback IPv4 addresses masked and control characters dropped; at most 300 long."""
    printable = "".join(character if character.isprintable() else " " for character in detail)
    masked = IPV4_PATTERN.sub(_mask_address, printable).strip()
    if len(masked) <= MAX_DETAIL_LENGTH:
        return masked
    return masked[: MAX_DETAIL_LENGTH - 3] + "..."


def _mask_address(match: re.Match[str]) -> str:
    try:
        address = ipaddress.IPv4Address(match.group(0))
    except ValueError:
        return match.group(0)
    return match.group(0) if address.is_loopback else MASKED_ADDRESS


def _read_run_checks(run_folder: Path) -> list[dict]:
    checks: list[dict] = []
    try:
        lines = (run_folder / CHECKS_FILE_NAME).read_text(encoding="utf-8").splitlines()
    except OSError:
        return checks
    for line in lines:
        try:
            checks.extend(parse_check_list([json.loads(line)]))
        except (ValueError, UnreadableFileError):
            unreadable = {"name": "Check record readable", "passed": False, "detail": "a line was unreadable"}
            checks.append(unreadable)
    return checks


def _read_exit_fields(run_folder: Path) -> dict:
    empty = {"exit_ip": None, "exit_city": None, "exit_country": None}
    try:
        document = json.loads((run_folder / EXIT_FILE_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return empty
    if not isinstance(document, dict) or set(document) != set(empty):
        return empty
    places = (document["exit_city"], document["exit_country"])
    if not _is_ip_address(document["exit_ip"]) or not _are_places(*places):
        return empty
    return document


def read_plain_file(path: Path, max_bytes: int) -> bytes:
    """A regular file's bytes, never through a link, at most ``max_bytes``."""
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise
    except OSError as error:
        raise UnreadableFileError(f"{path.name} can't be opened as a plain file") from error
    try:
        status = os.fstat(descriptor)
        if not stat.S_ISREG(status.st_mode):
            raise UnreadableFileError(f"{path.name} is not a regular file")
        if status.st_size > max_bytes:
            raise UnreadableFileError(f"{path.name} is over {max_bytes} bytes")
        raw = os.read(descriptor, max_bytes + 1)
    finally:
        os.close(descriptor)
    if len(raw) > max_bytes:
        raise UnreadableFileError(f"{path.name} is over {max_bytes} bytes")
    return raw


def ensure_private_folder(folder: Path) -> None:
    """Create the folder if needed, and make sure it is a real folder of ours that only we can open."""
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    status = os.lstat(folder)
    if not stat.S_ISDIR(status.st_mode) or status.st_uid != os.getuid():
        raise RuntimeError(f"{folder.name} is not a folder owned by this user")
    if stat.S_IMODE(status.st_mode) & 0o077:
        _change_folder_mode(folder, 0o700)


def _change_folder_mode(folder: Path, mode: int) -> None:
    descriptor = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fchmod(descriptor, mode)
    finally:
        os.close(descriptor)


def _remove_file(path: Path) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(path)


def _write_atomically(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(text)
        os.chmod(temporary_name, 0o644)
        os.replace(temporary_name, path)
    except BaseException:
        Path(temporary_name).unlink(missing_ok=True)
        raise


def _refuse_duplicate_fields(pairs: list[tuple[str, object]]) -> dict:
    document: dict = {}
    for key, value in pairs:
        if key in document:
            raise ValueError(f"duplicate field {key}")
        document[key] = value
    return document


def _is_text_matching(value: object, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _is_ip_address(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _are_places(*values: object) -> bool:
    return all(
        value is None or (isinstance(value, str) and len(value) <= MAX_PLACE_LENGTH) for value in values
    )


def _parse_utc(text: str) -> datetime.datetime | None:
    try:
        moment = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    return moment.astimezone(datetime.timezone.utc)


def _format_utc(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def main(argv: list[str] | None = None) -> int:
    """Run one subcommand."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data-folder", type=Path, default=DEFAULT_DATA_FOLDER)
    parser.add_argument("--run-folder", type=Path, help="default: <data folder>/sandbox-batch/run")
    commands = parser.add_subparsers(dest="command", required=True)
    next_jobs = commands.add_parser("next-jobs")
    next_jobs.add_argument("--limit", type=int, default=DEFAULT_JOB_LIMIT)
    for name in ("prepare", "retire", "check-out-folder"):
        commands.add_parser(name).add_argument("capture_id")
    finish_command = commands.add_parser("finish")
    finish_command.add_argument("capture_id")
    finish_command.add_argument("--exit-code", type=int, required=True)
    finish_command.add_argument("--seconds", type=int, required=True)
    finish_command.add_argument("--timed-out", action="store_true")
    finish_command.add_argument("--over-size-limit", action="store_true")
    record_check_command = commands.add_parser("record-check")
    record_check_command.add_argument("--name", required=True)
    outcome = record_check_command.add_mutually_exclusive_group(required=True)
    outcome.add_argument("--passed", action="store_true")
    outcome.add_argument("--failed", action="store_true")
    record_check_command.add_argument("--detail", default="")
    network_command = commands.add_parser("record-network-report")
    network_command.add_argument("report", type=Path)
    network_command.add_argument("--not-before", type=float, required=True)
    canary_command = commands.add_parser("record-canary")
    canary_command.add_argument("output", type=Path)
    canary_command.add_argument("--exit-code", type=int, required=True)
    commands.add_parser("write-report")
    prune_command = commands.add_parser("prune-results")
    prune_command.add_argument("--brand-references", type=Path, default=DEFAULT_BRAND_REFERENCES_PATH)
    prune_command.add_argument("--dry-run", action="store_true")
    arguments = parser.parse_args(argv)
    folders = DataFolders(arguments.data_folder)
    run_folder: Path = arguments.run_folder or folders.batch_folder / "run"
    return _run_command(arguments, folders, run_folder)


def _run_command(arguments: argparse.Namespace, folders: DataFolders, run_folder: Path) -> int:
    command = arguments.command
    if command == "next-jobs":
        for job in find_queued_jobs(folders)[: max(0, arguments.limit)]:
            print(job.capture_id)
        return 0
    if command == "prepare":
        return prepare(folders, arguments.capture_id)
    if command == "retire":
        if CAPTURE_ID_PATTERN.fullmatch(arguments.capture_id):
            retire(folders, arguments.capture_id)
        return 0
    if command == "finish":
        return finish(
            folders,
            arguments.capture_id,
            exit_code=arguments.exit_code,
            seconds=arguments.seconds,
            is_timed_out=arguments.timed_out,
            is_over_size_limit=arguments.over_size_limit,
        )
    if command == "check-out-folder":
        if not CAPTURE_ID_PATTERN.fullmatch(arguments.capture_id):
            return 1
        problem = find_out_folder_problem(folders.results_folder / arguments.capture_id)
        if problem is not None:
            print(problem)
        return 0 if problem is None else 1
    if command == "record-check":
        append_check(run_folder, arguments.name, passed=arguments.passed, detail=arguments.detail)
        return 0
    if command == "record-network-report":
        record_network_report(run_folder, arguments.report, not_before=arguments.not_before)
        return 0
    if command == "record-canary":
        record_canary(run_folder, arguments.output, exit_code=arguments.exit_code)
        return 0
    if command == "prune-results":
        return prune_results(
            folders,
            brand_references_path=arguments.brand_references,
            now=datetime.datetime.now(datetime.timezone.utc).timestamp(),
            is_dry_run=arguments.dry_run,
        )
    return write_report(folders, run_folder)


if __name__ == "__main__":
    sys.exit(main())
