from __future__ import annotations

import contextlib
import datetime
import io
import json
import os
import re
import stat
import tempfile
import time
import unittest
from pathlib import Path

from scripts import check_deployment, sandbox_batch

REPOSITORY_FOLDER = Path(__file__).resolve().parents[3]
CAPTURE_ID = "0123456789abcdef"
OTHER_CAPTURE_ID = "fedcba9876543210"
CANDIDATE_ID = "a1b2c3d4e5f6"
PIPELINE_JOB = (
    '{"schema_version":1,"capture_id":"0123456789abcdef","candidate_id":"a1b2c3d4e5f6",'
    '"url":"https://examplebank-login.test/","queued_at":"2026-12-09T06:00:00Z"}'
)


def job_text(**changes: object) -> str:
    """The pipeline's job with some fields changed."""
    document = json.loads(PIPELINE_JOB)
    document.update(changes)
    return json.dumps(document)


def run_main(*arguments: str) -> tuple[int, str]:
    """Run the command line and return its exit code and standard output."""
    output = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
        exit_code = sandbox_batch.main(list(arguments))
    return exit_code, output.getvalue()


class SandboxFolders:
    """A data folder in a temporary directory, laid out as on the Jetson."""

    def __init__(self, root: Path) -> None:
        self.data_folder = root / "data"
        self.folders = sandbox_batch.DataFolders(self.data_folder)
        self.folders.queue_folder.mkdir(parents=True)
        self.run_folder = self.folders.batch_folder / "run"

    def queue(self, capture_id: str = CAPTURE_ID, text: str = PIPELINE_JOB) -> Path:
        path = self.folders.queue_folder / f"{capture_id}.json"
        path.write_text(text, encoding="utf-8")
        return path

    def main(self, *arguments: str) -> tuple[int, str]:
        return run_main("--data-folder", str(self.data_folder), *arguments)


class JobParsingTests(unittest.TestCase):
    def test_the_job_the_pipeline_writes_is_accepted(self) -> None:
        job = sandbox_batch.parse_job(PIPELINE_JOB.encode(), CAPTURE_ID)

        self.assertEqual(job.url, "https://examplebank-login.test/")
        self.assertEqual(job.defanged_host, "examplebank-login[.]test")
        self.assertEqual(json.loads(job.to_json_text()), json.loads(PIPELINE_JOB))

    def test_jobs_that_are_not_exactly_the_pipelines_are_refused(self) -> None:
        refused = {
            "extra field": job_text(note="x"),
            "duplicate field": PIPELINE_JOB[:-1] + ',"url":"https://example.com/"}',
            "other capture id": job_text(capture_id=OTHER_CAPTURE_ID),
            "boolean schema version": job_text(schema_version=True),
            "schema version 2": job_text(schema_version=2),
            "short candidate id": job_text(candidate_id="a1b2"),
            "IPv4 literal": job_text(url="https://192.0.2.3/"),
            "number host": job_text(url="https://2130706433/"),
            "single label": job_text(url="https://localhost/"),
            "hex IPv4 parts": job_text(url="https://0x7f.0.0.0x1/"),
            "hex last IPv4 part": job_text(url="https://192.0.2.0x3/"),
            "bare hex prefix": job_text(url="https://192.0.2.0x/"),
            "local name": job_text(url="https://printer.local/"),
            "internal name": job_text(url="https://jetson.internal/"),
            "localhost subdomain": job_text(url="https://a.localhost/"),
            "home network name": job_text(url="https://router.home.arpa/"),
            "home network root": job_text(url="https://home.arpa/"),
            "file scheme": job_text(url="file:///etc/passwd"),
            "whitespace": job_text(url="https://example.com/a b"),
            "backslash": job_text(url="https://example.com\\@evil.test/"),
            "user info": job_text(url="https://user@example.com/"),
            "port out of range": job_text(url="https://example.com:70000/"),
            "local time": job_text(queued_at="2026-12-09T06:00:00"),
            "not JSON": "{",
            "too large": job_text(url="https://example.com/" + "a" * 20_000),
        }
        for reason, text in refused.items():
            with self.subTest(reason), self.assertRaises(sandbox_batch.InvalidJobError):
                sandbox_batch.parse_job(text.encode(), CAPTURE_ID)


    def test_names_that_only_look_like_numbers_or_local_names_are_accepted(self) -> None:
        for url in ("https://0x7f.test/", "https://login.0xbank.test/", "https://examplebank-local.test/"):
            with self.subTest(url):
                self.assertTrue(sandbox_batch.is_valid_url(url))


class QueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.sandbox = SandboxFolders(Path(self.temporary.name))

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_next_jobs_lists_valid_jobs_oldest_first_and_retires_invalid_ones(self) -> None:
        self.sandbox.queue(CAPTURE_ID, job_text(queued_at="2026-12-09T07:00:00Z"))
        self.sandbox.queue(OTHER_CAPTURE_ID, job_text(capture_id=OTHER_CAPTURE_ID))
        invalid = self.sandbox.queue(
            "00000000000000aa", job_text(capture_id="00000000000000aa", url="ftp://x.test/")
        )
        temporary = self.sandbox.folders.queue_folder / f".{CAPTURE_ID}.abc.tmp"
        temporary.write_text("{")

        exit_code, output = self.sandbox.main("next-jobs", "--limit", "10")

        self.assertEqual(exit_code, 0)
        self.assertEqual(output.split(), [OTHER_CAPTURE_ID, CAPTURE_ID])
        self.assertFalse(invalid.exists())
        self.assertTrue(temporary.exists())

    def test_next_jobs_takes_at_most_the_limit(self) -> None:
        self.sandbox.queue(CAPTURE_ID)
        self.sandbox.queue(OTHER_CAPTURE_ID, job_text(capture_id=OTHER_CAPTURE_ID))

        _, output = self.sandbox.main("next-jobs", "--limit", "1")

        self.assertEqual(len(output.split()), 1)

    def test_a_linked_job_file_is_retired_without_being_read(self) -> None:
        target = Path(self.temporary.name) / "elsewhere.json"
        target.write_text(PIPELINE_JOB)
        link = self.sandbox.folders.queue_folder / f"{CAPTURE_ID}.json"
        link.symlink_to(target)

        _, output = self.sandbox.main("next-jobs")

        self.assertEqual(output, "")
        self.assertFalse(os.path.lexists(link))
        self.assertTrue(target.exists())


class PrepareAndFinishTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.sandbox = SandboxFolders(Path(self.temporary.name))
        self.folders = self.sandbox.folders
        self.results_folder = self.folders.results_folder / CAPTURE_ID

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_prepare_stages_the_job_and_an_empty_results_folder_the_capture_can_write(self) -> None:
        self.sandbox.queue()
        self.folders.results_folder.mkdir(mode=0o755)

        exit_code, output = self.sandbox.main("prepare", CAPTURE_ID)

        self.assertEqual(exit_code, 0)
        self.assertEqual(output.strip(), "examplebank-login[.]test")
        staged = self.folders.staged_jobs_folder / CAPTURE_ID / sandbox_batch.JOB_FILE_NAME
        self.assertEqual(json.loads(staged.read_text()), json.loads(PIPELINE_JOB))
        self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(staged.parent.stat().st_mode), 0o755)
        self.assertEqual(list(self.results_folder.iterdir()), [])
        self.assertEqual(stat.S_IMODE(self.results_folder.stat().st_mode), 0o777)
        self.assertEqual(stat.S_IMODE(self.folders.results_folder.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.folders.batch_folder.stat().st_mode), 0o700)

    def test_prepare_refuses_a_capture_that_already_has_results(self) -> None:
        self.sandbox.queue()
        self.results_folder.mkdir(parents=True)

        exit_code, _ = self.sandbox.main("prepare", CAPTURE_ID)

        self.assertEqual(exit_code, sandbox_batch.EXIT_ALREADY_CAPTURED)

    def test_prepare_refuses_an_invalid_job(self) -> None:
        self.sandbox.queue(text=job_text(url="https://10.0.0.1/"))

        exit_code, _ = self.sandbox.main("prepare", CAPTURE_ID)

        self.assertEqual(exit_code, sandbox_batch.EXIT_INVALID_JOB)
        self.assertFalse(self.results_folder.exists())

    def test_finish_closes_the_results_folder_and_retires_the_job(self) -> None:
        queued = self.sandbox.queue()
        self.sandbox.main("prepare", CAPTURE_ID)
        (self.results_folder / "result.json").write_text(json.dumps({"status": "ok"}))

        exit_code, output = self.sandbox.main("finish", CAPTURE_ID, "--exit-code", "0", "--seconds", "12")

        self.assertEqual(exit_code, 0)
        self.assertIn("examplebank-login[.]test", output)
        self.assertNotIn("https://", output)
        self.assertEqual(stat.S_IMODE(self.results_folder.stat().st_mode), 0o755)
        self.assertFalse(queued.exists())
        self.assertFalse((self.folders.staged_jobs_folder / CAPTURE_ID).exists())

    def test_finish_does_not_follow_a_result_file_that_is_a_link(self) -> None:
        self.sandbox.queue()
        self.sandbox.main("prepare", CAPTURE_ID)
        secret = Path(self.temporary.name) / "secret.json"
        secret.write_text(json.dumps({"status": "ok"}))
        (self.results_folder / "result.json").symlink_to(secret)

        exit_code, output = self.sandbox.main("finish", CAPTURE_ID, "--exit-code", "0", "--seconds", "3")

        self.assertEqual(exit_code, 1)
        self.assertIn("not a regular file", output)
        self.assertFalse(os.path.lexists(self.results_folder))
        self.assertTrue(secret.exists())

    def finish_with(self, write_into_out_folder, *arguments: str) -> tuple[int, str]:
        queued = self.sandbox.queue()
        self.sandbox.main("prepare", CAPTURE_ID)
        (self.results_folder / "result.json").write_text(json.dumps({"status": "ok"}))
        write_into_out_folder(self.results_folder)
        result = self.sandbox.main("finish", CAPTURE_ID, "--exit-code", "0", "--seconds", "9", *arguments)
        self.assertFalse(queued.exists())
        return result

    def test_finish_removes_a_results_folder_holding_more_than_a_capture_writes(self) -> None:
        def write_extra_file(folder: Path) -> None:
            (folder / "notes.txt").write_text("x")

        def write_subfolder(folder: Path) -> None:
            (folder / "cache").mkdir()

        def write_oversized_screenshot(folder: Path) -> None:
            with (folder / "screenshot.png").open("wb") as file:
                file.truncate(sandbox_batch.MAX_SCREENSHOT_BYTES + 1)

        def write_too_many_temporary_files(folder: Path) -> None:
            for index in range(4):
                (folder / f".screenshot.png.{index:012x}.tmp").write_bytes(b"x")

        for write in (
            write_extra_file,
            write_subfolder,
            write_oversized_screenshot,
            write_too_many_temporary_files,
        ):
            with self.subTest(write.__name__):
                exit_code, output = self.finish_with(write)

                self.assertEqual(exit_code, 1)
                self.assertIn("results folder removed", output)
                self.assertFalse(os.path.lexists(self.results_folder))

    def test_finish_removes_the_results_folder_of_a_capture_stopped_for_writing_too_much(self) -> None:
        exit_code, output = self.finish_with(lambda folder: None, "--over-size-limit")

        self.assertEqual(exit_code, 1)
        self.assertIn("wrote more than a capture writes", output)
        self.assertFalse(os.path.lexists(self.results_folder))

    def test_finish_drops_the_temporary_file_of_a_capture_killed_mid_write(self) -> None:
        def write_temporary_file(folder: Path) -> None:
            (folder / ".screenshot.png.0123456789ab.tmp").write_bytes(b"\x89PNG")

        exit_code, _ = self.finish_with(write_temporary_file)

        self.assertEqual(exit_code, 0)
        self.assertEqual(sorted(path.name for path in self.results_folder.iterdir()), ["result.json"])

    def test_check_out_folder_fails_once_the_folder_holds_more_than_a_capture_writes(self) -> None:
        self.sandbox.queue()
        self.sandbox.main("prepare", CAPTURE_ID)
        (self.results_folder / "screenshot.png").write_bytes(b"\x89PNG")

        self.assertEqual(self.sandbox.main("check-out-folder", CAPTURE_ID)[0], 0)
        (self.results_folder / "downloads").mkdir()
        self.assertEqual(self.sandbox.main("check-out-folder", CAPTURE_ID)[0], 1)
        self.assertEqual(self.sandbox.main("check-out-folder", "../" + CAPTURE_ID)[0], 1)

    def test_retire_drops_the_queue_file_and_the_staged_job(self) -> None:
        queued = self.sandbox.queue()
        self.sandbox.main("prepare", CAPTURE_ID)

        self.sandbox.main("retire", CAPTURE_ID)

        self.assertFalse(queued.exists())
        self.assertFalse((self.folders.staged_jobs_folder / CAPTURE_ID).exists())


class CaptureOutcomeTests(unittest.TestCase):
    def test_normal_endings(self) -> None:
        for exit_code, status in ((0, "ok"), (1, "error"), (3, "timeout"), (4, "blocked"), (137, None)):
            with self.subTest(exit_code=exit_code):
                is_normal, _ = sandbox_batch.judge_capture(
                    exit_code=exit_code, status=status, is_timed_out=False
                )
                self.assertTrue(is_normal)

    def test_abnormal_endings_stop_the_batch(self) -> None:
        cases = {
            "batch time limit": (0, "ok", True),
            "result could not be written": (2, None, False),
            "docker could not run it": (125, None, False),
            "no result": (0, None, False),
            "status and exit code disagree": (0, "blocked", False),
        }
        for reason, (exit_code, status, is_timed_out) in cases.items():
            with self.subTest(reason):
                is_normal, _ = sandbox_batch.judge_capture(
                    exit_code=exit_code, status=status, is_timed_out=is_timed_out
                )
                self.assertFalse(is_normal)


UNBRANDED_CAPTURE_ID = "1111111111111111"
BRAND_REFERENCES = f"""schema_version = 1

unbranded_capture_ids = [
    "{UNBRANDED_CAPTURE_ID}",
]

[[references]]
urlscan_scan_id = "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
"""


class PruneResultsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.sandbox = SandboxFolders(root)
        self.folders = self.sandbox.folders
        self.folders.results_folder.mkdir(mode=0o700)
        self.brand_references = root / "brand_references.toml"
        self.brand_references.write_text(BRAND_REFERENCES)
        self.screenshots_folder = self.folders.site_data_folder / "screenshots"
        self.screenshots_folder.mkdir(parents=True)
        (self.folders.site_data_folder / sandbox_batch.SITE_MANIFEST_FILE_NAME).write_text("{}")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def capture(
        self, capture_id: str, *, age_days: float, screenshot: bool = False, published: bool = False
    ) -> Path:
        folder = self.folders.results_folder / capture_id
        folder.mkdir()
        (folder / "result.json").write_text(json.dumps({"status": "ok"}))
        if screenshot:
            (folder / "screenshot.png").write_bytes(b"\x89PNG")
        if published:
            (self.screenshots_folder / f"{capture_id}.png").write_bytes(b"\x89PNG")
        changed_at = time.time() - age_days * sandbox_batch.SECONDS_PER_DAY
        os.utime(folder, (changed_at, changed_at))
        return folder

    def prune(self, *arguments: str) -> tuple[int, str]:
        brand_references = str(self.brand_references)
        return self.sandbox.main("prune-results", "--brand-references", brand_references, *arguments)

    def test_only_old_folders_nothing_reads_are_removed(self) -> None:
        failed = self.capture("00000000000000a1", age_days=20)
        published = self.capture("00000000000000a2", age_days=20, screenshot=True, published=True)
        unpublished = self.capture("00000000000000a3", age_days=20, screenshot=True)
        unbranded = self.capture(UNBRANDED_CAPTURE_ID, age_days=40, screenshot=True)
        recent = self.capture("00000000000000a4", age_days=13)
        outside = Path(self.temporary.name) / "outside"
        outside.mkdir()
        linked = self.folders.results_folder / "00000000000000a5"
        linked.symlink_to(outside, target_is_directory=True)
        os.utime(linked, (0, 0), follow_symlinks=False)
        foreign = self.folders.results_folder / "notes"
        foreign.mkdir()
        os.utime(foreign, (0, 0))

        exit_code, output = self.prune()

        self.assertEqual(exit_code, 0)
        self.assertIn("removed 2 capture folders", output)
        self.assertFalse(failed.exists())
        self.assertFalse(published.exists())
        for kept in (unpublished, unbranded, recent, linked, foreign, outside):
            self.assertTrue(os.path.lexists(kept), kept.name)
        self.assertTrue((self.screenshots_folder / "00000000000000a2.png").exists())

    def test_a_dry_run_lists_what_it_would_remove_and_removes_nothing(self) -> None:
        old = self.capture("00000000000000a1", age_days=20)

        exit_code, output = self.prune("--dry-run")

        self.assertEqual(exit_code, 0)
        self.assertIn("would remove 00000000000000a1", output)
        self.assertTrue(old.exists())

    def test_nothing_is_removed_without_a_readable_brand_reference_list(self) -> None:
        old = self.capture("00000000000000a1", age_days=20)
        for text in (None, "schema_version = 1\n"):
            with self.subTest(text=text):
                self.brand_references.unlink(missing_ok=True)
                if text is not None:
                    self.brand_references.write_text(text)

                exit_code, output = self.prune()

                self.assertEqual(exit_code, 1)
                self.assertIn("nothing pruned", output)
                self.assertTrue(old.exists())

    def test_nothing_is_removed_until_the_site_was_published_well_after_the_capture(self) -> None:
        old = self.capture("00000000000000a1", age_days=20)
        manifest = self.folders.site_data_folder / sandbox_batch.SITE_MANIFEST_FILE_NAME
        published_at = time.time() - 19.5 * sandbox_batch.SECONDS_PER_DAY
        os.utime(manifest, (published_at, published_at))

        self.assertEqual(self.prune()[0], 0)
        self.assertTrue(old.exists())

        manifest.unlink()
        exit_code, output = self.prune()

        self.assertEqual(exit_code, 1)
        self.assertIn("not been published", output)
        self.assertTrue(old.exists())

    def test_the_real_brand_reference_list_names_the_unbranded_captures(self) -> None:
        capture_ids = sandbox_batch.read_listed_capture_ids(sandbox_batch.DEFAULT_BRAND_REFERENCES_PATH)

        self.assertGreater(len(capture_ids), 50)
        for capture_id in capture_ids:
            self.assertIsNotNone(sandbox_batch.CAPTURE_ID_PATTERN.fullmatch(capture_id))


def network_report(*, checked_at: str, passed: bool = True) -> dict:
    """A report as the pipeline's preflight command writes it for sandbox-vpn's namespace."""
    return {
        "schema_version": 1,
        "checked_at": checked_at,
        "exit_ip": "198.51.100.7" if passed else None,
        "exit_city": "Vancouver" if passed else None,
        "exit_country": "Canada" if passed else None,
        "checks": [
            {"name": name, "passed": passed, "detail": "ok"} for name in sandbox_batch.NETWORK_CHECK_NAMES
        ],
    }


def canary_summary(*, passed: bool = True, detail: str = "ok") -> str:
    """The canary's one-line summary, as `python -m preflight` prints it."""
    checks = [{"name": name, "passed": passed, "detail": detail} for name in sandbox_batch.CANARY_CHECK_NAMES]
    return json.dumps({"passed": passed, "checks": checks}, separators=(",", ":"))


class ReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.sandbox = SandboxFolders(Path(self.temporary.name))
        self.run_folder = self.sandbox.run_folder
        self.started = time.time() - 5

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def record_everything(self, *, canary_detail: str = "ok") -> None:
        for name in sandbox_batch.HOST_CHECK_NAMES:
            self.sandbox.main("record-check", "--name", name, "--passed", "--detail", "ok")
        report_path = Path(self.temporary.name) / "vpn.json"
        now = datetime.datetime.now(datetime.timezone.utc)
        report_path.write_text(json.dumps(network_report(checked_at=sandbox_batch._format_utc(now))))
        self.sandbox.main("record-network-report", str(report_path), "--not-before", str(self.started))
        canary_output = Path(self.temporary.name) / "canary.out"
        canary_output.write_text("log line\n" + canary_summary(detail=canary_detail) + "\n")
        self.sandbox.main("record-canary", str(canary_output), "--exit-code", "0")

    def read_report(self) -> dict:
        return json.loads(self.sandbox.folders.report_path.read_text())

    def test_a_run_where_every_check_passed_writes_a_passing_report_in_the_pipelines_format(self) -> None:
        self.record_everything()

        exit_code, _ = self.sandbox.main("write-report")

        self.assertEqual(exit_code, 0)
        report = self.read_report()
        self.assertEqual(
            sorted(report), ["checked_at", "checks", "exit_city", "exit_country", "exit_ip", "schema_version"]
        )
        self.assertEqual(report["schema_version"], 1)
        self.assertTrue(report["checked_at"].endswith("Z"))
        self.assertEqual(report["exit_city"], "Vancouver")
        self.assertEqual(len(report["checks"]), len(sandbox_batch.REQUIRED_CHECK_NAMES))
        self.assertTrue(all(check["passed"] for check in report["checks"]))
        self.assertEqual(stat.S_IMODE(self.sandbox.folders.report_path.stat().st_mode), 0o644)

    def test_a_run_that_stopped_early_writes_a_failing_report_naming_what_did_not_run(self) -> None:
        self.sandbox.main(
            "record-check", "--name", "sandbox-vpn healthy", "--failed", "--detail", "unhealthy"
        )

        exit_code, output = self.sandbox.main("write-report")

        self.assertEqual(exit_code, 1)
        self.assertIn("FAILED", output)
        checks = {check["name"]: check for check in self.read_report()["checks"]}
        self.assertFalse(checks["sandbox-vpn healthy"]["passed"])
        self.assertFalse(checks[sandbox_batch.MISSING_CHECKS_NAME]["passed"])
        self.assertIsNone(self.read_report()["exit_ip"])

    def test_no_checks_at_all_is_a_failing_report(self) -> None:
        exit_code, _ = self.sandbox.main("write-report")

        self.assertEqual(exit_code, 1)
        self.assertFalse(self.read_report()["checks"][0]["passed"])

    def test_a_stale_network_report_fails(self) -> None:
        report_path = Path(self.temporary.name) / "vpn.json"
        report_path.write_text(json.dumps(network_report(checked_at="2026-12-08T06:00:00Z")))

        self.sandbox.main("record-network-report", str(report_path), "--not-before", str(self.started))
        self.sandbox.main("write-report")

        checks = {check["name"]: check for check in self.read_report()["checks"]}
        self.assertFalse(checks[sandbox_batch.NETWORK_REPORT_CHECK_NAME]["passed"])
        self.assertNotIn("Tunnel up", checks)

    def test_a_missing_or_garbled_canary_summary_fails(self) -> None:
        for text, exit_code in (("", "1"), ("not json\n", "0"), (canary_summary() + "\n", "1")):
            with self.subTest(text=text[:20], exit_code=exit_code):
                output = Path(self.temporary.name) / "canary.out"
                output.write_text(text)
                self.sandbox.main("record-canary", str(output), "--exit-code", exit_code)
                lines = (self.run_folder / sandbox_batch.CHECKS_FILE_NAME).read_text().splitlines()
                last = json.loads(lines[-1])
                self.assertEqual((last["name"], last["passed"]), (sandbox_batch.CANARY_CHECK_NAME, False))

    def test_lan_addresses_never_reach_the_published_report(self) -> None:
        self.record_everything(
            canary_detail="refused by the policy: 192.0.2.1:80, 10.231.51.1:80, 127.0.0.1:9"
        )

        self.sandbox.main("write-report")

        text = self.sandbox.folders.report_path.read_text()
        self.assertNotIn("192.0.2.1", text)
        self.assertNotIn("10.231.51.1", text)
        self.assertIn("127.0.0.1:9", text)
        self.assertIn("[address]:80", text)

    def test_details_are_cut_to_300_characters_without_control_characters(self) -> None:
        detail = sandbox_batch.mask_detail("a\x1b[31m" + "b" * 400)

        self.assertEqual(len(detail), 300)
        self.assertNotIn("\x1b", detail)


class NameAgreementTests(unittest.TestCase):
    """The batch requires check names that other code defines; these keep the lists equal."""

    def test_canary_names_are_the_sandbox_preflights(self) -> None:
        source = (REPOSITORY_FOLDER / "sandbox" / "preflight" / "preflight_check.py").read_text()
        enum_body = source.split("class PreflightCheckName", 1)[1].split("\n\n\n", 1)[0]
        names = tuple(re.findall(r'^\s+[A-Z_]+ = "([a-z_]+)"$', enum_body, flags=re.MULTILINE))

        self.assertEqual(names, sandbox_batch.CANARY_CHECK_NAMES)

    def test_a_batch_takes_as_many_jobs_as_the_pipeline_keeps_waiting(self) -> None:
        batch_source = (REPOSITORY_FOLDER / "deploy" / "jetson" / "scripts" / "sandbox-batch.sh").read_text()
        queue_job_source = (
            REPOSITORY_FOLDER / "backend" / "src" / "phishing_radar" / "captures" / "jobs" / "queue_captures_job.py"
        ).read_text()
        batch_limit = re.search(r"^MAX_CAPTURES=([0-9]+)$", batch_source, flags=re.MULTILINE)
        pending_limit = re.search(
            r"^MAX_PENDING_CAPTURES: Final = ([0-9_]+)$", queue_job_source, flags=re.MULTILINE
        )
        self.assertIsNotNone(batch_limit)
        self.assertIsNotNone(pending_limit)
        assert batch_limit is not None and pending_limit is not None
        self.assertEqual(int(batch_limit.group(1)), int(pending_limit.group(1)))

    def test_limits_are_the_captures_and_the_pipelines(self) -> None:
        capture_folder = REPOSITORY_FOLDER / "sandbox" / "captures"
        queue_source = (
            REPOSITORY_FOLDER / "backend" / "src" / "phishing_radar" / "captures" / "folder_capture_queue.py"
        ).read_text()

        def find_limit(source: str, name: str) -> int:
            match = re.search(rf"^{name}: Final = ([0-9_]+)$", source, flags=re.MULTILINE)
            self.assertIsNotNone(match, name)
            assert match is not None
            return int(match.group(1))

        result_source = (capture_folder / "capture_result.py").read_text()
        capture_result_bytes = find_limit(result_source, "MAX_RESULT_BYTES")
        capture_url_length = find_limit((capture_folder / "url.py").read_text(), "MAX_URL_LENGTH")

        self.assertEqual(capture_result_bytes, sandbox_batch.MAX_RESULT_BYTES)
        self.assertEqual(find_limit(queue_source, "MAX_RESULT_BYTES"), sandbox_batch.MAX_RESULT_BYTES)
        self.assertEqual(capture_url_length, sandbox_batch.MAX_URL_LENGTH)
        self.assertEqual(find_limit(queue_source, "MAX_URL_LENGTH"), sandbox_batch.MAX_URL_LENGTH)

    def test_network_names_are_the_pipelines_vpn_preflights(self) -> None:
        source = (
            REPOSITORY_FOLDER / "backend" / "src" / "phishing_radar" / "vpn" / "jobs" / "vpn_preflight.py"
        ).read_text()
        names = tuple(re.findall(r'^[A-Z_]+_CHECK_NAME: Final = "([^"]+)"$', source, flags=re.MULTILINE))

        self.assertEqual(names, sandbox_batch.NETWORK_CHECK_NAMES)

    def test_host_names_include_the_deployment_checks(self) -> None:
        for name in (
            check_deployment.SANDBOX_EXIT_CHECK_NAME,
            check_deployment.SANDBOX_VPN_CHECK_NAME,
            check_deployment.CAPTURE_HARDENING_CHECK_NAME,
        ):
            self.assertIn(name, sandbox_batch.HOST_CHECK_NAMES)


if __name__ == "__main__":
    unittest.main()
