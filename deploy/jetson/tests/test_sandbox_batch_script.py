from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

DEPLOY_FOLDER = Path(__file__).resolve().parents[1]
BATCH_SCRIPT = DEPLOY_FOLDER / "scripts" / "sandbox-batch.sh"
FIRST_CAPTURE_ID = "0123456789abcdef"
SECOND_CAPTURE_ID = "fedcba9876543210"
PREFLIGHT_STARTED_AT = "2026-12-11T04:00:00.123Z"
DOCKER_STUB = r"""#!/bin/bash
printf '%s\n' "$*" >>"$STUB_LOG"
case "$1" in
  inspect)
    count=$(( $(cat "$STUB_LOG.inspect" 2>/dev/null || echo 0) + 1 ))
    echo "$count" >"$STUB_LOG.inspect"
    if (( count >= ${STUB_RESTART_AT_INSPECT:-1000} )); then
      echo "true healthy 2026-12-11T05:30:00.456Z"
    else
      echo "true healthy $PREFLIGHT_STARTED_AT"
    fi
    ;;
  compose)
    for argument in "$@"; do
      if [[ "$argument" == *:/out:rw ]]; then out_folder="${argument%:/out:rw}"; fi
    done
    printf '{"status": "ok"}' >"$out_folder/result.json"
    if [[ -n "${STUB_EXTRA_FOLDER:-}" ]]; then
      mkdir "$out_folder/$STUB_EXTRA_FOLDER"
      sleep 3
    fi
    ;;
esac
exit 0
"""
DRIVER = """
set -euo pipefail
source "$BATCH_SCRIPT"
DATA_FOLDER="$TEST_DATA_FOLDER"
BATCH_FOLDER="$DATA_FOLDER/sandbox-batch"
STAGED_JOBS_FOLDER="$BATCH_FOLDER/jobs"
RESULTS_FOLDER="$DATA_FOLDER/sandbox-results"
LOG_FOLDER="$BATCH_FOLDER/logs"
mkdir -p "$LOG_FOLDER"
run_folder="$(mktemp -d "$BATCH_FOLDER/run.XXXXXX")"
sandbox_vpn_started_at="$PREFLIGHT_STARTED_AT"
status=0
run_captures || status=$?
echo "run_captures exited with $status"
"""


def job_text(capture_id: str, queued_at: str) -> str:
    """A job as the pipeline queues it, for a fictional .test name."""
    return json.dumps(
        {
            "schema_version": 1,
            "capture_id": capture_id,
            "candidate_id": "a1b2c3d4e5f6",
            "url": "https://examplebank-login.test/",
            "queued_at": queued_at,
        }
    )


class CaptureLoopTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        stub_folder = root / "bin"
        stub_folder.mkdir()
        docker = stub_folder / "docker"
        docker.write_text(DOCKER_STUB)
        docker.chmod(0o755)
        self.data_folder = root / "data"
        self.queue_folder = self.data_folder / "sandbox-queue"
        self.queue_folder.mkdir(parents=True)
        self.results_folder = self.data_folder / "sandbox-results"
        self.log = root / "docker.log"
        self.environment = {
            "PATH": f"{stub_folder}:/usr/bin:/bin",
            "HOME": str(root),
            "STUB_LOG": str(self.log),
            "BATCH_SCRIPT": str(BATCH_SCRIPT),
            "TEST_DATA_FOLDER": str(self.data_folder),
            "PREFLIGHT_STARTED_AT": PREFLIGHT_STARTED_AT,
        }
        for capture_id, queued_at in (
            (FIRST_CAPTURE_ID, "2026-12-11T03:00:00Z"),
            (SECOND_CAPTURE_ID, "2026-12-11T03:30:00Z"),
        ):
            (self.queue_folder / f"{capture_id}.json").write_text(job_text(capture_id, queued_at))

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_captures(self, **stub_settings: str) -> str:
        completed = subprocess.run(
            ["bash", "-c", DRIVER],
            env={**self.environment, **stub_settings},
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return completed.stdout

    def failed_checks(self) -> dict[str, str]:
        report = json.loads((self.data_folder / "preflight" / "sandbox.json").read_text())
        return {check["name"]: check["detail"] for check in report["checks"] if not check["passed"]}

    def capture_runs(self) -> list[str]:
        return [line for line in self.log.read_text().splitlines() if line.startswith("compose run")]

    def test_every_queued_capture_runs_while_sandbox_vpn_stays_the_same(self) -> None:
        output = self.run_captures()

        self.assertIn("run_captures exited with 0", output)
        self.assertEqual(len(self.capture_runs()), 2)
        self.assertEqual(list(self.queue_folder.iterdir()), [])

    def test_the_batch_stops_before_a_capture_once_sandbox_vpn_has_restarted(self) -> None:
        output = self.run_captures(STUB_RESTART_AT_INSPECT="2")

        self.assertIn("run_captures exited with 1", output)
        self.assertEqual(len(self.capture_runs()), 1)
        self.assertTrue((self.results_folder / FIRST_CAPTURE_ID / "result.json").exists())
        self.assertTrue((self.queue_folder / f"{SECOND_CAPTURE_ID}.json").exists())
        self.assertFalse((self.results_folder / SECOND_CAPTURE_ID).exists())
        self.assertIn("sandbox-vpn", self.failed_checks()["Captures ran normally"])

    def test_a_capture_writing_more_than_a_capture_writes_is_removed_and_stops_the_batch(self) -> None:
        output = self.run_captures(STUB_EXTRA_FOLDER="cache")

        self.assertIn("its results folder holds more than a capture writes", output)
        self.assertIn("run_captures exited with 1", output)
        self.assertFalse((self.results_folder / FIRST_CAPTURE_ID).exists())
        self.assertFalse((self.queue_folder / f"{FIRST_CAPTURE_ID}.json").exists())
        self.assertTrue((self.queue_folder / f"{SECOND_CAPTURE_ID}.json").exists())
        self.assertIn("Captures ran normally", self.failed_checks())


if __name__ == "__main__":
    unittest.main()
