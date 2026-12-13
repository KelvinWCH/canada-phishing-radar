from __future__ import annotations

import os
import re
import signal
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

DEPLOY_FOLDER = Path(__file__).resolve().parents[1]
REPOSITORY_FOLDER = DEPLOY_FOLDER.parents[1]
DEPLOY_LOCK_SCRIPT = DEPLOY_FOLDER / "scripts" / "deploy_lock.sh"
DOCKERFILES = (
    DEPLOY_FOLDER / "docker" / "vpn" / "Dockerfile",
    DEPLOY_FOLDER / "docker" / "pipeline.Dockerfile",
    DEPLOY_FOLDER / "docker" / "site.Dockerfile",
    REPOSITORY_FOLDER / "sandbox" / "capture.Dockerfile",
)
OUR_IMAGE_LABEL = "io.phishing-radar.image"


def run_bash(script: str, lock_file: Path, timeout_seconds: float = 20) -> subprocess.CompletedProcess[str]:
    """Runs a bash script with the lock functions loaded and LOCK set to the lock file."""
    return subprocess.run(
        ["bash", "-c", f'set -euo pipefail; source "$DEPLOY_LOCK_SCRIPT"; {script}'],
        env={"PATH": "/usr/bin:/bin", "LOCK": str(lock_file), "DEPLOY_LOCK_SCRIPT": str(DEPLOY_LOCK_SCRIPT)},
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )


class DeployLockTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = tempfile.TemporaryDirectory()
        self.lock_file = Path(self.folder.name) / "locks" / ".phishing-radar-deploy.lock"

    def tearDown(self) -> None:
        self.folder.cleanup()

    def hold_lock(self) -> subprocess.Popen[bytes]:
        self.lock_file.parent.mkdir(parents=True, exist_ok=True)
        holder = subprocess.Popen(["flock", str(self.lock_file), "sleep", "30"], start_new_session=True)
        self.addCleanup(self.end, holder)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            probe = subprocess.run(["flock", "-n", str(self.lock_file), "true"], check=False)
            if probe.returncode != 0:
                return holder
            time.sleep(0.05)
        self.fail("the holder never took the lock")

    @staticmethod
    def end(holder: subprocess.Popen[bytes]) -> None:
        try:
            os.killpg(holder.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        holder.wait()

    def test_a_free_lock_is_taken_and_its_folder_created(self) -> None:
        result = run_bash('acquire_deploy_lock "$LOCK" 1 && echo "fd=$PHISHING_RADAR_DEPLOY_LOCK_FD"', self.lock_file)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r"fd=\d+")
        self.assertTrue(self.lock_file.exists())

    def test_a_second_deploy_waits_then_fails_with_a_clear_message(self) -> None:
        self.hold_lock()
        started = time.monotonic()

        result = run_bash('acquire_deploy_lock "$LOCK" 1', self.lock_file)

        self.assertEqual(result.returncode, 1)
        self.assertGreaterEqual(time.monotonic() - started, 0.9)
        self.assertIn("another deploy still holds", result.stderr)

    def test_a_deploy_goes_ahead_once_the_one_before_it_ends(self) -> None:
        holder = self.hold_lock()
        threading.Timer(0.5, self.end, args=(holder,)).start()

        result = run_bash('acquire_deploy_lock "$LOCK" 10 && echo took', self.lock_file)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("took", result.stdout)

    def test_a_reexecuted_deploy_reuses_the_lock_it_inherited(self) -> None:
        script = (
            'acquire_deploy_lock "$LOCK" 1 && '
            'exec bash -c \'set -euo pipefail; source "$DEPLOY_LOCK_SCRIPT"; acquire_deploy_lock "$LOCK" 1 && echo reused\''
        )

        result = run_bash(script, self.lock_file)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reused", result.stdout)

    def test_a_deploy_started_by_a_rollback_reuses_the_rollbacks_lock(self) -> None:
        script = (
            'acquire_deploy_lock "$LOCK" 1 && '
            'bash -c \'set -euo pipefail; source "$DEPLOY_LOCK_SCRIPT"; acquire_deploy_lock "$LOCK" 1 && echo reused\''
        )

        result = run_bash(script, self.lock_file)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("reused", result.stdout)

    def test_an_inherited_number_that_is_not_the_lock_is_not_trusted(self) -> None:
        self.hold_lock()

        result = run_bash('PHISHING_RADAR_DEPLOY_LOCK_FD=1 acquire_deploy_lock "$LOCK" 1', self.lock_file)

        self.assertEqual(result.returncode, 1)

    def test_the_lock_file_sits_beside_the_app_folder_unless_set(self) -> None:
        beside = run_bash("deploy_lock_file /home/someone/apps/phishing-radar", self.lock_file)
        chosen = run_bash("PHISHING_RADAR_DEPLOY_LOCK=/run/x.lock deploy_lock_file /anywhere/app", self.lock_file)

        self.assertEqual(beside.stdout.strip(), "/home/someone/apps/.phishing-radar-deploy.lock")
        self.assertEqual(chosen.stdout.strip(), "/run/x.lock")


class ImageTidyingTests(unittest.TestCase):
    def test_deploy_and_radar_take_the_lock_before_changing_anything(self) -> None:
        deploy = (DEPLOY_FOLDER / "deploy.sh").read_text(encoding="utf-8")
        radar = (DEPLOY_FOLDER / "radar.sh").read_text(encoding="utf-8")

        self.assertLess(deploy.index("acquire_deploy_lock"), deploy.index('step "Fetch'))
        rollback = radar[radar.index("  rollback)") :]
        self.assertLess(rollback.index("acquire_deploy_lock"), rollback.index("checkout --force"))

    def test_a_deploy_hashes_itself_before_waiting_for_the_lock(self) -> None:
        deploy = (DEPLOY_FOLDER / "deploy.sh").read_text(encoding="utf-8")

        self.assertLess(deploy.index('running_script_sha256="$(sha256sum'), deploy.index("acquire_deploy_lock"))

    def test_tidy_takes_the_lock_before_pruning(self) -> None:
        radar = (DEPLOY_FOLDER / "radar.sh").read_text(encoding="utf-8")
        tidy = radar[radar.index("  tidy)") :]

        self.assertLess(tidy.index("acquire_deploy_lock"), tidy.index("docker image prune"))

    def test_the_fetch_runs_git_gc_in_the_foreground(self) -> None:
        deploy = (DEPLOY_FOLDER / "deploy.sh").read_text(encoding="utf-8")
        fetch_lines = [line for line in deploy.splitlines() if " fetch origin " in line]

        self.assertTrue(fetch_lines)
        for line in fetch_lines:
            self.assertIn("gc.autoDetach=false", line)

    def test_every_build_stage_is_tagged_so_tidying_keeps_its_cache(self) -> None:
        deploy = (DEPLOY_FOLDER / "deploy.sh").read_text(encoding="utf-8").replace("\\\n", " ")
        for dockerfile in DOCKERFILES:
            if not re.search(r"^FROM\s.*\sAS build$", dockerfile.read_text(encoding="utf-8"), flags=re.MULTILINE):
                continue
            with self.subTest(dockerfile=dockerfile.name):
                calls = [line for line in deploy.splitlines() if "build_image " in line and dockerfile.name in line]
                self.assertTrue(calls)
                for call in calls:
                    self.assertRegex(call, r"\sphishing-radar-[a-z]+-build:local\s*$")

    def test_every_prune_is_limited_to_our_dangling_images(self) -> None:
        for script in sorted(DEPLOY_FOLDER.rglob("*.sh")):
            text = script.read_text(encoding="utf-8")
            with self.subTest(script=script.name):
                for forbidden in ("system prune", "builder prune", "volume prune", "network prune", "container prune"):
                    self.assertNotIn(forbidden, text)
                for line in re.findall(r"^.*docker image prune.*$", text, flags=re.MULTILINE):
                    self.assertIn("label=", line)
                    self.assertNotRegex(line, r"\s(-a|--all)\b")

    def test_every_built_stage_carries_our_label(self) -> None:
        for dockerfile in DOCKERFILES:
            text = dockerfile.read_text(encoding="utf-8")
            stages = re.split(r"^FROM\s", text, flags=re.MULTILINE)[1:]
            with self.subTest(dockerfile=dockerfile.name):
                self.assertTrue(stages)
                for stage in stages:
                    instructions = [
                        line for line in stage.splitlines()[1:] if line.strip() and not line.lstrip().startswith("#")
                    ]
                    if instructions:
                        self.assertIn(f"LABEL {OUR_IMAGE_LABEL}=", stage)


if __name__ == "__main__":
    unittest.main()
