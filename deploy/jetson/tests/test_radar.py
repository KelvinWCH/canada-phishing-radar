from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

DEPLOY_FOLDER = Path(__file__).resolve().parents[1]
RADAR_SCRIPT = DEPLOY_FOLDER / "radar.sh"
STUB_SCRIPT = """#!/bin/bash
printf '%s %s\\n' "$(basename "$0")" "$*" >>"$STUB_LOG"
pattern_variable="STUB_FAIL_$(basename "$0" | tr -d 0-9)"
pattern="${!pattern_variable:-}"
if [[ -n "$pattern" && "$*" == *$pattern* ]]; then exit 1; fi
exit 0
"""


class PreflightTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        root = Path(self.temporary.name)
        self.stub_folder = root / "bin"
        self.stub_folder.mkdir()
        for name in ("docker", "python3", "systemctl"):
            stub = self.stub_folder / name
            stub.write_text(STUB_SCRIPT)
            stub.chmod(0o755)
        self.log = root / "calls.log"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_preflight(self, **failures: str) -> tuple[int, list[str]]:
        environment = {
            "PATH": f"{self.stub_folder}:/usr/bin:/bin",
            "HOME": self.temporary.name,
            "STUB_LOG": str(self.log),
            "PHISHING_RADAR_APP_FOLDER": str(Path(self.temporary.name) / "app"),
            **{f"STUB_FAIL_{name}": pattern for name, pattern in failures.items()},
        }
        completed = subprocess.run(
            ["bash", str(RADAR_SCRIPT), "preflight"],
            env=environment,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        calls = self.log.read_text().splitlines() if self.log.exists() else []
        return completed.returncode, calls

    def assert_everything_stopped(self, calls: list[str]) -> None:
        self.assertIn("systemctl --user disable --now phishing-radar-sandbox.timer", calls)
        self.assertIn("docker compose --profile sandbox --profile public stop", calls)

    def test_a_failed_vpn_preflight_stops_everything(self) -> None:
        exit_code, calls = self.run_preflight(docker="--exit-code-from preflight")

        self.assertEqual(exit_code, 1)
        self.assert_everything_stopped(calls)
        self.assertFalse(any(call.endswith("check_deployment.py all") for call in calls))

    def test_failed_host_checks_stop_everything(self) -> None:
        exit_code, calls = self.run_preflight(python="check_deployment.py all")

        self.assertEqual(exit_code, 1)
        self.assert_everything_stopped(calls)

    def test_a_passing_preflight_stops_nothing(self) -> None:
        exit_code, calls = self.run_preflight()

        self.assertEqual(exit_code, 0)
        self.assertNotIn("docker compose --profile sandbox --profile public stop", calls)
        self.assertFalse(any(call.startswith("systemctl") for call in calls))


if __name__ == "__main__":
    unittest.main()
