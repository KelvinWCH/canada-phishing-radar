from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts import check_deployment

SANDBOX_VPN_ID = "5a" * 32
JOB_FOLDER = Path("/srv/radar/data/sandbox-batch/jobs/0123456789abcdef")
OUT_FOLDER = Path("/srv/radar/data/sandbox-results/0123456789abcdef")
LOGGING = {"Type": "json-file", "Config": {"max-size": "10m", "max-file": "3"}}

SANDBOX_VPN_RECORD: dict = {
    "Id": SANDBOX_VPN_ID,
    "Name": "/phishing-radar-sandbox-vpn-1",
    "State": {"Running": True},
    "Config": {
        "Image": "phishing-radar-vpn:local",
        "User": "",
        "Env": ["RELAY_FILE=/etc/radar-vpn/relays/vancouver.txt", "CONTROL_FOLDER=/control"],
        "Labels": {"com.docker.compose.service": "sandbox-vpn"},
    },
    "HostConfig": {
        "ReadonlyRootfs": True,
        "CapDrop": ["ALL"],
        "CapAdd": ["CAP_NET_ADMIN", "CAP_NET_RAW"],
        "SecurityOpt": ["no-new-privileges:true"],
        "Memory": 128 * 1024**2,
        "PidsLimit": 64,
        "Devices": [{"PathOnHost": "/dev/net/tun", "PathInContainer": "/dev/net/tun"}],
        "PortBindings": {},
        "LogConfig": LOGGING,
    },
    "NetworkSettings": {"Networks": {"phishing-radar_sandbox-egress": {"IPAddress": "10.231.51.2"}}},
    "Mounts": [
        {
            "Type": "bind",
            "Source": "/srv/radar/data/vpn/relays",
            "Destination": "/etc/radar-vpn/relays",
            "RW": False,
        },
        {
            "Type": "volume",
            "Name": "phishing-radar_sandbox-vpn-control",
            "Source": "/var/lib/docker/volumes/phishing-radar_sandbox-vpn-control/_data",
            "Destination": "/control",
            "RW": True,
        },
    ],
}

CAPTURE_RECORD: dict = {
    "Id": "c0" * 32,
    "Name": "/phishing-radar-capture-0123456789abcdef",
    "State": {"Running": True},
    "Config": {
        "Image": "phishing-radar-capture:local",
        "User": "pwuser",
        "Env": ["PATH=/opt/capture-venv/bin:/usr/bin"],
        "Labels": {"com.docker.compose.service": "capture", "com.docker.compose.oneoff": "True"},
    },
    "HostConfig": {
        "NetworkMode": f"container:{SANDBOX_VPN_ID}",
        "Runtime": "runc",
        "ReadonlyRootfs": True,
        "CapDrop": ["ALL"],
        "CapAdd": None,
        "SecurityOpt": ["no-new-privileges:true"],
        "Memory": 1536 * 1024**2,
        "MemorySwap": 1536 * 1024**2,
        "PidsLimit": 512,
        "PidMode": "",
        "IpcMode": "private",
        "UTSMode": "",
        "UsernsMode": "",
        "Init": True,
        "Ulimits": [{"Name": "core", "Soft": 0, "Hard": 0}],
        "Tmpfs": {"/tmp": "rw,nosuid,nodev,noexec,size=512m"},
        "PortBindings": {},
        "Devices": [],
        "LogConfig": LOGGING,
    },
    "Mounts": [
        {"Type": "bind", "Source": str(JOB_FOLDER), "Destination": "/job", "Mode": "ro", "RW": False},
        {"Type": "bind", "Source": str(OUT_FOLDER), "Destination": "/out", "Mode": "rw", "RW": True},
    ],
}


def capture_problems(record: dict) -> list[str]:
    return check_deployment.capture_container_problems(record, SANDBOX_VPN_RECORD, JOB_FOLDER, OUT_FOLDER)


def changed(record: dict, section: str, **values: object) -> dict:
    """A copy of the record with some fields of one section replaced."""
    copied = copy.deepcopy(record)
    copied[section].update(values)
    return copied


class CaptureContainerTests(unittest.TestCase):
    def test_a_capture_started_from_the_compose_service_passes(self) -> None:
        self.assertEqual(capture_problems(CAPTURE_RECORD), [])

    def test_a_vpn_control_volume_fails_wherever_it_is_mounted(self) -> None:
        record = copy.deepcopy(CAPTURE_RECORD)
        record["Mounts"].append(
            {
                "Type": "volume",
                "Name": "phishing-radar_sandbox-vpn-control",
                "Source": "/var/lib/docker/volumes/phishing-radar_sandbox-vpn-control/_data",
                "Destination": "/tmp/control",
                "RW": True,
            }
        )

        self.assertIn("a VPN control volume is mounted at /tmp/control", capture_problems(record))

    def test_mounts_must_be_exactly_this_captures_own_folders(self) -> None:
        cases = {
            "another capture's results": (1, {"Source": "/srv/radar/data/sandbox-results/fedcba9876543210"}),
            "writable job": (0, {"RW": True, "Mode": "rw"}),
            "read-only results": (1, {"RW": False, "Mode": "ro"}),
        }
        expected = {
            "another capture's results": "/out is not this capture's own folder",
            "writable job": "/job is writable",
            "read-only results": "/out is read-only",
        }
        for reason, (index, values) in cases.items():
            with self.subTest(reason):
                record = copy.deepcopy(CAPTURE_RECORD)
                record["Mounts"][index].update(values)
                self.assertIn(expected[reason], capture_problems(record))

    def test_an_extra_bind_mount_or_a_missing_folder_fails(self) -> None:
        record = copy.deepcopy(CAPTURE_RECORD)
        record["Mounts"][1] = {
            "Type": "bind",
            "Source": "/run/docker.sock",
            "Destination": "/run/docker.sock",
        }

        problems = capture_problems(record)

        self.assertIn("unexpected bind mount at /run/docker.sock", problems)
        self.assertIn("/out is not mounted", problems)
        self.assertIn("Docker socket mounted", problems)

    def test_each_hardening_rule_is_checked(self) -> None:
        cases = {
            "not in sandbox-vpn's network namespace": {"NetworkMode": "container:" + "ab" * 32},
            "memory limit missing or above 1536 MiB": {
                "Memory": 2048 * 1024**2,
                "MemorySwap": 2048 * 1024**2,
            },
            "swap allowed (memory-swap differs from memory)": {"MemorySwap": -1},
            "pids limit missing or above 512": {"PidsLimit": 4096},
            "PidMode shares a namespace (container)": {"PidMode": f"container:{SANDBOX_VPN_ID}"},
            "IpcMode shares a namespace (host)": {"IpcMode": "host"},
            "seccomp or AppArmor unconfined": {
                "SecurityOpt": ["no-new-privileges:true", "seccomp=unconfined"]
            },
            "no init process to reap the browser": {"Init": False},
            "core dumps allowed": {"Ulimits": []},
            "runtime nvidia, expected runc": {"Runtime": "nvidia"},
            "tmpfs at ['/tmp', '/var'], expected only /tmp": {"Tmpfs": {"/tmp": "", "/var": ""}},
            "volumes or devices from elsewhere": {"DeviceRequests": [{"Count": -1}]},
            "privileged": {"Privileged": True},
            "root filesystem is writable": {"ReadonlyRootfs": False},
        }
        for expected, values in cases.items():
            with self.subTest(expected):
                self.assertIn(expected, capture_problems(changed(CAPTURE_RECORD, "HostConfig", **values)))

    def test_the_image_and_the_service_are_checked(self) -> None:
        problems = capture_problems(
            changed(CAPTURE_RECORD, "Config", Image="phishing-radar-pipeline:local", Labels={}, User="0")
        )

        self.assertIn("not the phishing-radar-capture:local image", problems)
        self.assertIn("not started from the compose capture service", problems)
        self.assertIn("runs as root", problems)


class SandboxVpnTests(unittest.TestCase):
    def test_the_compose_sandbox_vpn_passes(self) -> None:
        self.assertEqual(check_deployment.sandbox_vpn_problems(SANDBOX_VPN_RECORD), [])

    def test_anything_that_opens_the_sandbox_vpn_fails(self) -> None:
        published = changed(
            SANDBOX_VPN_RECORD,
            "HostConfig",
            PortBindings={"8088/tcp": [{"HostIp": "192.0.2.3", "HostPort": "8088"}]},
        )
        on_the_lan = changed(
            SANDBOX_VPN_RECORD,
            "Config",
            Env=["RELAY_FILE=/etc/radar-vpn/relays/vancouver.txt", "LAN_SUBNET=192.0.2.0/24"],
        )
        montreal = changed(
            SANDBOX_VPN_RECORD, "Config", Env=["RELAY_FILE=/etc/radar-vpn/relays/montreal.txt"]
        )
        main_network = changed(
            SANDBOX_VPN_RECORD, "NetworkSettings", Networks={"phishing-radar_radar-egress": {}}
        )
        main_control = copy.deepcopy(SANDBOX_VPN_RECORD)
        main_control["Mounts"][1]["Name"] = "phishing-radar_vpn-control"
        cases = {
            "ports published": published,
            "a LAN route or inbound ports are configured": on_the_lan,
            "not on the Vancouver relay list": montreal,
            "expected only phishing-radar_sandbox-egress": main_network,
            "expected only phishing-radar_sandbox-vpn-control": main_control,
        }
        for expected, record in cases.items():
            with self.subTest(expected):
                problems = check_deployment.sandbox_vpn_problems(record)
                self.assertTrue(any(expected in problem for problem in problems), problems)


class SandboxCommandTests(unittest.TestCase):
    def test_capture_hardening_reports_both_checks_and_appends_them_to_the_checks_file(self) -> None:
        records = {
            "phishing-radar-sandbox-vpn-1": SANDBOX_VPN_RECORD,
            "phishing-radar-capture-x": CAPTURE_RECORD,
        }
        with (
            tempfile.TemporaryDirectory() as temporary,
            mock.patch.object(
                check_deployment, "inspect_containers", side_effect=lambda names: [records[names[0]]]
            ),
        ):
            results = check_deployment.check_capture_hardening(
                "phishing-radar-capture-x", JOB_FOLDER, OUT_FOLDER
            )
            checks_file = Path(temporary) / "checks.jsonl"
            check_deployment.append_check_lines(checks_file, results)
            lines = [json.loads(line) for line in checks_file.read_text().splitlines()]

        self.assertEqual(
            [(line["name"], line["passed"]) for line in lines],
            [("sandbox-vpn isolation", True), ("Capture container hardening", True)],
        )

    def test_a_missing_capture_container_fails(self) -> None:
        def inspect(names: list[str]) -> list[dict]:
            if names[0] == "phishing-radar-sandbox-vpn-1":
                return [SANDBOX_VPN_RECORD]
            raise RuntimeError("docker inspect failed")

        with mock.patch.object(check_deployment, "inspect_containers", side_effect=inspect):
            results = check_deployment.check_capture_hardening("gone", JOB_FOLDER, OUT_FOLDER)

        self.assertEqual(results[1], ("Capture container hardening", False, "capture container not found"))

    def test_sandbox_forbidden_addresses_add_the_sandbox_gateway_and_our_own_site(self) -> None:
        def addresses(name: str) -> list[str]:
            return ["198.51.100.2"] if name == "phishing-radar-vpn-1" else []

        with mock.patch.object(check_deployment, "container_addresses", side_effect=addresses):
            targets = check_deployment.sandbox_forbidden_addresses()

        for target in (
            "10.231.51.1:22",
            "10.231.51.1:80",
            "192.0.2.3:8088",
            "198.51.100.2:8088",
            "192.0.2.1:80",
        ):
            self.assertIn(target, targets)

    def test_the_sandbox_exit_check_reads_the_sandbox_report(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "vpn.json"
            report.write_text(json.dumps({"exit_ip": "198.51.100.7"}))
            response = mock.MagicMock()
            response.__enter__.return_value.read.return_value = b"203.0.113.9\n"
            with mock.patch.object(check_deployment.urllib.request, "urlopen", return_value=response):
                results = check_deployment.check_exit_is_not_home(
                    report, check_deployment.SANDBOX_EXIT_CHECK_NAME
                )

        self.assertEqual(results, [("Sandbox exit differs from the home IP", True, "differs")])



class FailedJobTests(unittest.TestCase):
    def test_a_failed_pipeline_job_fails_the_check(self) -> None:
        jobs = [{"name": "collect-feeds", "state": "failed"}, {"name": "publish", "state": "ok"}]

        self.assertEqual(
            check_deployment.summarize_failed_jobs(jobs), ("no failed jobs", False, "collect-feeds")
        )

    def test_a_failed_public_upload_is_named_but_never_fails_a_deploy(self) -> None:
        jobs = [{"name": "upload-public-site", "state": "failed"}, {"name": "publish", "state": "ok"}]

        self.assertEqual(
            check_deployment.summarize_failed_jobs(jobs),
            ("no failed jobs", True, "upload-public-site (not blocking)"),
        )

    def test_both_kinds_of_failure_are_named_and_the_check_fails(self) -> None:
        jobs = [{"name": "upload-public-site", "state": "failed"}, {"name": "publish", "state": "failed"}]

        self.assertEqual(
            check_deployment.summarize_failed_jobs(jobs),
            ("no failed jobs", False, "publish, upload-public-site (not blocking)"),
        )

    def test_no_failures_counts_the_jobs(self) -> None:
        jobs = [{"name": "publish", "state": "ok"}, {"name": "upload-public-site", "state": "never"}]

        self.assertEqual(
            check_deployment.summarize_failed_jobs(jobs), ("no failed jobs", True, "2 jobs ok or not yet run")
        )


if __name__ == "__main__":
    unittest.main()
