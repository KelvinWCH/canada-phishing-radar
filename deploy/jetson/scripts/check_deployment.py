#!/usr/bin/env python3
"""Host-side deployment checks for Phishing Radar (brief section 8.1, steps 2, 6 and 7).

Runs on the Jetson host with its system Python (3.10, standard library only). The checks that must run
inside the VPN namespace live in the pipeline image (`phishing-radar preflight`); these are the ones
only the host can do:

    forbidden-addresses   print the ip:port targets the in-namespace preflight must find unreachable
    hardening             docker-inspect every phishing-radar container (created or running)
    other-app              other-app's VPN, API and web containers are healthy
    all                   the three checks above plus "the VPN exit isn't the home IP"; writes the
                          results to data/preflight/host.json and exits 1 if any check fails
    smoke                 the site answers on the LAN, its data is fresh, no job has failed, and
                          memory use is within budget

For the screenshot sandbox (sandbox-batch.sh runs these; --checks-file appends the results as JSON lines):

    sandbox-forbidden-addresses   the targets for sandbox-preflight: the list above, the sandbox
                                  bridge's gateway, and our own site on the LAN and on its bridge
    sandbox-exit                  sandbox-vpn's exit (from data/sandbox-preflight/vpn.json) isn't the home IP
    capture-hardening <container> --job-folder <path> --out-folder <path>
                                  sandbox-vpn is isolated, and a running capture container is hardened
                                  (brief 8.1 step 6) and mounts only that capture's job (read-only) and
                                  results folder: never a Docker volume, so never a VPN control folder

The home IP is fetched once from this host, compared in memory and never written anywhere.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

PROJECT_NAME = "phishing-radar"
LAN_ADDRESS = "192.0.2.3"
VPN_IMAGE_NAME = "phishing-radar-vpn"
VPN_CAPABILITIES = {"NET_ADMIN", "NET_RAW"}
TUN_DEVICE_PATH = "/dev/net/tun"
OTHER_APP_CONTAINER_NAMES = ("other-app-vpn-1", "other-app-api-1", "other-app-web-1")
MULLVAD_IP_URL = "https://am.i.mullvad.net/ip"
SITE_URL = f"http://{LAN_ADDRESS}:8088"
SITE_DATA_MAX_AGE_SECONDS = 20 * 60
SMOKE_WAIT_SECONDS = 15 * 60
MEMORY_BUDGET_BYTES = 3 * 1024**3
NON_BLOCKING_JOB_NAMES = frozenset({"upload-public-site"})
REPOSITORY_FOLDER = Path(__file__).resolve().parents[3]
DATA_FOLDER = REPOSITORY_FOLDER / "data"
RELAY_FOLDER = DATA_FOLDER / "vpn"
HOST_REPORT_PATH = DATA_FOLDER / "preflight" / "host.json"
VPN_REPORT_PATH = DATA_FOLDER / "preflight" / "vpn.json"
SANDBOX_VPN_REPORT_PATH = DATA_FOLDER / "sandbox-preflight" / "vpn.json"
VPN_CONTAINER_NAME = f"{PROJECT_NAME}-vpn-1"
SANDBOX_VPN_CONTAINER_NAME = f"{PROJECT_NAME}-sandbox-vpn-1"
SANDBOX_NETWORK_NAME = f"{PROJECT_NAME}_sandbox-egress"
SANDBOX_CONTROL_VOLUME_NAME = f"{PROJECT_NAME}_sandbox-vpn-control"
SANDBOX_RELAY_FILE_NAME = "vancouver.txt"
SANDBOX_GATEWAY = "10.231.51.1"
SITE_PORT = 8088
CAPTURE_IMAGE = "phishing-radar-capture:local"
CAPTURE_SERVICE_NAME = "capture"
CAPTURE_RUNTIME = "runc"
CAPTURE_MAX_MEMORY_BYTES = 1536 * 1024**2
CAPTURE_MAX_PIDS = 512
CAPTURE_TMPFS_PATH = "/tmp"
NAMESPACE_MODE_KEYS = ("PidMode", "IpcMode", "UTSMode", "UsernsMode")
SANDBOX_EXIT_CHECK_NAME = "Sandbox exit differs from the home IP"
SANDBOX_VPN_CHECK_NAME = "sandbox-vpn isolation"
CAPTURE_HARDENING_CHECK_NAME = "Capture container hardening"
FOREIGN_HOST_NAME = "rebinding-check.invalid"

STATIC_FORBIDDEN_ADDRESSES = (
    "192.0.2.1:80",
    "192.0.2.1:443",
    f"{LAN_ADDRESS}:22",
    f"{LAN_ADDRESS}:80",
    f"{LAN_ADDRESS}:8000",
    "198.51.100.1:22",
    "198.51.100.1:80",
    "198.51.100.1:8000",
    "10.231.51.1:22",
    "172.17.0.1:22",
    "172.18.0.1:22",
    "172.19.0.1:22",
    "100.100.100.100:53",
)
PORTS_BY_CONTAINER_NAME = {
    "other-app-vpn-1": (8000,),
    "other-app-web-1": (8080,),
    "other-app-embedder-1": (8100,),
    "orion-postgres": (5432,),
}

CheckResult = tuple[str, bool, str]


def run_docker(*arguments: str) -> str:
    """Run a docker CLI command and return its standard output."""
    completed = subprocess.run(["docker", *arguments], capture_output=True, text=True, check=False)
    if completed.returncode != 0:
        raise RuntimeError(f"docker {arguments[0]} failed: {completed.stderr.strip()[:200]}")
    return completed.stdout


def inspect_containers(names: list[str]) -> list[dict]:
    """Return `docker inspect` records for the named containers."""
    if not names:
        return []
    return json.loads(run_docker("inspect", *names))


def project_container_names() -> list[str]:
    """Every container of the compose project, running or not."""
    output = run_docker(
        "ps",
        "--all",
        "--filter",
        f"label=com.docker.compose.project={PROJECT_NAME}",
        "--format",
        "{{.Names}}",
    )
    return sorted(line for line in output.splitlines() if line)


def container_addresses(name: str) -> list[str]:
    """IPv4 addresses of one container on its Docker networks, or none if it doesn't exist."""
    try:
        records = inspect_containers([name])
    except RuntimeError:
        return []
    networks = records[0].get("NetworkSettings", {}).get("Networks") or {}
    return sorted({network["IPAddress"] for network in networks.values() if network.get("IPAddress")})


def forbidden_addresses() -> list[str]:
    """Targets the in-namespace preflight must fail to connect to."""
    targets = list(STATIC_FORBIDDEN_ADDRESSES)
    for name, ports in PORTS_BY_CONTAINER_NAME.items():
        for address in container_addresses(name):
            targets.extend(f"{address}:{port}" for port in ports)
    return sorted(set(targets))


def sandbox_forbidden_addresses() -> list[str]:
    """Targets sandbox-preflight must fail to connect to: the list above, the sandbox bridge, our own site."""
    targets = forbidden_addresses()
    targets.extend(f"{SANDBOX_GATEWAY}:{port}" for port in (22, 80, 8000))
    targets.append(f"{LAN_ADDRESS}:{SITE_PORT}")
    targets.extend(f"{address}:{SITE_PORT}" for address in container_addresses(VPN_CONTAINER_NAME))
    return sorted(set(targets))


def normalized_capabilities(values: list[str] | None) -> set[str]:
    """Docker may store capabilities with or without the CAP_ prefix."""
    return {value.upper().removeprefix("CAP_") for value in values or []}


def hardening_problems(record: dict) -> list[str]:
    """Everything about one container that breaks the hardening rules (brief section 7)."""
    config = record.get("Config") or {}
    host_config = record.get("HostConfig") or {}
    is_vpn = str(config.get("Image", "")).startswith(VPN_IMAGE_NAME)
    problems: list[str] = []
    user = str(config.get("User") or "")
    if not is_vpn and user.split(":")[0] in {"", "0", "root"}:
        problems.append("runs as root")
    if not host_config.get("ReadonlyRootfs"):
        problems.append("root filesystem is writable")
    if "ALL" not in normalized_capabilities(host_config.get("CapDrop")):
        problems.append("capabilities not all dropped")
    allowed_capabilities = VPN_CAPABILITIES if is_vpn else set()
    extra_capabilities = normalized_capabilities(host_config.get("CapAdd")) - allowed_capabilities
    if extra_capabilities:
        problems.append(f"extra capabilities {sorted(extra_capabilities)}")
    security_options = host_config.get("SecurityOpt") or []
    if not any(option.startswith("no-new-privileges") for option in security_options):
        problems.append("no-new-privileges missing")
    if not host_config.get("Memory"):
        problems.append("no memory limit")
    if not host_config.get("PidsLimit") or int(host_config["PidsLimit"]) <= 0:
        problems.append("no pids limit")
    if host_config.get("Privileged"):
        problems.append("privileged")
    if host_config.get("NetworkMode") == "host":
        problems.append("host network")
    for mount in record.get("Mounts") or []:
        if "docker.sock" in str(mount.get("Source", "")) or "docker.sock" in str(
            mount.get("Destination", "")
        ):
            problems.append("Docker socket mounted")
        problems.extend(data_mount_problems(mount))
    if any(str(variable).startswith("WIREGUARD_") for variable in config.get("Env") or []):
        problems.append("WireGuard settings in the environment")
    devices = [device.get("PathOnHost") for device in host_config.get("Devices") or []]
    allowed_devices = [TUN_DEVICE_PATH] if is_vpn else []
    if any(device not in allowed_devices for device in devices):
        problems.append("unexpected device")
    for bindings in (host_config.get("PortBindings") or {}).values():
        for binding in bindings or []:
            if binding.get("HostIp") != LAN_ADDRESS:
                problems.append(f"port published on {binding.get('HostIp') or 'every address'}")
    log_config = host_config.get("LogConfig") or {}
    if log_config.get("Type") != "json-file" or not (log_config.get("Config") or {}).get("max-size"):
        problems.append("log rotation missing")
    return problems


def data_mount_problems(mount: dict) -> list[str]:
    """A container may mount single data folders, never the whole data folder or a writable relay list."""
    source = Path(str(mount.get("Source", "")))
    if source == DATA_FOLDER:
        return ["the whole data folder is mounted"]
    if (source == RELAY_FOLDER or RELAY_FOLDER in source.parents) and mount.get("RW"):
        return ["the VPN relay list is writable"]
    return []


def check_hardening() -> list[CheckResult]:
    """One result per phishing-radar container."""
    names = project_container_names()
    if not names:
        return [("container hardening", False, "no phishing-radar containers found")]
    results: list[CheckResult] = []
    for record in inspect_containers(names):
        name = str(record.get("Name", "")).lstrip("/")
        problems = hardening_problems(record)
        results.append((f"hardening: {name}", not problems, "; ".join(problems) or "ok"))
    return results


def check_other_app() -> list[CheckResult]:
    """other-app's VPN, API and web containers report healthy."""
    results: list[CheckResult] = []
    for name in OTHER_APP_CONTAINER_NAMES:
        try:
            record = inspect_containers([name])[0]
        except RuntimeError:
            results.append((f"other-app healthy: {name}", False, "container not found"))
            continue
        health = ((record.get("State") or {}).get("Health") or {}).get("Status", "no healthcheck")
        results.append((f"other-app healthy: {name}", health == "healthy", health))
    return results


def check_exit_is_not_home(
    report_path: Path = VPN_REPORT_PATH, name: str = "VPN exit differs from the home IP"
) -> list[CheckResult]:
    """The tunnel's exit IP (from the in-namespace preflight) differs from this host's own public IP."""
    try:
        exit_ip = json.loads(report_path.read_text(encoding="utf-8")).get("exit_ip")
    except (OSError, ValueError, AttributeError):
        return [(name, False, "no in-namespace preflight report yet")]
    if not exit_ip:
        return [(name, False, "the in-namespace preflight found no exit IP")]
    try:
        with urllib.request.urlopen(MULLVAD_IP_URL, timeout=15) as response:  # noqa: S310
            home_ip = response.read(64).decode("ascii", "replace").strip()
    except OSError as error:
        return [(name, False, f"home IP lookup failed: {type(error).__name__}")]
    differs = bool(home_ip) and home_ip != exit_ip
    return [(name, differs, "differs" if differs else "SAME AS HOME IP")]


def environment_by_name(variables: list[str] | None) -> dict[str, str]:
    """A container's NAME=value environment list as a dictionary."""
    return dict(str(variable).partition("=")[::2] for variable in variables or [])


def sandbox_vpn_problems(record: dict) -> list[str]:
    """What keeps sandbox-vpn from being the sandbox's isolated sidecar: its own bridge, nothing inbound."""
    config = record.get("Config") or {}
    host_config = record.get("HostConfig") or {}
    problems = hardening_problems(record)
    if not str(config.get("Image", "")).startswith(VPN_IMAGE_NAME):
        problems.append("not the VPN sidecar image")
    if not (record.get("State") or {}).get("Running"):
        problems.append("not running")
    networks = sorted((record.get("NetworkSettings") or {}).get("Networks") or {})
    if networks != [SANDBOX_NETWORK_NAME]:
        problems.append(f"on networks {networks}, expected only {SANDBOX_NETWORK_NAME}")
    if host_config.get("PortBindings") or host_config.get("PublishAllPorts"):
        problems.append("ports published")
    environment = environment_by_name(config.get("Env"))
    if environment.get("LAN_SUBNET") or environment.get("INPUT_PORTS"):
        problems.append("a LAN route or inbound ports are configured")
    if Path(environment.get("RELAY_FILE", "")).name != SANDBOX_RELAY_FILE_NAME:
        problems.append("not on the Vancouver relay list")
    volumes = sorted(
        str(mount.get("Name")) for mount in record.get("Mounts") or [] if mount.get("Type") == "volume"
    )
    if volumes != [SANDBOX_CONTROL_VOLUME_NAME]:
        problems.append(f"volumes {volumes}, expected only {SANDBOX_CONTROL_VOLUME_NAME}")
    return problems


def capture_container_problems(
    record: dict, sandbox_vpn_record: dict, job_folder: Path, out_folder: Path
) -> list[str]:
    """Everything that breaks the capture container rules: brief 8.1 step 6 plus the sandbox's own limits."""
    config = record.get("Config") or {}
    host_config = record.get("HostConfig") or {}
    problems = hardening_problems(record)
    if config.get("Image") != CAPTURE_IMAGE:
        problems.append(f"not the {CAPTURE_IMAGE} image")
    if (config.get("Labels") or {}).get("com.docker.compose.service") != CAPTURE_SERVICE_NAME:
        problems.append("not started from the compose capture service")
    sandbox_vpn_modes = {
        f"container:{sandbox_vpn_record.get('Id')}",
        f"container:{str(sandbox_vpn_record.get('Name', '')).lstrip('/')}",
    }
    if not sandbox_vpn_record.get("Id") or host_config.get("NetworkMode") not in sandbox_vpn_modes:
        problems.append("not in sandbox-vpn's network namespace")
    if host_config.get("Runtime") != CAPTURE_RUNTIME:
        problems.append(f"runtime {host_config.get('Runtime')}, expected {CAPTURE_RUNTIME}")
    memory_bytes = int(host_config.get("Memory") or 0)
    if not 0 < memory_bytes <= CAPTURE_MAX_MEMORY_BYTES:
        problems.append("memory limit missing or above 1536 MiB")
    if int(host_config.get("MemorySwap") or 0) != memory_bytes:
        problems.append("swap allowed (memory-swap differs from memory)")
    if not 0 < int(host_config.get("PidsLimit") or 0) <= CAPTURE_MAX_PIDS:
        problems.append(f"pids limit missing or above {CAPTURE_MAX_PIDS}")
    for key in NAMESPACE_MODE_KEYS:
        mode = str(host_config.get(key) or "")
        if mode == "host" or mode.startswith("container:"):
            problems.append(f"{key} shares a namespace ({mode.split(':')[0]})")
    if any("unconfined" in str(option) for option in host_config.get("SecurityOpt") or []):
        problems.append("seccomp or AppArmor unconfined")
    if host_config.get("PortBindings") or host_config.get("PublishAllPorts"):
        problems.append("ports published")
    borrowed_keys = ("VolumesFrom", "DeviceRequests", "DeviceCgroupRules")
    if any(host_config.get(key) for key in borrowed_keys):
        problems.append("volumes or devices from elsewhere")
    if not host_config.get("Init"):
        problems.append("no init process to reap the browser")
    core_limits = [limit for limit in host_config.get("Ulimits") or [] if limit.get("Name") == "core"]
    if [(limit.get("Soft"), limit.get("Hard")) for limit in core_limits] != [(0, 0)]:
        problems.append("core dumps allowed")
    problems.extend(capture_mount_problems(record, job_folder, out_folder))
    return problems


def capture_mount_problems(record: dict, job_folder: Path, out_folder: Path) -> list[str]:
    """The capture mounts its own job (read-only) and its own results folder, and nothing else."""
    expected_by_destination = {
        "/job": (os.path.realpath(job_folder), False),
        "/out": (os.path.realpath(out_folder), True),
    }
    problems: list[str] = []
    mounted: set[str] = set()
    for mount in record.get("Mounts") or []:
        destination = str(mount.get("Destination", ""))
        mount_type = mount.get("Type")
        if mount_type == "volume":
            is_control = "vpn-control" in str(mount.get("Name", ""))
            problems.append(
                f"a VPN control volume is mounted at {destination}"
                if is_control
                else f"a Docker volume is mounted at {destination}"
            )
        elif mount_type == "tmpfs" and destination == CAPTURE_TMPFS_PATH:
            continue
        elif mount_type != "bind" or destination not in expected_by_destination:
            problems.append(f"unexpected {mount_type} mount at {destination}")
        else:
            source, should_be_writable = expected_by_destination[destination]
            if os.path.realpath(str(mount.get("Source", ""))) != source:
                problems.append(f"{destination} is not this capture's own folder")
            if bool(mount.get("RW")) != should_be_writable:
                problems.append(f"{destination} is {'read-only' if not mount.get('RW') else 'writable'}")
            mounted.add(destination)
    missing = sorted(set(expected_by_destination) - mounted)
    problems.extend(f"{destination} is not mounted" for destination in missing)
    tmpfs_paths = sorted(((record.get("HostConfig") or {}).get("Tmpfs") or {}))
    if tmpfs_paths not in ([CAPTURE_TMPFS_PATH], []):
        problems.append(f"tmpfs at {tmpfs_paths}, expected only {CAPTURE_TMPFS_PATH}")
    return problems


def check_capture_hardening(container_name: str, job_folder: Path, out_folder: Path) -> list[CheckResult]:
    """sandbox-vpn is isolated, and the named capture container is hardened and mounts only its folders."""
    try:
        sandbox_vpn_record = inspect_containers([SANDBOX_VPN_CONTAINER_NAME])[0]
    except (RuntimeError, IndexError, ValueError):
        return [
            (SANDBOX_VPN_CHECK_NAME, False, "sandbox-vpn not found"),
            (CAPTURE_HARDENING_CHECK_NAME, False, "sandbox-vpn not found"),
        ]
    vpn_problems = sandbox_vpn_problems(sandbox_vpn_record)
    results: list[CheckResult] = [(SANDBOX_VPN_CHECK_NAME, not vpn_problems, "; ".join(vpn_problems) or "ok")]
    try:
        record = inspect_containers([container_name])[0]
    except (RuntimeError, IndexError, ValueError):
        return [*results, (CAPTURE_HARDENING_CHECK_NAME, False, "capture container not found")]
    problems = capture_container_problems(record, sandbox_vpn_record, job_folder, out_folder)
    detail = "; ".join(problems) or "ok: hardened, in sandbox-vpn's namespace, only its own /job and /out"
    return [*results, (CAPTURE_HARDENING_CHECK_NAME, not problems, detail)]


def append_check_lines(path: Path, results: list[CheckResult]) -> None:
    """Add the results to a run's checks file, one JSON object per line."""
    with path.open("a", encoding="utf-8") as file:
        for name, passed, detail in results:
            file.write(json.dumps({"name": name, "passed": passed, "detail": detail}) + "\n")


def fetch_site_text(path: str, host_name: str | None = None) -> tuple[int, str]:
    """GET one path of the site from the host, returning the status code and up to 2 MB of text."""
    headers = {"Host": host_name} if host_name else {}
    request = urllib.request.Request(f"{SITE_URL}{path}", headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310
            return response.status, response.read(2_000_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, ""
    except OSError as error:
        return 0, type(error).__name__


def parse_utc(text: str) -> datetime.datetime:
    """Parse the contract's ISO 8601 UTC timestamps."""
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))


def check_site_data_fresh() -> CheckResult:
    """Wait until manifest.json was generated within the last 20 minutes."""
    name = "site data is fresh"
    deadline = time.monotonic() + SMOKE_WAIT_SECONDS
    detail = "no manifest yet"
    while time.monotonic() < deadline:
        status, text = fetch_site_text("/site-data/manifest.json")
        if status == 200:
            try:
                generated_at = parse_utc(json.loads(text)["generated_at"])
            except (ValueError, KeyError, TypeError):
                detail = "manifest unreadable"
            else:
                age_seconds = (datetime.datetime.now(datetime.timezone.utc) - generated_at).total_seconds()
                detail = f"generated {int(age_seconds)} s ago"
                if age_seconds <= SITE_DATA_MAX_AGE_SECONDS:
                    return (name, True, detail)
        time.sleep(15)
    return (name, False, detail)


def check_jobs() -> CheckResult:
    """No pipeline job's latest run failed, apart from the non-blocking ones, which are only named."""
    status, text = fetch_site_text("/site-data/pipeline-health.json")
    if status != 200:
        return ("no failed jobs", False, f"pipeline-health.json status {status}")
    try:
        jobs = json.loads(text)["jobs"]
    except (ValueError, KeyError, TypeError):
        return ("no failed jobs", False, "pipeline-health.json unreadable")
    return summarize_failed_jobs(jobs)


def summarize_failed_jobs(jobs: list[dict]) -> CheckResult:
    """The "no failed jobs" result for pipeline-health.json's jobs."""
    failed = sorted(job["name"] for job in jobs if job.get("state") == "failed")
    blocking = [name for name in failed if name not in NON_BLOCKING_JOB_NAMES]
    non_blocking = [f"{name} (not blocking)" for name in failed if name in NON_BLOCKING_JOB_NAMES]
    detail = ", ".join(blocking + non_blocking) or f"{len(jobs)} jobs ok or not yet run"
    return ("no failed jobs", not blocking, detail)


def memory_bytes(text: str) -> float:
    """Parse docker stats sizes such as 12.5MiB or 1.2GiB."""
    units = {"B": 1, "KiB": 1024, "MiB": 1024**2, "GiB": 1024**3, "kB": 1000, "MB": 1000**2, "GB": 1000**3}
    for unit in sorted(units, key=len, reverse=True):
        if text.endswith(unit):
            return float(text[: -len(unit)]) * units[unit]
    return 0.0


def check_memory_budget() -> CheckResult:
    """The project's running containers use less than the 3 GB budget."""
    output = run_docker(
        "stats",
        "--no-stream",
        "--format",
        "{{.Name}} {{.MemUsage}}",
        *[name for name in project_container_names() if is_running(name)],
    )
    used_bytes = sum(memory_bytes(line.split()[1]) for line in output.splitlines() if line.strip())
    detail = f"{used_bytes / 1024**2:.0f} MiB used"
    return ("memory within budget", used_bytes < MEMORY_BUDGET_BYTES, detail)


def is_running(name: str) -> bool:
    """Whether a container is running."""
    return run_docker("inspect", "--format", "{{.State.Running}}", name).strip() == "true"


def check_smoke() -> list[CheckResult]:
    """The deploy smoke test (brief P5 step 5), run from the Jetson host."""
    status, text = fetch_site_text("/")
    results: list[CheckResult] = [
        ("site answers on the LAN", status == 200 and "<app-root" in text, f"HTTP {status}")
    ]
    foreign_status, _ = fetch_site_text("/", host_name=FOREIGN_HOST_NAME)
    foreign_detail = "no answer" if foreign_status == 0 else f"HTTP {foreign_status}"
    results.append(("site ignores other host names", foreign_status == 0, foreign_detail))
    results.append(check_site_data_fresh())
    results.append(check_jobs())
    results.append(check_memory_budget())
    return results


def write_host_report(results: list[CheckResult]) -> None:
    """Save the results where the publisher reads them; written atomically."""
    HOST_REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "schema_version": 1,
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat().replace("+00:00", "Z"),
        "exit_ip": None,
        "exit_city": None,
        "exit_country": None,
        "checks": [{"name": name, "passed": passed, "detail": detail} for name, passed, detail in results],
    }
    file_descriptor, temporary_name = tempfile.mkstemp(
        dir=HOST_REPORT_PATH.parent, prefix=".host.", suffix=".tmp"
    )
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as file:
            file.write(json.dumps(report, indent=2) + "\n")
        os.chmod(temporary_name, 0o644)
        os.replace(temporary_name, HOST_REPORT_PATH)
    except BaseException:
        Path(temporary_name).unlink(missing_ok=True)
        raise


def print_results(results: list[CheckResult]) -> bool:
    """Print one line per check and return whether all passed."""
    for name, passed, detail in results:
        print(f"{'PASS' if passed else 'FAIL'}  {name}  ({detail})")
    return all(passed for _, passed, _ in results)


def main() -> int:
    """Run the requested check."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "check",
        choices=[
            "forbidden-addresses",
            "hardening",
            "other-app",
            "all",
            "smoke",
            "sandbox-forbidden-addresses",
            "sandbox-exit",
            "capture-hardening",
        ],
    )
    parser.add_argument("container", nargs="?", help="capture-hardening: the capture container's name")
    parser.add_argument("--job-folder", type=Path, help="capture-hardening: the folder mounted at /job")
    parser.add_argument("--out-folder", type=Path, help="capture-hardening: the folder mounted at /out")
    parser.add_argument("--checks-file", type=Path, help="sandbox checks: also append the results here")
    arguments = parser.parse_args()
    if arguments.check == "forbidden-addresses":
        print(",".join(forbidden_addresses()))
        return 0
    if arguments.check == "sandbox-forbidden-addresses":
        print(",".join(sandbox_forbidden_addresses()))
        return 0
    if arguments.check in {"sandbox-exit", "capture-hardening"}:
        if arguments.check == "sandbox-exit":
            results = check_exit_is_not_home(SANDBOX_VPN_REPORT_PATH, SANDBOX_EXIT_CHECK_NAME)
        elif not (arguments.container and arguments.job_folder and arguments.out_folder):
            parser.error("capture-hardening needs a container name, --job-folder and --out-folder")
        else:
            results = check_capture_hardening(arguments.container, arguments.job_folder, arguments.out_folder)
        if arguments.checks_file:
            append_check_lines(arguments.checks_file, results)
        return 0 if print_results(results) else 1
    if arguments.check == "hardening":
        return 0 if print_results(check_hardening()) else 1
    if arguments.check == "other-app":
        return 0 if print_results(check_other_app()) else 1
    if arguments.check == "smoke":
        return 0 if print_results(check_smoke()) else 1
    results = check_exit_is_not_home() + check_hardening() + check_other_app()
    write_host_report(results)
    return 0 if print_results(results) else 1


if __name__ == "__main__":
    sys.exit(main())
