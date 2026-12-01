import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from preflight.preflight_check import PreflightCheck, PreflightCheckName

PROCESS_STATUS_FILE: Final = Path("/proc/self/status")
CGROUP_FOLDER: Final = Path("/sys/fs/cgroup")
MAX_MEMORY_BYTES: Final = 1536 * 1024 * 1024
MAX_PROCESS_COUNT: Final = 512
CAPABILITY_FIELDS: Final = ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb")
SECCOMP_FILTER_MODE: Final = "2"
_HEX_RADIX: Final = 16


@dataclass(frozen=True, slots=True, kw_only=True)
class ContainerFacts:
    """What the kernel says about this process and its cgroup."""

    user_id: int
    group_id: int
    status_by_field: Mapping[str, str]
    memory_max: str | None
    memory_swap_max: str | None
    pids_max: str | None


class ContainerCheck:
    """Reads /proc/self/status and the cgroup files, and judges them."""

    def __init__(
        self, *, status_file: Path = PROCESS_STATUS_FILE, cgroup_folder: Path = CGROUP_FOLDER
    ) -> None:
        self._status_file = status_file
        self._cgroup_folder = cgroup_folder

    def read_facts(self) -> ContainerFacts:
        return ContainerFacts(
            user_id=os.getuid(),
            group_id=os.getgid(),
            status_by_field=parse_process_status(_read_text(self._status_file) or ""),
            memory_max=_read_text(self._cgroup_folder / "memory.max"),
            memory_swap_max=_read_text(self._cgroup_folder / "memory.swap.max"),
            pids_max=_read_text(self._cgroup_folder / "pids.max"),
        )


def judge_container(facts: ContainerFacts) -> tuple[PreflightCheck, ...]:
    """Six checks: non-root, no capabilities, no_new_privs, seccomp filter, memory limit, process limit."""
    return (
        _judge_user(facts),
        _judge_capabilities(facts.status_by_field),
        _judge_status_field(
            PreflightCheckName.NO_NEW_PRIVILEGES,
            facts.status_by_field,
            "NoNewPrivs",
            "1",
            "no_new_privs is set",
        ),
        _judge_status_field(
            PreflightCheckName.SECCOMP_FILTER_ACTIVE,
            facts.status_by_field,
            "Seccomp",
            SECCOMP_FILTER_MODE,
            "a seccomp filter is active",
        ),
        _judge_memory(facts),
        _judge_process_count(facts.pids_max),
    )


def parse_process_status(text: str) -> dict[str, str]:
    """The ``Name: value`` lines of /proc/<pid>/status as a dictionary."""
    status_by_field: dict[str, str] = {}
    for line in text.splitlines():
        field, separator, value = line.partition(":")
        if separator:
            status_by_field[field.strip()] = value.strip()
    return status_by_field


def _judge_user(facts: ContainerFacts) -> PreflightCheck:
    name = PreflightCheckName.RUNS_AS_NON_ROOT
    if facts.user_id == 0 or facts.group_id == 0:
        return PreflightCheck.failing(name, f"running as uid {facts.user_id}, gid {facts.group_id}")
    return PreflightCheck.passing(name, f"running as uid {facts.user_id}, gid {facts.group_id}")


def _judge_capabilities(status_by_field: Mapping[str, str]) -> PreflightCheck:
    problems: list[str] = []
    for field in CAPABILITY_FIELDS:
        value = status_by_field.get(field)
        if value is None or not _is_hex(value):
            problems.append(f"{field} unknown")
        elif int(value, _HEX_RADIX) != 0:
            problems.append(f"{field} is {value}")
    return PreflightCheck.from_problems(
        PreflightCheckName.CAPABILITIES_DROPPED, problems, "no capabilities, not even in the bounding set"
    )


def _judge_status_field(
    name: PreflightCheckName,
    status_by_field: Mapping[str, str],
    field: str,
    expected: str,
    passing_detail: str,
) -> PreflightCheck:
    value = status_by_field.get(field)
    if value == expected:
        return PreflightCheck.passing(name, passing_detail)
    return PreflightCheck.failing(name, f"{field} is {value or 'unknown'}, expected {expected}")


def _judge_memory(facts: ContainerFacts) -> PreflightCheck:
    problems: list[str] = []
    if facts.memory_max is None or not facts.memory_max.isdecimal():
        problems.append(f"no memory limit (memory.max {facts.memory_max or 'missing'})")
    elif int(facts.memory_max) > MAX_MEMORY_BYTES:
        problems.append(f"memory limit {int(facts.memory_max) // (1024 * 1024)} MiB is above 1536 MiB")
    if facts.memory_swap_max != "0":
        problems.append(f"swap allowed (memory.swap.max {facts.memory_swap_max or 'missing'})")
    limit = facts.memory_max if facts.memory_max and facts.memory_max.isdecimal() else "0"
    return PreflightCheck.from_problems(
        PreflightCheckName.MEMORY_LIMITED,
        problems,
        f"memory limit {int(limit) // (1024 * 1024)} MiB, no swap",
    )


def _judge_process_count(pids_max: str | None) -> PreflightCheck:
    name = PreflightCheckName.PROCESS_COUNT_LIMITED
    if pids_max is None or not pids_max.isdecimal():
        return PreflightCheck.failing(name, f"no process limit (pids.max {pids_max or 'missing'})")
    if int(pids_max) > MAX_PROCESS_COUNT:
        return PreflightCheck.failing(name, f"process limit {pids_max} is above {MAX_PROCESS_COUNT}")
    return PreflightCheck.passing(name, f"process limit {pids_max}")


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="ascii", errors="replace").strip()
    except OSError:
        return None


def _is_hex(text: str) -> bool:
    return bool(text) and text.isascii() and all(character in "0123456789abcdefABCDEF" for character in text)
