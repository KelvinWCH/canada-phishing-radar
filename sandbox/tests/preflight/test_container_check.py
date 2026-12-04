import dataclasses
from pathlib import Path
from typing import Final

import pytest

from preflight.container_check import ContainerCheck, ContainerFacts, judge_container, parse_process_status
from preflight.preflight_check import PreflightCheckName

HARDENED_STATUS: Final = """Name:\tpython
Umask:\t0022
State:\tS (sleeping)
Uid:\t1001\t1001\t1001\t1001
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t0000000000000000
CapAmb:\t0000000000000000
NoNewPrivs:\t1
Seccomp:\t2
Seccomp_filters:\t1
"""
HARDENED_FACTS: Final = ContainerFacts(
    user_id=1001,
    group_id=1001,
    status_by_field=parse_process_status(HARDENED_STATUS),
    memory_max=str(1536 * 1024 * 1024),
    memory_swap_max="0",
    pids_max="512",
)


def test_parse_process_status_reads_name_value_lines() -> None:
    status_by_field = parse_process_status(HARDENED_STATUS)

    assert status_by_field["NoNewPrivs"] == "1"
    assert status_by_field["Uid"] == "1001\t1001\t1001\t1001"


def test_hardened_container_passes_every_check() -> None:
    checks = judge_container(HARDENED_FACTS)

    assert [check.name for check in checks] == [
        PreflightCheckName.RUNS_AS_NON_ROOT,
        PreflightCheckName.CAPABILITIES_DROPPED,
        PreflightCheckName.NO_NEW_PRIVILEGES,
        PreflightCheckName.SECCOMP_FILTER_ACTIVE,
        PreflightCheckName.MEMORY_LIMITED,
        PreflightCheckName.PROCESS_COUNT_LIMITED,
    ]
    assert all(check.has_passed for check in checks), [check.detail for check in checks]


def _facts_with_status(old: str, new: str) -> ContainerFacts:
    status_by_field = parse_process_status(HARDENED_STATUS.replace(old, new))
    return dataclasses.replace(HARDENED_FACTS, status_by_field=status_by_field)


@pytest.mark.parametrize(
    ("facts", "name"),
    [
        (dataclasses.replace(HARDENED_FACTS, user_id=0), PreflightCheckName.RUNS_AS_NON_ROOT),
        (dataclasses.replace(HARDENED_FACTS, group_id=0), PreflightCheckName.RUNS_AS_NON_ROOT),
        (
            _facts_with_status("CapBnd:\t0000000000000000", "CapBnd:\t00000000a80425fb"),
            PreflightCheckName.CAPABILITIES_DROPPED,
        ),
        (_facts_with_status("NoNewPrivs:\t1", "NoNewPrivs:\t0"), PreflightCheckName.NO_NEW_PRIVILEGES),
        (_facts_with_status("Seccomp:\t2", "Seccomp:\t0"), PreflightCheckName.SECCOMP_FILTER_ACTIVE),
        (dataclasses.replace(HARDENED_FACTS, memory_max="max"), PreflightCheckName.MEMORY_LIMITED),
        (dataclasses.replace(HARDENED_FACTS, memory_max=None), PreflightCheckName.MEMORY_LIMITED),
        (
            dataclasses.replace(HARDENED_FACTS, memory_max=str(2048 * 1024 * 1024)),
            PreflightCheckName.MEMORY_LIMITED,
        ),
        (dataclasses.replace(HARDENED_FACTS, memory_swap_max="max"), PreflightCheckName.MEMORY_LIMITED),
        (dataclasses.replace(HARDENED_FACTS, pids_max="max"), PreflightCheckName.PROCESS_COUNT_LIMITED),
        (dataclasses.replace(HARDENED_FACTS, pids_max="4096"), PreflightCheckName.PROCESS_COUNT_LIMITED),
    ],
)
def test_each_missing_hardening_fails_its_check(facts: ContainerFacts, name: PreflightCheckName) -> None:
    checks = judge_container(facts)

    assert [check.name for check in checks if not check.has_passed] == [name]


def test_unreadable_process_status_fails_every_check_that_needs_it() -> None:
    checks = judge_container(dataclasses.replace(HARDENED_FACTS, status_by_field={}))

    assert [check.name for check in checks if not check.has_passed] == [
        PreflightCheckName.CAPABILITIES_DROPPED,
        PreflightCheckName.NO_NEW_PRIVILEGES,
        PreflightCheckName.SECCOMP_FILTER_ACTIVE,
    ]


def test_read_facts_reads_the_status_and_cgroup_files(tmp_path: Path) -> None:
    status_file = tmp_path / "status"
    status_file.write_text(HARDENED_STATUS, encoding="ascii")
    (tmp_path / "memory.max").write_text("1610612736\n", encoding="ascii")
    (tmp_path / "pids.max").write_text("512\n", encoding="ascii")

    facts = ContainerCheck(status_file=status_file, cgroup_folder=tmp_path).read_facts()

    assert facts.status_by_field["Seccomp"] == "2"
    assert facts.memory_max == "1610612736"
    assert facts.memory_swap_max is None
    assert facts.pids_max == "512"
