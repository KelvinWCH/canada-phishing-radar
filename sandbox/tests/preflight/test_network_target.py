import ipaddress
import sys
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from captures.capture_errors import InvalidValueError
from preflight.network_target import (
    DEFAULT_CONTROL_SERVER_PORT,
    FIXED_TARGETS,
    NetworkTarget,
    find_gateway_addresses,
    read_control_server_port,
    read_network_targets,
)

ROUTE_HEADER = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"


def _kernel_hex(address: str) -> str:
    return f"{int.from_bytes(ipaddress.IPv4Address(address).packed, sys.byteorder):08X}"


def _route_line(interface: str, destination: str, gateway: str, flags: str) -> str:
    fields = [
        interface,
        _kernel_hex(destination),
        _kernel_hex(gateway),
        flags,
        "0",
        "0",
        "0",
        "00000000",
        "0",
        "0",
        "0",
    ]
    return "\t".join(fields)


ROUTE_TABLE = "\n".join(
    [
        ROUTE_HEADER,
        _route_line("eth0", "0.0.0.0", "172.18.0.1", "0003"),
        _route_line("eth0", "172.18.0.0", "0.0.0.0", "0001"),
        _route_line("tun0", "0.0.0.0", "10.64.0.1", "0003"),
        _route_line("eth1", "0.0.0.0", "172.18.0.1", "0003"),
    ]
)


def test_find_gateway_addresses_reads_each_gateway_once() -> None:
    assert find_gateway_addresses(ROUTE_TABLE) == [
        ipaddress.IPv4Address("172.18.0.1"),
        ipaddress.IPv4Address("10.64.0.1"),
    ]


def test_find_gateway_addresses_of_an_isolated_container_is_empty() -> None:
    assert find_gateway_addresses(ROUTE_HEADER + "\n") == []


@given(st.text(max_size=500))
def test_find_gateway_addresses_never_fails_on_garbage(text: str) -> None:
    find_gateway_addresses(text)


def test_read_network_targets_adds_gateways_to_the_fixed_targets(tmp_path: Path) -> None:
    route_file = tmp_path / "route"
    route_file.write_text(ROUTE_TABLE, encoding="ascii")

    targets = read_network_targets(route_file)

    assert targets[: len(FIXED_TARGETS)] == FIXED_TARGETS
    assert targets[len(FIXED_TARGETS) :] == (
        NetworkTarget(address=ipaddress.IPv4Address("172.18.0.1"), port=80),
        NetworkTarget(address=ipaddress.IPv4Address("10.64.0.1"), port=80),
    )


def test_read_network_targets_without_a_route_table_keeps_the_fixed_targets(tmp_path: Path) -> None:
    assert read_network_targets(tmp_path / "missing") == FIXED_TARGETS


def test_fixed_targets_cover_the_router_the_host_ssh_port_and_the_docker_bridge() -> None:
    assert [target.url for target in FIXED_TARGETS] == [
        "http://192.0.2.1:80/",
        "http://192.0.2.3:22/",
        "http://172.17.0.1:80/",
    ]


@pytest.mark.parametrize(
    ("environment", "expected"),
    [({}, DEFAULT_CONTROL_SERVER_PORT), ({"PREFLIGHT_CONTROL_SERVER_PORT": " 8001 "}, 8001)],
)
def test_read_control_server_port_defaults_to_8000(environment: dict[str, str], expected: int) -> None:
    assert read_control_server_port(environment) == expected


@pytest.mark.parametrize("text", ["abc", "0", "65536", "-1", "\N{ARABIC-INDIC DIGIT THREE}", "80.5"])
def test_read_control_server_port_refuses_anything_but_a_port(text: str) -> None:
    with pytest.raises(InvalidValueError):
        read_control_server_port({"PREFLIGHT_CONTROL_SERVER_PORT": text})
