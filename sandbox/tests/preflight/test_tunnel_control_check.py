import contextlib
import ipaddress
import sys
from pathlib import Path
from typing import Final

import pytest
from hypothesis import given
from hypothesis import strategies as st

from captures.capture_errors import InvalidValueError
from preflight.preflight_check import PreflightCheck, PreflightCheckName
from preflight.tunnel_control_check import (
    TunnelControlCheck,
    count_listening_abstract_sockets,
    find_listening_tcp_ports,
    parse_mount_table,
)

CAPTURE_MOUNT_TABLE: Final = """\
1251 1004 0:221 / / ro,relatime master:509 - overlay overlay rw,lowerdir=/var/lib/docker/overlay2/l/A
1252 1251 0:224 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
1253 1251 0:225 / /dev rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755,inode64
1254 1253 0:226 / /dev/pts rw,nosuid,noexec,relatime - devpts devpts rw,gid=5,mode=620,ptmxmode=666
1255 1251 0:227 / /sys ro,nosuid,nodev,noexec,relatime - sysfs sysfs ro
1256 1255 0:30 / /sys/fs/cgroup ro,nosuid,nodev,noexec,relatime - cgroup2 cgroup rw,nsdelegate
1257 1253 0:223 / /dev/mqueue rw,nosuid,nodev,noexec,relatime - mqueue mqueue rw
1258 1253 0:228 / /dev/shm rw,nosuid,nodev,noexec,relatime - tmpfs shm rw,size=65536k,inode64
1259 1251 179:1 /srv/radar/data/sandbox-batch/jobs/0123456789abcdef /job ro,relatime - ext4 /dev/root rw
1260 1251 179:1 /srv/radar/data/sandbox-results/0123456789abcdef /out rw,relatime - ext4 /dev/root rw
1261 1251 179:1 /var/lib/docker/containers/c0ffee/resolv.conf /etc/resolv.conf ro,relatime - ext4 /dev/root rw
1262 1251 179:1 /var/lib/docker/containers/c0ffee/hostname /etc/hostname ro,relatime - ext4 /dev/root rw
1263 1251 179:1 /var/lib/docker/containers/c0ffee/hosts /etc/hosts ro,relatime - ext4 /dev/root rw
1264 1251 179:1 /usr/bin/docker-init /sbin/docker-init ro,relatime - ext4 /dev/root rw
1265 1251 0:229 / /tmp rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=524288k,inode64
1005 1252 0:224 /bus /proc/bus ro,nosuid,nodev,noexec,relatime - proc proc rw
1008 1252 0:224 /sys /proc/sys ro,nosuid,nodev,noexec,relatime - proc proc rw
1009 1252 0:224 /sysrq-trigger /proc/sysrq-trigger ro,nosuid,nodev,noexec,relatime - proc proc rw
1010 1252 0:230 / /proc/asound ro,relatime - tmpfs tmpfs ro,inode64
1012 1252 0:225 /null /proc/kcore rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755,inode64
1013 1252 0:225 /null /proc/keys rw,nosuid - tmpfs tmpfs rw,size=65536k,mode=755,inode64
1016 1255 0:233 / /sys/firmware ro,relatime - tmpfs tmpfs ro,inode64
"""
TCP_HEADER: Final = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
)
UNIX_HEADER: Final = "Num       RefCount Protocol Flags    Type St Inode Path"
LISTEN: Final = "0A"
ESTABLISHED: Final = "01"


def _kernel_ipv4_hex(address: str) -> str:
    return f"{int.from_bytes(ipaddress.IPv4Address(address).packed, sys.byteorder):08X}"


def _kernel_ipv6_hex(address: str) -> str:
    packed = ipaddress.IPv6Address(address).packed
    return "".join(
        f"{int.from_bytes(packed[start : start + 4], sys.byteorder):08X}" for start in range(0, 16, 4)
    )


def _tcp_line(address_hex: str, port: int, state: str) -> str:
    timers_and_owner = "00000000:00000000 00:00000000 00000000  1001 0 1234"
    return f"   0: {address_hex}:{port:04X} 00000000:0000 {state} {timers_and_owner}"


def _tcp_table(*lines: str) -> str:
    return "\n".join([TCP_HEADER, *lines]) + "\n"


def _unix_line(*, flags: str, path: str = "") -> str:
    return f"0000000000000000: 00000002 00000000 {flags} 0001 01 23456 {path}".rstrip()


DOCKER_DNS_TCP_TABLE: Final = _tcp_table(_tcp_line(_kernel_ipv4_hex("127.0.0.11"), 40125, LISTEN))
QUIET_UNIX_TABLE: Final = "\n".join(
    [
        UNIX_HEADER,
        _unix_line(flags="00010000", path="/run/wireguard/wg0.sock"),
        _unix_line(flags="00000000"),
        _unix_line(flags="00000000", path="@not-listening"),
    ]
)


class Tables:
    """The four kernel tables the check reads, as files the test can change."""

    def __init__(self, folder: Path) -> None:
        self.mount_table_file = folder / "mountinfo"
        self.tcp_table_file = folder / "tcp"
        self.tcp6_table_file = folder / "tcp6"
        self.unix_socket_table_file = folder / "unix"
        self.mount_table_file.write_text(CAPTURE_MOUNT_TABLE)
        self.tcp_table_file.write_text(DOCKER_DNS_TCP_TABLE)
        self.tcp6_table_file.write_text(_tcp_table())
        self.unix_socket_table_file.write_text(QUIET_UNIX_TABLE)

    def add_mount(self, line: str) -> None:
        self.mount_table_file.write_text(CAPTURE_MOUNT_TABLE + line + "\n")

    def run(self) -> PreflightCheck:
        return TunnelControlCheck(
            mount_table_file=self.mount_table_file,
            tcp_table_file=self.tcp_table_file,
            tcp6_table_file=self.tcp6_table_file,
            unix_socket_table_file=self.unix_socket_table_file,
        ).run()


@pytest.fixture
def tables(tmp_path: Path) -> Tables:
    return Tables(tmp_path)


def test_a_capture_container_as_compose_starts_it_passes(tables: Tables) -> None:
    check = tables.run()

    assert check.name is PreflightCheckName.TUNNEL_CONTROL_OUT_OF_REACH
    assert check.has_passed, check.detail


def test_the_vpn_control_volume_fails_wherever_it_is_mounted(tables: Tables) -> None:
    tables.add_mount(
        "1270 1251 179:1 /var/lib/docker/volumes/phishing-radar_sandbox-vpn-control/_data /control "
        "rw,relatime - ext4 /dev/root rw"
    )

    check = tables.run()

    assert not check.has_passed
    assert "a Docker volume is mounted at /control" in check.detail


def test_a_volume_in_place_of_the_output_folder_fails(tables: Tables) -> None:
    table = CAPTURE_MOUNT_TABLE.replace(
        "/srv/radar/data/sandbox-results/0123456789abcdef /out",
        "/volumes/phishing-radar_sandbox-vpn-control/_data /out",
    )
    tables.mount_table_file.write_text(table)

    check = tables.run()

    assert not check.has_passed
    assert "a Docker volume is mounted at /out" in check.detail


@pytest.mark.parametrize(
    ("line", "expected_detail"),
    [
        (
            "1271 1251 0:25 /docker.sock /var/run/docker.sock rw,nosuid - tmpfs tmpfs rw",
            "unexpected mount at /var/run/docker.sock",
        ),
        (
            "1271 1253 0:25 /docker.sock /dev/docker.sock rw,nosuid - tmpfs tmpfs rw",
            "unexpected mount at /dev/docker.sock",
        ),
        (
            "1271 1252 179:1 /srv/radar/data /proc/radar rw,relatime - ext4 /dev/root rw",
            "unexpected mount at /proc/radar",
        ),
        (
            "1271 1252 0:40 / /proc/writable rw,relatime - tmpfs tmpfs rw",
            "unexpected mount at /proc/writable",
        ),
        (
            "1271 1251 179:1 /srv/radar/data/vpn /control ro,relatime - ext4 /dev/root rw",
            "unexpected mount at /control",
        ),
    ],
)
def test_a_mount_a_capture_does_not_need_fails(tables: Tables, line: str, expected_detail: str) -> None:
    tables.add_mount(line)

    check = tables.run()

    assert not check.has_passed
    assert expected_detail in check.detail


@pytest.mark.parametrize(
    ("old", "new", "expected_detail"),
    [
        ("/jobs/0123456789abcdef /job ro,", "/jobs/0123456789abcdef /job rw,", "/job is mounted writable"),
        ("0:221 / / ro,relatime", "0:221 / / rw,relatime", "/ is mounted writable"),
        ("/hosts /etc/hosts ro,", "/hosts /etc/hosts rw,", "/etc/hosts is mounted writable"),
        (
            "/ /tmp rw,nosuid,nodev,noexec,relatime - tmpfs",
            "/ /tmp rw,relatime - ext4",
            "/tmp is not tmpfs",  # noqa: S108
        ),
        (
            "/ /proc rw,nosuid,nodev,noexec,relatime - proc",
            "/ /proc rw,relatime - tmpfs",
            "/proc is not proc",
        ),
    ],
)
def test_a_required_mount_set_up_wrongly_fails(
    tables: Tables, old: str, new: str, expected_detail: str
) -> None:
    assert old in CAPTURE_MOUNT_TABLE
    tables.mount_table_file.write_text(CAPTURE_MOUNT_TABLE.replace(old, new))

    check = tables.run()

    assert not check.has_passed
    assert expected_detail in check.detail


LINKED_SBIN_INIT_MOUNT: Final = (
    "1264 1251 259:1 /usr/libexec/docker/docker-init /usr/sbin/docker-init ro,relatime master:1 "
    "- ext4 /dev/nvme0n1p1 rw"
)
SBIN_INIT_MOUNT: Final = (
    "1264 1251 179:1 /usr/bin/docker-init /sbin/docker-init ro,relatime - ext4 /dev/root rw"
)


def test_dockers_init_binary_passes_where_sbin_is_a_link_to_usr_sbin(tables: Tables) -> None:
    assert SBIN_INIT_MOUNT in CAPTURE_MOUNT_TABLE
    tables.mount_table_file.write_text(CAPTURE_MOUNT_TABLE.replace(SBIN_INIT_MOUNT, LINKED_SBIN_INIT_MOUNT))

    check = tables.run()

    assert check.has_passed, check.detail


def test_dockers_init_binary_mounted_writable_fails(tables: Tables) -> None:
    writable_mount = LINKED_SBIN_INIT_MOUNT.replace(" ro,relatime ", " rw,relatime ")
    tables.mount_table_file.write_text(CAPTURE_MOUNT_TABLE.replace(SBIN_INIT_MOUNT, writable_mount))

    check = tables.run()

    assert not check.has_passed
    assert "/usr/sbin/docker-init is mounted writable" in check.detail


def test_a_volume_at_the_init_binarys_place_fails(tables: Tables) -> None:
    volume_mount = LINKED_SBIN_INIT_MOUNT.replace(
        "/usr/libexec/docker/docker-init", "/var/lib/docker/volumes/phishing-radar_sandbox-vpn-control/_data"
    )
    tables.mount_table_file.write_text(CAPTURE_MOUNT_TABLE.replace(SBIN_INIT_MOUNT, volume_mount))

    check = tables.run()

    assert not check.has_passed
    assert "a Docker volume is mounted at /usr/sbin/docker-init" in check.detail


def test_masks_made_from_the_hosts_dev_null_pass(tables: Tables) -> None:
    tables.add_mount("1272 1252 0:5 /null /proc/timer_list rw,nosuid - devtmpfs udev rw,mode=755")

    assert tables.run().has_passed


def test_mount_points_are_read_with_the_kernels_escapes_decoded() -> None:
    mounts = parse_mount_table(r"1 0 0:1 /a\040b /job\040x ro - ext4 /dev/root rw" + "\n")

    assert [(mount.root, mount.mount_point, mount.is_read_only) for mount in mounts] == [
        ("/a b", "/job x", True)
    ]


@pytest.mark.parametrize("address", ["0.0.0.0", "127.0.0.1", "10.231.51.2"])
def test_any_listening_tcp_socket_but_dockers_dns_fails(tables: Tables, address: str) -> None:
    tables.tcp_table_file.write_text(
        _tcp_table(
            _tcp_line(_kernel_ipv4_hex("127.0.0.11"), 40125, LISTEN),
            _tcp_line(_kernel_ipv4_hex(address), 8000, LISTEN),
        )
    )

    check = tables.run()

    assert not check.has_passed
    assert "a socket listens on TCP port 8000" in check.detail


def test_a_listening_ipv6_socket_fails(tables: Tables) -> None:
    tables.tcp6_table_file.write_text(_tcp_table(_tcp_line(_kernel_ipv6_hex("::"), 9999, LISTEN)))

    check = tables.run()

    assert not check.has_passed
    assert "TCP port 9999" in check.detail


def test_connections_that_are_not_listening_pass(tables: Tables) -> None:
    tables.tcp_table_file.write_text(
        _tcp_table(
            _tcp_line(_kernel_ipv4_hex("127.0.0.11"), 40125, LISTEN),
            _tcp_line(_kernel_ipv4_hex("10.231.51.2"), 51000, ESTABLISHED),
        )
    )
    tables.tcp6_table_file.write_text(
        _tcp_table(_tcp_line(_kernel_ipv6_hex("::ffff:127.0.0.11"), 40126, LISTEN))
    )

    assert tables.run().has_passed


def test_a_listening_abstract_unix_socket_fails(tables: Tables) -> None:
    tables.unix_socket_table_file.write_text(
        QUIET_UNIX_TABLE + "\n" + _unix_line(flags="00010000", path="@radar-vpn-control") + "\n"
    )

    check = tables.run()

    assert not check.has_passed
    assert "1 abstract unix socket(s) listening" in check.detail


@pytest.mark.parametrize("table_name", ["mount_table_file", "tcp_table_file", "unix_socket_table_file"])
def test_a_table_that_cannot_be_read_fails(tables: Tables, table_name: str) -> None:
    table_file: Path = getattr(tables, table_name)
    table_file.unlink()

    assert not tables.run().has_passed


def test_a_missing_tcp6_table_means_no_ipv6_and_passes(tables: Tables) -> None:
    tables.tcp6_table_file.unlink()

    assert tables.run().has_passed


@pytest.mark.parametrize(
    "mount_table",
    ["", "1 0 0:1 / / ro shared:1 overlay overlay rw\n", "1 0 0:1 / / ro - overlay\n"],
)
def test_a_mount_table_that_cannot_be_parsed_fails(tables: Tables, mount_table: str) -> None:
    tables.mount_table_file.write_text(mount_table)

    assert not tables.run().has_passed


def test_a_tcp_table_that_cannot_be_parsed_fails(tables: Tables) -> None:
    tables.tcp_table_file.write_text(_tcp_table("   0: 0100007F 00000000:0000 0A"))

    assert not tables.run().has_passed


@given(st.text())
def test_parsers_raise_only_invalid_value_error_on_any_text(text: str) -> None:
    for parse in (parse_mount_table, find_listening_tcp_ports, count_listening_abstract_sockets):
        with contextlib.suppress(InvalidValueError):
            parse(text)
