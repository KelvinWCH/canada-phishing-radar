import ipaddress
import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from captures.capture_errors import InvalidValueError
from preflight.preflight_check import PreflightCheck, PreflightCheckName

MOUNT_TABLE_FILE: Final = Path("/proc/self/mountinfo")
TCP_TABLE_FILE: Final = Path("/proc/net/tcp")
TCP6_TABLE_FILE: Final = Path("/proc/net/tcp6")
UNIX_SOCKET_TABLE_FILE: Final = Path("/proc/net/unix")
DOCKER_DNS_ADDRESS: Final = ipaddress.IPv4Address("127.0.0.11")
TCP_LISTEN_STATE: Final = "0A"
UNIX_SOCKET_LISTENING_FLAG: Final = 0x00010000
PASSING_DETAIL: Final = (
    "no Docker volume or extra mount (only /job read-only, /out, /tmp and Docker's own); "
    "no socket listens except Docker's DNS"
)
READ_ONLY_MOUNT_POINTS: Final = frozenset(
    {
        "/",
        "/job",
        "/etc/resolv.conf",
        "/etc/hostname",
        "/etc/hosts",
        "/sbin/docker-init",
        "/usr/sbin/docker-init",
    }
)
OUTPUT_MOUNT_POINT: Final = "/out"
SHARED_MEMORY_MOUNT_POINT: Final = "/dev/shm"  # noqa: S108
FILESYSTEM_TYPE_BY_MOUNT_POINT: Final = {
    "/tmp": "tmpfs",  # noqa: S108
    "/proc": "proc",
    "/sys": "sysfs",
    "/dev": "tmpfs",
}
PSEUDO_FILESYSTEM_TYPES_BY_ROOT: Final = {
    "/proc": frozenset({"proc"}),
    "/sys": frozenset({"sysfs", "cgroup", "cgroup2"}),
    "/dev": frozenset({"devpts", "mqueue"}),
}
DEVICE_FILE_ROOTS: Final = frozenset({"/null", "/zero", "/full", "/random", "/urandom", "/tty"})
MEMORY_FILESYSTEM_TYPES: Final = frozenset({"tmpfs", "devtmpfs"})
_DOCKER_VOLUME_ROOT: Final = re.compile(r"(?:^|/)volumes/[^/]+/_data(?:/|$)")
_OCTAL_ESCAPE: Final = re.compile(r"\\([0-7]{3})")
_OCTAL_RADIX: Final = 8
_HEX_RADIX: Final = 16
_MOUNT_FIELD_COUNT: Final = 6
_SEPARATOR_TAIL_COUNT: Final = 3
_TCP_FIELD_COUNT: Final = 4
_UNIX_SOCKET_FIELD_COUNT: Final = 7
_IPV4_HEX_LENGTH: Final = 8
_IPV6_HEX_LENGTH: Final = 32


@dataclass(frozen=True, slots=True, kw_only=True)
class Mount:
    """One line of a mount table: where a filesystem is mounted, which part of it, and how."""

    mount_point: str
    root: str
    filesystem_type: str
    is_read_only: bool


class TunnelControlCheck:
    """Reads this container's mount table and its network namespace's socket tables, and judges them."""

    def __init__(
        self,
        *,
        mount_table_file: Path = MOUNT_TABLE_FILE,
        tcp_table_file: Path = TCP_TABLE_FILE,
        tcp6_table_file: Path = TCP6_TABLE_FILE,
        unix_socket_table_file: Path = UNIX_SOCKET_TABLE_FILE,
    ) -> None:
        self._mount_table_file = mount_table_file
        self._tcp_table_file = tcp_table_file
        self._tcp6_table_file = tcp6_table_file
        self._unix_socket_table_file = unix_socket_table_file

    def run(self) -> PreflightCheck:
        problems = [
            *self._find_mount_problems(),
            *self._find_tcp_problems(),
            *self._find_unix_socket_problems(),
        ]
        return PreflightCheck.from_problems(
            PreflightCheckName.TUNNEL_CONTROL_OUT_OF_REACH, problems, PASSING_DETAIL
        )

    def _find_mount_problems(self) -> list[str]:
        text = _read_table(self._mount_table_file)
        if text is None:
            return ["mount table could not be read"]
        try:
            mounts = parse_mount_table(text)
        except InvalidValueError as error:
            return [str(error)]
        return find_mount_problems(mounts)

    def _find_tcp_problems(self) -> list[str]:
        problems: list[str] = []
        for table_file, is_optional in ((self._tcp_table_file, False), (self._tcp6_table_file, True)):
            if is_optional and not table_file.exists():
                continue
            text = _read_table(table_file)
            if text is None:
                problems.append(f"{table_file} could not be read")
                continue
            try:
                ports = find_listening_tcp_ports(text)
            except InvalidValueError as error:
                problems.append(str(error))
                continue
            problems.extend(f"a socket listens on TCP port {port}" for port in ports)
        return problems

    def _find_unix_socket_problems(self) -> list[str]:
        text = _read_table(self._unix_socket_table_file)
        if text is None:
            return [f"{self._unix_socket_table_file} could not be read"]
        try:
            count = count_listening_abstract_sockets(text)
        except InvalidValueError as error:
            return [str(error)]
        if count:
            return [f"{count} abstract unix socket(s) listening in the shared network namespace"]
        return []


def parse_mount_table(text: str) -> tuple[Mount, ...]:
    """The mounts in /proc/<pid>/mountinfo text, with the kernel's octal escapes decoded."""
    mounts: list[Mount] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        fields = line.split(" ")
        try:
            separator_index = fields.index("-", _MOUNT_FIELD_COUNT)
        except ValueError:
            raise InvalidValueError("mount table line without its separator") from None
        if len(fields) < separator_index + _SEPARATOR_TAIL_COUNT + 1:
            raise InvalidValueError("mount table line is cut short")
        mounts.append(
            Mount(
                mount_point=_decoded(fields[4]),
                root=_decoded(fields[3]),
                filesystem_type=fields[separator_index + 1],
                is_read_only="ro" in fields[5].split(","),
            )
        )
    if not mounts:
        raise InvalidValueError("mount table is empty")
    return tuple(mounts)


def find_mount_problems(mounts: Sequence[Mount]) -> list[str]:
    """What is wrong with the mounts, if anything."""
    return [problem for mount in mounts if (problem := _find_mount_problem(mount)) is not None]


def find_listening_tcp_ports(table_text: str) -> list[int]:
    """The ports of the listening sockets in a /proc/net/tcp or tcp6 table, except Docker's DNS."""
    ports: list[int] = []
    for line in table_text.splitlines()[1:]:
        fields = line.split()
        if not fields:
            continue
        if len(fields) < _TCP_FIELD_COUNT:
            raise InvalidValueError("TCP table line is cut short")
        if fields[3] != TCP_LISTEN_STATE:
            continue
        address_hex, separator, port_hex = fields[1].partition(":")
        if not separator:
            raise InvalidValueError("TCP table address without a port")
        try:
            address = _kernel_address(address_hex)
            port = int(port_hex, _HEX_RADIX)
        except ValueError as error:
            raise InvalidValueError("TCP table address could not be read") from error
        if not _is_docker_dns(address) and port not in ports:
            ports.append(port)
    return ports


def count_listening_abstract_sockets(table_text: str) -> int:
    """How many listening unix sockets in a /proc/net/unix table have an abstract name (``@...``)."""
    count = 0
    for line in table_text.splitlines()[1:]:
        fields = line.split(maxsplit=_UNIX_SOCKET_FIELD_COUNT)
        if not fields:
            continue
        if len(fields) < _UNIX_SOCKET_FIELD_COUNT:
            raise InvalidValueError("unix socket table line is cut short")
        try:
            flags = int(fields[3], _HEX_RADIX)
        except ValueError as error:
            raise InvalidValueError("unix socket flags could not be read") from error
        path = fields[_UNIX_SOCKET_FIELD_COUNT] if len(fields) > _UNIX_SOCKET_FIELD_COUNT else ""
        if flags & UNIX_SOCKET_LISTENING_FLAG and path.startswith("@"):
            count += 1
    return count


def _find_mount_problem(mount: Mount) -> str | None:
    mount_point = mount.mount_point
    if _DOCKER_VOLUME_ROOT.search(mount.root):
        return f"a Docker volume is mounted at {mount_point}, and a VPN control volume must never be"
    if mount_point in READ_ONLY_MOUNT_POINTS:
        return None if mount.is_read_only else f"{mount_point} is mounted writable"
    expected_type = FILESYSTEM_TYPE_BY_MOUNT_POINT.get(mount_point)
    if expected_type is not None:
        return None if mount.filesystem_type == expected_type else f"{mount_point} is not {expected_type}"
    if mount_point == OUTPUT_MOUNT_POINT or _is_expected_pseudo_mount(mount):
        return None
    return f"unexpected mount at {mount_point}"


def _is_expected_pseudo_mount(mount: Mount) -> bool:
    pseudo_roots = [
        root for root in PSEUDO_FILESYSTEM_TYPES_BY_ROOT if mount.mount_point.startswith(root + "/")
    ]
    if not pseudo_roots:
        return False
    pseudo_root = pseudo_roots[0]
    if mount.filesystem_type in PSEUDO_FILESYSTEM_TYPES_BY_ROOT[pseudo_root]:
        return True
    if mount.filesystem_type not in MEMORY_FILESYSTEM_TYPES:
        return False
    if pseudo_root == "/dev":
        is_shared_memory = mount.mount_point == SHARED_MEMORY_MOUNT_POINT and mount.filesystem_type == "tmpfs"
        return is_shared_memory or mount.root in DEVICE_FILE_ROOTS
    is_empty_read_only_tmpfs = mount.root == "/" and mount.is_read_only and mount.filesystem_type == "tmpfs"
    return is_empty_read_only_tmpfs or mount.root == "/null"


def _kernel_address(address_hex: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if len(address_hex) == _IPV4_HEX_LENGTH:
        return ipaddress.IPv4Address(int(address_hex, _HEX_RADIX).to_bytes(4, sys.byteorder))
    if len(address_hex) == _IPV6_HEX_LENGTH:
        words = (address_hex[start : start + _IPV4_HEX_LENGTH] for start in range(0, 32, _IPV4_HEX_LENGTH))
        packed = b"".join(int(word, _HEX_RADIX).to_bytes(4, sys.byteorder) for word in words)
        return ipaddress.IPv6Address(packed)
    raise ValueError("address is neither IPv4 nor IPv6")


def _is_docker_dns(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address):
        return address.ipv4_mapped == DOCKER_DNS_ADDRESS
    return address == DOCKER_DNS_ADDRESS


def _decoded(field: str) -> str:
    return _OCTAL_ESCAPE.sub(lambda match: chr(int(match.group(1), _OCTAL_RADIX)), field)


def _read_table(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
