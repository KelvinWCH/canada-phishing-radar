import ipaddress
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, NewType
from urllib.parse import urlsplit

from captures.capture_errors import InvalidUrlError

type IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
HostName = NewType("HostName", str)
type Host = IpAddress | HostName

ALLOWED_SCHEMES: Final = frozenset({"http", "https"})
DEFAULT_PORT_BY_SCHEME: Final = {"http": 80, "https": 443}
CANARY_HOST: Final = ipaddress.IPv4Address("127.0.0.1")
MIN_PORT: Final = 1
MAX_PORT: Final = 65535

BLOCKED_IPV4_NETWORKS: Final = tuple(
    ipaddress.IPv4Network(text)
    for text in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)
BLOCKED_IPV6_NETWORKS: Final = tuple(
    ipaddress.IPv6Network(text)
    for text in (
        "::/8",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
)
LOCAL_NAME_SUFFIXES: Final = (".localhost", ".local", ".localdomain", ".internal", ".home.arpa")

_NAME_CHARACTER_PATTERN: Final = re.compile(r"[a-z0-9._-]+")
_DECIMAL_DIGITS: Final = frozenset("0123456789")
_OCTAL_DIGITS: Final = frozenset("01234567")
_HEX_DIGITS: Final = frozenset("0123456789abcdef")
_MAX_IPV4_PARTS: Final = 4
_BYTE_VALUES: Final = 256
_MAX_BYTE: Final = 255
_MIN_PREFIXED_NUMBER_LENGTH: Final = 2


class BlockReason(StrEnum):
    """Why a request or connection was refused."""

    SCHEME_NOT_ALLOWED = "scheme_not_allowed"
    MALFORMED_ADDRESS = "malformed_address"
    LOCAL_NAME = "local_name"
    PRIVATE_ADDRESS = "private_address"
    SERVICE_WORKER_SCRIPT = "service_worker_script"


@dataclass(frozen=True, slots=True)
class CanaryOrigin:
    """The one local origin, ``http://127.0.0.1:<port>``, that the preflight canary may load."""

    port: int

    def __post_init__(self) -> None:
        if not MIN_PORT <= self.port <= MAX_PORT:
            raise InvalidUrlError(f"canary port out of range: {self.port}")


class RequestPolicy:
    """Allows public web servers only."""

    def __init__(self, *, canary_origin: CanaryOrigin | None = None) -> None:
        self._canary_origin = canary_origin

    def find_block_reason_for_url(self, url_text: str) -> BlockReason | None:
        try:
            parts = urlsplit(url_text)
            port = parts.port
        except ValueError:
            return BlockReason.MALFORMED_ADDRESS
        if parts.scheme not in ALLOWED_SCHEMES:
            return BlockReason.SCHEME_NOT_ALLOWED
        if not parts.hostname:
            return BlockReason.MALFORMED_ADDRESS
        if "\\" in parts.netloc:
            return BlockReason.MALFORMED_ADDRESS
        effective_port = port if port is not None else DEFAULT_PORT_BY_SCHEME[parts.scheme]
        return self.find_block_reason_for_destination(parts.hostname, effective_port)

    def find_block_reason_for_destination(self, host_text: str, port: int) -> BlockReason | None:
        try:
            host = parse_host(host_text)
        except InvalidUrlError:
            return BlockReason.MALFORMED_ADDRESS
        if isinstance(host, str):
            return _find_block_reason_for_name(host)
        if self._is_canary_origin(host, port):
            return None
        return self.find_block_reason_for_address(host)

    def find_block_reason_for_address(self, address: IpAddress) -> BlockReason | None:
        return None if _is_public_address(address) else BlockReason.PRIVATE_ADDRESS

    def _is_canary_origin(self, address: IpAddress, port: int) -> bool:
        return self._canary_origin is not None and address == CANARY_HOST and port == self._canary_origin.port


def parse_host(host_text: str) -> Host:
    """Read a URL host the way a browser does: an IP address in any accepted form, else a lowercase name."""
    if host_text.startswith("[") and host_text.endswith("]"):
        return _parse_ipv6(host_text[1:-1])
    if ":" in host_text:
        return _parse_ipv6(host_text)
    text = _to_ascii(host_text).lower()
    if not _NAME_CHARACTER_PATTERN.fullmatch(text):
        raise InvalidUrlError("host has characters a web address can't use")
    if _ends_in_number(text):
        return _parse_ipv4(text)
    name = text.removesuffix(".")
    if not name or "" in name.split("."):
        raise InvalidUrlError("host has an empty label")
    return HostName(name)


def _to_ascii(host_text: str) -> str:
    if host_text.isascii():
        return host_text
    try:
        return host_text.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise InvalidUrlError("host is not a valid internationalized name") from error


def _parse_ipv6(text: str) -> ipaddress.IPv6Address:
    if "%" in text:
        raise InvalidUrlError("IPv6 zone ids are not allowed in web addresses")
    try:
        return ipaddress.IPv6Address(text)
    except ValueError as error:
        raise InvalidUrlError("malformed IPv6 address") from error


def _ends_in_number(text: str) -> bool:
    parts = text.split(".")
    if parts[-1] == "":
        if len(parts) == 1:
            return False
        parts.pop()
    last = parts[-1]
    if last and set(last) <= _DECIMAL_DIGITS:
        return True
    try:
        _parse_ipv4_number(last)
    except ValueError:
        return False
    return True


def _parse_ipv4(text: str) -> ipaddress.IPv4Address:
    parts = text.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts.pop()
    if len(parts) > _MAX_IPV4_PARTS:
        raise InvalidUrlError("IPv4 address has too many parts")
    try:
        numbers = [_parse_ipv4_number(part) for part in parts]
    except ValueError as error:
        raise InvalidUrlError("malformed IPv4 address") from error
    if any(number > _MAX_BYTE for number in numbers[:-1]):
        raise InvalidUrlError("IPv4 address part out of range")
    if numbers[-1] >= _BYTE_VALUES ** (_MAX_IPV4_PARTS + 1 - len(numbers)):
        raise InvalidUrlError("IPv4 address out of range")
    value = numbers[-1]
    for index, number in enumerate(numbers[:-1]):
        value += number * _BYTE_VALUES ** (_MAX_IPV4_PARTS - 1 - index)
    return ipaddress.IPv4Address(value)


def _parse_ipv4_number(part: str) -> int:
    if part == "":
        raise ValueError("empty IPv4 part")
    digits, allowed_digits, radix = part, _DECIMAL_DIGITS, 10
    if len(part) >= _MIN_PREFIXED_NUMBER_LENGTH and part.startswith("0x"):
        digits, allowed_digits, radix = part[2:], _HEX_DIGITS, 16
    elif len(part) >= _MIN_PREFIXED_NUMBER_LENGTH and part.startswith("0"):
        digits, allowed_digits, radix = part[1:], _OCTAL_DIGITS, 8
    if digits == "":
        return 0
    if not set(digits) <= allowed_digits:
        raise ValueError("not an IPv4 number")
    return int(digits, radix)


def _find_block_reason_for_name(name: HostName) -> BlockReason | None:
    if "." not in name or name.endswith(LOCAL_NAME_SUFFIXES):
        return BlockReason.LOCAL_NAME
    return None


def _is_public_address(address: IpAddress) -> bool:
    if isinstance(address, ipaddress.IPv4Address):
        if any(address in network for network in BLOCKED_IPV4_NETWORKS):
            return False
    elif any(address in network for network in BLOCKED_IPV6_NETWORKS):
        return False
    is_special = (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    )
    return address.is_global and not is_special
