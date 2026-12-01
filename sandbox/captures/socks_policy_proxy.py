import contextlib
import ipaddress
import selectors
import socket
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from enum import IntEnum
from typing import Final, override

from captures.capture_errors import CaptureError, InvalidUrlError
from captures.defanged_text import defang_text
from captures.event_log import CaptureEvent, EventLog
from captures.request_policy import BlockReason, IpAddress, RequestPolicy, parse_host

SOCKS_VERSION: Final = 5
NO_AUTHENTICATION: Final = 0x00
NO_ACCEPTABLE_METHOD: Final = 0xFF
CONNECT_COMMAND: Final = 0x01
RESERVED_BYTE: Final = 0x00
ADDRESS_TYPE_IPV4: Final = 0x01
ADDRESS_TYPE_DOMAIN_NAME: Final = 0x03
ADDRESS_TYPE_IPV6: Final = 0x04
LISTEN_HOST: Final = "127.0.0.1"
LISTEN_BACKLOG: Final = 128
HANDSHAKE_TIMEOUT_SECONDS: Final = 10.0
CONNECT_TIMEOUT_SECONDS: Final = 10.0
IDLE_TIMEOUT_SECONDS: Final = 60.0
ACCEPT_POLL_SECONDS: Final = 0.25
RELAY_CHUNK_BYTES: Final = 64 * 1024
MAX_CONNECTIONS: Final = 96
MAX_ADDRESS_ATTEMPTS: Final = 4
MAX_RECORDS: Final = 500
_IPV4_LENGTH: Final = 4
_IPV6_LENGTH: Final = 16
_SUCCESS_REPLY_TAIL: Final = bytes([RESERVED_BYTE, ADDRESS_TYPE_IPV4, 0, 0, 0, 0, 0, 0])


class SocksReply(IntEnum):
    """Reply codes from RFC 1928, section 6."""

    SUCCEEDED = 0x00
    GENERAL_FAILURE = 0x01
    NOT_ALLOWED = 0x02
    HOST_UNREACHABLE = 0x04
    CONNECTION_REFUSED = 0x05
    COMMAND_NOT_SUPPORTED = 0x07
    ADDRESS_TYPE_NOT_SUPPORTED = 0x08


class SocksProtocolError(CaptureError):
    """A client broke the SOCKS5 protocol, or asked for something this proxy doesn't do."""

    def __init__(self, message: str, *, reply: SocksReply = SocksReply.GENERAL_FAILURE) -> None:
        super().__init__(message)
        self.reply = reply


@dataclass(frozen=True, slots=True, kw_only=True)
class Destination:
    """Where a client asked to connect: a host name, an IPv4 address or a bracketed IPv6 address."""

    host_text: str
    port: int


@dataclass(frozen=True, slots=True, kw_only=True)
class BlockedDestination:
    """A connection the proxy refused because of the policy."""

    host_text: str
    port: int
    reason: BlockReason


class AddressResolver(ABC):
    """Turns a host name into IP addresses."""

    @abstractmethod
    def resolve(self, host_name: str, port: int) -> list[IpAddress]: ...


class SystemAddressResolver(AddressResolver):
    """Resolves names with the operating system's resolver (``getaddrinfo``)."""

    @override
    def resolve(self, host_name: str, port: int) -> list[IpAddress]:
        try:
            entries = socket.getaddrinfo(host_name, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        except (OSError, UnicodeError):
            return []
        addresses: list[IpAddress] = []
        for _, _, _, _, socket_address in entries:
            text = socket_address[0]
            if not isinstance(text, str):
                continue
            with contextlib.suppress(ValueError):
                address = ipaddress.ip_address(text)
                if address not in addresses:
                    addresses.append(address)
        return sorted(addresses, key=lambda address: address.version)


class SocksPolicyProxy:
    """A SOCKS5 proxy on 127.0.0.1 that connects only where the RequestPolicy allows."""

    def __init__(self, *, policy: RequestPolicy, resolver: AddressResolver, event_log: EventLog) -> None:
        self._policy = policy
        self._resolver = resolver
        self._event_log = event_log
        self._connection_slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self._records_lock = threading.Lock()
        self._blocked_destinations: list[BlockedDestination] = []
        self._unresolved_host_names: list[str] = []
        self._is_stopping = threading.Event()
        self._listener: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None

    def start(self) -> int:
        listener = socket.create_server((LISTEN_HOST, 0), backlog=LISTEN_BACKLOG)
        listener.settimeout(ACCEPT_POLL_SECONDS)
        self._listener = listener
        self._accept_thread = threading.Thread(
            target=self._accept_connections, args=(listener,), name="socks-policy-proxy", daemon=True
        )
        self._accept_thread.start()
        port: int = listener.getsockname()[1]
        return port

    def stop(self) -> None:
        self._is_stopping.set()
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2 * ACCEPT_POLL_SECONDS + 1)
        if self._listener is not None:
            self._listener.close()

    @property
    def blocked_destinations(self) -> tuple[BlockedDestination, ...]:
        with self._records_lock:
            return tuple(self._blocked_destinations)

    @property
    def unresolved_host_names(self) -> tuple[str, ...]:
        with self._records_lock:
            return tuple(self._unresolved_host_names)

    def _accept_connections(self, listener: socket.socket) -> None:
        while not self._is_stopping.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            if not self._connection_slots.acquire(blocking=False):
                connection.close()
                continue
            threading.Thread(
                target=self._serve, args=(connection,), name="socks-connection", daemon=True
            ).start()

    def _serve(self, connection: socket.socket) -> None:
        try:
            with connection:
                connection.settimeout(HANDSHAKE_TIMEOUT_SECONDS)
                upstream = self._open_tunnel(connection)
                if upstream is not None:
                    with upstream:
                        relay(connection, upstream)
        except OSError:
            return
        finally:
            self._connection_slots.release()

    def _open_tunnel(self, client: socket.socket) -> socket.socket | None:
        try:
            negotiate_method(client)
        except SocksProtocolError:
            return None
        try:
            destination = read_connect_request(client)
        except SocksProtocolError as error:
            send_reply(client, error.reply)
            return None
        reason = self._policy.find_block_reason_for_destination(destination.host_text, destination.port)
        if reason is not None:
            self._record_block(destination, reason)
            send_reply(client, SocksReply.NOT_ALLOWED)
            return None
        outcome = self._connect(destination)
        if isinstance(outcome, SocksReply):
            send_reply(client, outcome)
            return None
        send_reply(client, SocksReply.SUCCEEDED)
        return outcome

    def _connect(self, destination: Destination) -> socket.socket | SocksReply:
        try:
            host = parse_host(destination.host_text)
        except InvalidUrlError:
            return SocksReply.ADDRESS_TYPE_NOT_SUPPORTED
        if isinstance(host, str):
            addresses = self._resolver.resolve(host, destination.port)
            if not addresses:
                self._record_unresolved(destination)
                return SocksReply.HOST_UNREACHABLE
            addresses = [
                address
                for address in addresses
                if self._policy.find_block_reason_for_address(address) is None
            ]
            if not addresses:
                self._record_block(destination, BlockReason.PRIVATE_ADDRESS)
                return SocksReply.NOT_ALLOWED
        else:
            addresses = [host]
        for address in addresses[:MAX_ADDRESS_ATTEMPTS]:
            try:
                return socket.create_connection(
                    (str(address), destination.port), timeout=CONNECT_TIMEOUT_SECONDS
                )
            except OSError:
                continue
        return SocksReply.CONNECTION_REFUSED

    def _record_block(self, destination: Destination, reason: BlockReason) -> None:
        with self._records_lock:
            if len(self._blocked_destinations) < MAX_RECORDS:
                self._blocked_destinations.append(
                    BlockedDestination(host_text=destination.host_text, port=destination.port, reason=reason)
                )
        self._event_log.record(
            CaptureEvent.CONNECTION_BLOCKED,
            host=defang_text(destination.host_text),
            port=destination.port,
            reason=reason,
        )

    def _record_unresolved(self, destination: Destination) -> None:
        with self._records_lock:
            if len(self._unresolved_host_names) < MAX_RECORDS:
                self._unresolved_host_names.append(destination.host_text)
        self._event_log.record(CaptureEvent.NAME_NOT_RESOLVED, host=defang_text(destination.host_text))


def negotiate_method(client: socket.socket) -> None:
    """Read the client's greeting and agree on "no authentication", the only method offered."""
    version, method_count = receive_exactly(client, 2)
    if version != SOCKS_VERSION:
        raise SocksProtocolError("not a SOCKS5 greeting")
    methods = receive_exactly(client, method_count)
    if NO_AUTHENTICATION not in methods:
        client.sendall(bytes([SOCKS_VERSION, NO_ACCEPTABLE_METHOD]))
        raise SocksProtocolError("client offers no usable authentication method")
    client.sendall(bytes([SOCKS_VERSION, NO_AUTHENTICATION]))


def read_connect_request(client: socket.socket) -> Destination:
    """Read a CONNECT request."""
    version, command, _, address_type = receive_exactly(client, 4)
    if version != SOCKS_VERSION:
        raise SocksProtocolError("not a SOCKS5 request")
    if command != CONNECT_COMMAND:
        raise SocksProtocolError("only CONNECT is supported", reply=SocksReply.COMMAND_NOT_SUPPORTED)
    if address_type == ADDRESS_TYPE_IPV4:
        host_text = str(ipaddress.IPv4Address(receive_exactly(client, _IPV4_LENGTH)))
    elif address_type == ADDRESS_TYPE_IPV6:
        host_text = f"[{ipaddress.IPv6Address(receive_exactly(client, _IPV6_LENGTH))}]"
    elif address_type == ADDRESS_TYPE_DOMAIN_NAME:
        name_length = receive_exactly(client, 1)[0]
        try:
            host_text = receive_exactly(client, name_length).decode("ascii")
        except UnicodeDecodeError as error:
            raise SocksProtocolError("host name is not ASCII") from error
    else:
        raise SocksProtocolError("unknown address type", reply=SocksReply.ADDRESS_TYPE_NOT_SUPPORTED)
    port = int.from_bytes(receive_exactly(client, 2), "big")
    if port == 0:
        raise SocksProtocolError("port 0 is not a destination")
    return Destination(host_text=host_text, port=port)


def send_reply(client: socket.socket, reply: SocksReply) -> None:
    """Send a reply to a CONNECT request; the bound address is always reported as 0.0.0.0:0."""
    with contextlib.suppress(OSError):
        client.sendall(bytes([SOCKS_VERSION, reply]) + _SUCCESS_REPLY_TAIL)


def receive_exactly(connection: socket.socket, byte_count: int) -> bytes:
    """Read exactly ``byte_count`` bytes."""
    chunks: list[bytes] = []
    remaining = byte_count
    while remaining > 0:
        chunk = connection.recv(remaining)
        if not chunk:
            raise SocksProtocolError("connection closed in the middle of a message")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def relay(client: socket.socket, upstream: socket.socket) -> None:
    """Copy bytes both ways until both sides finish or the line is idle for a minute."""
    client.settimeout(IDLE_TIMEOUT_SECONDS)
    upstream.settimeout(IDLE_TIMEOUT_SECONDS)
    pair_by_descriptor = {client.fileno(): (client, upstream), upstream.fileno(): (upstream, client)}
    with selectors.DefaultSelector() as selector:
        for source, _ in pair_by_descriptor.values():
            selector.register(source, selectors.EVENT_READ)
        open_count = len(pair_by_descriptor)
        while open_count > 0:
            ready = selector.select(timeout=IDLE_TIMEOUT_SECONDS)
            if not ready:
                return
            for key, _ in ready:
                source, target = pair_by_descriptor[key.fd]
                chunk = source.recv(RELAY_CHUNK_BYTES)
                if chunk:
                    target.sendall(chunk)
                    continue
                selector.unregister(source)
                open_count -= 1
                with contextlib.suppress(OSError):
                    target.shutdown(socket.SHUT_WR)
