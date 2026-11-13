import ipaddress
from dataclasses import dataclass
from typing import Final, Self, override
from urllib.parse import urlsplit

from phishing_radar.common.models.domain_name import DomainName
from phishing_radar.common.models.errors import InvalidValueError

type IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
type Host = DomainName | IpAddress

ALLOWED_SCHEMES: Final = frozenset({"http", "https"})
MIN_PORT: Final = 1
MAX_PORT: Final = 65535


@dataclass(frozen=True, slots=True, kw_only=True)
class Url:
    """A validated http or https address, split into the parts the pipeline uses."""

    scheme: str
    host: Host
    port: int | None
    path: str
    query: str

    def __post_init__(self) -> None:
        if self.scheme not in ALLOWED_SCHEMES:
            raise InvalidValueError(f"URL scheme must be http or https, not {self.scheme!r}")
        if self.port is not None and not MIN_PORT <= self.port <= MAX_PORT:
            raise InvalidValueError(f"URL port out of range: {self.port}")
        if not self.path.startswith("/"):
            raise InvalidValueError(f"URL path must start with '/': {self.path!r}")

    @classmethod
    def parse(cls, raw: str) -> Self:
        text = raw.strip()
        if "://" not in text:
            text = f"http://{text}"
        try:
            parts = urlsplit(text)
            port = parts.port
        except ValueError as error:
            raise InvalidValueError(f"malformed URL {raw!r}") from error
        if not parts.hostname:
            raise InvalidValueError(f"URL has no host: {raw!r}")
        return cls(
            scheme=parts.scheme.lower(),
            host=_parse_host(parts.hostname),
            port=port,
            path=parts.path or "/",
            query=parts.query,
        )

    @property
    def domain_name(self) -> DomainName | None:
        return self.host if isinstance(self.host, DomainName) else None

    def defanged(self) -> str:
        host_text = self._host_text().replace(".", "[.]")
        return f"{self.scheme.replace('http', 'hxxp', 1)}://{host_text}{self._port_text()}{self._path_and_query()}"

    @override
    def __str__(self) -> str:
        return f"{self.scheme}://{self._host_text()}{self._port_text()}{self._path_and_query()}"

    def _host_text(self) -> str:
        return f"[{self.host}]" if isinstance(self.host, ipaddress.IPv6Address) else str(self.host)

    def _port_text(self) -> str:
        return f":{self.port}" if self.port is not None else ""

    def _path_and_query(self) -> str:
        return f"{self.path}?{self.query}" if self.query else self.path


def _parse_host(hostname: str) -> Host:
    try:
        return ipaddress.ip_address(hostname)
    except ValueError:
        return DomainName.parse(hostname)
