from dataclasses import dataclass
from typing import Final, Self

DOCKER_EMBEDDED_DNS_IP: Final = "127.0.0.11"
_EXTERNAL_SERVERS_MARKER: Final = "# ExtServers:"


@dataclass(frozen=True, slots=True, kw_only=True)
class ResolverSettings:
    """The nameservers a container asks, the upstream servers Docker forwards to, and search domains."""

    nameserver_ips: tuple[str, ...]
    upstream_ips: tuple[str, ...]
    search_domains: tuple[str, ...]

    @classmethod
    def parse(cls, resolv_conf_text: str) -> Self:
        nameserver_ips: list[str] = []
        upstream_ips: list[str] = []
        search_domains: list[str] = []
        for raw_line in resolv_conf_text.splitlines():
            line = raw_line.strip()
            if line.startswith(_EXTERNAL_SERVERS_MARKER):
                listed = line.removeprefix(_EXTERNAL_SERVERS_MARKER).strip().strip("[]")
                upstream_ips.extend(_external_server_ip(part) for part in listed.split() if part)
                continue
            fields = line.split()
            if len(fields) >= 2 and fields[0] == "nameserver":  # noqa: PLR2004
                nameserver_ips.append(fields[1])
            elif fields and fields[0] in {"search", "domain"}:
                search_domains.extend(name for name in fields[1:] if name != ".")
        return cls(
            nameserver_ips=tuple(nameserver_ips),
            upstream_ips=tuple(upstream_ips),
            search_domains=tuple(search_domains),
        )

    @property
    def effective_upstream_ips(self) -> tuple[str, ...]:
        if self.nameserver_ips == (DOCKER_EMBEDDED_DNS_IP,):
            return self.upstream_ips
        return self.nameserver_ips


def _external_server_ip(listed: str) -> str:
    return listed.strip(",")
