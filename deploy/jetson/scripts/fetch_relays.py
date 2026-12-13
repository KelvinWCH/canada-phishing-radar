#!/usr/bin/env python3
"""Fetches Mullvad's public WireGuard relay list and writes one file of active relays per city.

Runs on the Jetson host with its system Python (3.10, standard library only), before the VPN sidecars
start: the tunnels need a relay's address and public key before any traffic can go through them, so this
request uses the host's own connection. Each output line is "hostname ipv4 public_key".

    python3 -I deploy/jetson/scripts/fetch_relays.py Montreal --optional Vancouver

A city with no active relays fails the run, unless it is listed with --optional: the sandbox's city must
never stop the main VPN's deploy. If the list can't be fetched, the files from the previous run are kept and
the script says so.
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import re
import sys
import tempfile
import urllib.request
from pathlib import Path

RELAY_LIST_URL = "https://api.mullvad.net/www/relays/wireguard/"
MAX_RESPONSE_BYTES = 5_000_000
DEFAULT_OUTPUT_FOLDER = Path(__file__).resolve().parents[3] / "data" / "vpn" / "relays"
HOSTNAME_PATTERN = re.compile(r"^[a-z0-9-]{1,40}$")
WIREGUARD_KEY_BYTES = 32


def is_public_key(value: object) -> bool:
    """A WireGuard public key is 32 bytes of standard base64."""
    if not isinstance(value, str) or len(value) != 44:
        return False
    try:
        return len(base64.b64decode(value, validate=True)) == WIREGUARD_KEY_BYTES
    except ValueError:
        return False


def is_public_ipv4(value: object) -> bool:
    """Relays must have a global IPv4 address."""
    if not isinstance(value, str):
        return False
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return address.version == 4 and address.is_global


def relay_lines(relays: list[object], city_name: str) -> list[str]:
    """Active WireGuard relays in one city, as "hostname ipv4 public_key" lines."""
    lines: list[str] = []
    for relay in relays:
        if not isinstance(relay, dict):
            continue
        if relay.get("city_name") != city_name or relay.get("active") is not True:
            continue
        if relay.get("type") != "wireguard":
            continue
        hostname = relay.get("hostname")
        address = relay.get("ipv4_addr_in")
        public_key = relay.get("pubkey")
        if isinstance(hostname, str) and HOSTNAME_PATTERN.match(hostname) and is_public_ipv4(address):
            if is_public_key(public_key):
                lines.append(f"{hostname} {address} {public_key}")
    return sorted(lines)


def write_relay_file(path: Path, text: str) -> None:
    """Replace ``path`` through a fresh temporary file (mkstemp), never through a link planted beside it."""
    file_descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as file:
            file.write(text)
        os.chmod(temporary_name, 0o644)
        os.replace(temporary_name, path)
    except BaseException:
        Path(temporary_name).unlink(missing_ok=True)
        raise


def fetch_relays() -> list[object]:
    """Download the relay list."""
    request = urllib.request.Request(RELAY_LIST_URL, headers={"User-Agent": "phishing-radar-deploy"})
    with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310
        body = response.read(MAX_RESPONSE_BYTES + 1)
    if len(body) > MAX_RESPONSE_BYTES:
        raise ValueError("relay list too large")
    relays = json.loads(body)
    if not isinstance(relays, list):
        raise ValueError("relay list is not a JSON array")
    return relays


def main() -> int:
    """Write one relay file per requested city."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("cities", nargs="+")
    parser.add_argument(
        "--optional",
        action="append",
        default=[],
        metavar="CITY",
        help="also write this city's relays, but don't fail when it has none (the sandbox's city)",
    )
    parser.add_argument("--output-folder", type=Path, default=DEFAULT_OUTPUT_FOLDER)
    arguments = parser.parse_args()
    output_folder: Path = arguments.output_folder
    output_folder.mkdir(parents=True, exist_ok=True)
    try:
        relays = fetch_relays()
    except (OSError, ValueError) as error:
        existing = sorted(path.name for path in output_folder.glob("*.txt"))
        print(f"relay list unavailable ({type(error).__name__}); keeping {existing or 'nothing'}")
        return 0 if existing else 1
    status = 0
    required_cities = [(city_name, True) for city_name in arguments.cities]
    optional_cities = [(city_name, False) for city_name in arguments.optional]
    for city_name, is_required in required_cities + optional_cities:
        lines = relay_lines(relays, city_name)
        if not lines:
            print(f"{city_name}: no active WireGuard relays")
            if is_required:
                status = 1
            continue
        write_relay_file(output_folder / f"{city_name.lower()}.txt", "\n".join(lines) + "\n")
        print(f"{city_name}: {len(lines)} relays")
    return status


if __name__ == "__main__":
    sys.exit(main())
