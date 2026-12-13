#!/usr/bin/env python3
"""Creates Phishing Radar's VPN secrets from the user's Mullvad WireGuard config without printing any values.

Runs on the Jetson host with its system Python (3.10, standard library only):

    python3 -I deploy/jetson/scripts/create_secrets.py

It reads the WireGuard [Interface] section of a Mullvad config: Phishing Radar's own, saved as
secrets/mullvad-wg0.conf, when that file exists, otherwise the one other-app already uses (only read). It
writes the private key and the tunnel's IPv4 address to secrets/wireguard.env, which compose hands to the
VPN sidecar as a read-only secret file. That file is mode 640: the sidecar's root has no
CAP_DAC_OVERRIDE and reads it through the group compose adds. Output names the config used and says "ok"
or "missing" for each secret, never a value.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import sys
import tempfile
from pathlib import Path

OTHER_APP_WIREGUARD_CONFIG_PATH = Path.home() / "apps" / "other-app" / "mullvad" / "wg0.conf"
OWN_WIREGUARD_CONFIG_NAME = "mullvad-wg0.conf"
DEFAULT_SECRETS_FOLDER = Path(__file__).resolve().parents[3] / "secrets"
SECRET_FILE_MODE = 0o640
OWNER_ONLY_FOLDER_MODE = 0o700


def read_interface_settings(config_path: Path) -> dict[str, str]:
    """Return the key/value pairs of the [Interface] section; values are never printed."""
    settings: dict[str, str] = {}
    section = ""
    for raw_line in config_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if section != "interface" or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        settings[key] = f"{settings[key]},{value}" if key in settings and key == "address" else value
    return settings


def ipv4_addresses_of(address_value: str) -> str | None:
    """Keep only the IPv4 interface addresses: the project's Docker networks have IPv6 turned off."""
    kept: list[str] = []
    for part in address_value.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            interface = ipaddress.ip_interface(part)
        except ValueError:
            return None
        if interface.version == 4:
            kept.append(str(interface))
    return ",".join(kept) if kept else None


def is_wireguard_key(value: str) -> bool:
    """A WireGuard key is 32 bytes in standard base64: 43 characters and one '=' of padding."""
    alphabet = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
    return len(value) == 44 and value.endswith("=") and set(value[:-1]) <= alphabet


def write_secret_file(path: Path, text: str) -> None:
    """Write a mode-640 file through a fresh temporary file, then replace any previous version atomically."""
    file_descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        with os.fdopen(file_descriptor, "w", encoding="utf-8") as file:
            file.write(text)
        os.chmod(temporary_name, SECRET_FILE_MODE)
        os.replace(temporary_name, path)
    except BaseException:
        Path(temporary_name).unlink(missing_ok=True)
        raise


def choose_wireguard_config(secrets_folder: Path) -> Path:
    """Phishing Radar's own Mullvad config when the user saved one, otherwise other-app's."""
    own_config_path = secrets_folder / OWN_WIREGUARD_CONFIG_NAME
    return own_config_path if own_config_path.is_file() else OTHER_APP_WIREGUARD_CONFIG_PATH


def env_file_text(private_key: str, addresses: str) -> str:
    """Environment file for the VPN sidecars: the WireGuard key and the tunnel's IPv4 address."""
    return f"WIREGUARD_PRIVATE_KEY={private_key}\nWIREGUARD_ADDRESSES={addresses}\n"


def main() -> int:
    """Create or refresh every secret file and report each one as ok or missing."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--wireguard-config",
        type=Path,
        default=None,
        help=f"default: secrets/{OWN_WIREGUARD_CONFIG_NAME} if it exists, else other-app's config",
    )
    parser.add_argument("--secrets-folder", type=Path, default=DEFAULT_SECRETS_FOLDER)
    arguments = parser.parse_args()

    os.umask(0o077)
    secrets_folder: Path = arguments.secrets_folder
    secrets_folder.mkdir(mode=OWNER_ONLY_FOLDER_MODE, parents=True, exist_ok=True)
    os.chmod(secrets_folder, OWNER_ONLY_FOLDER_MODE)

    config_path: Path = arguments.wireguard_config or choose_wireguard_config(secrets_folder)
    if config_path == secrets_folder / OWN_WIREGUARD_CONFIG_NAME:
        print(f"wireguard config: Phishing Radar's own ({OWN_WIREGUARD_CONFIG_NAME})")
    elif config_path == OTHER_APP_WIREGUARD_CONFIG_PATH:
        print("wireguard config: other-app's (read only)")
    else:
        print("wireguard config: given on the command line")
    settings = read_interface_settings(config_path) if config_path.is_file() else {}
    private_key = settings.get("privatekey", "")
    addresses = ipv4_addresses_of(settings.get("address", "")) or ""
    has_private_key = is_wireguard_key(private_key)
    has_addresses = bool(addresses)
    print(f"wireguard_private_key: {'ok' if has_private_key else 'missing'}")
    print(f"wireguard_addresses: {'ok' if has_addresses else 'missing'}")
    if not (has_private_key and has_addresses):
        return 1

    write_secret_file(secrets_folder / "wireguard.env", env_file_text(private_key, addresses))
    print("wireguard.env: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
