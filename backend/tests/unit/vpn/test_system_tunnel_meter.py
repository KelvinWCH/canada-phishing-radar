from pathlib import Path

import pytest

from phishing_radar.common.models.errors import ConfigurationError
from phishing_radar.vpn.system_tunnel_meter import SystemTunnelMeter


def _write_counter(interfaces_folder: Path, text: str) -> None:
    statistics_folder = interfaces_folder / "wg0" / "statistics"
    statistics_folder.mkdir(parents=True)
    (statistics_folder / "rx_bytes").write_text(text, encoding="ascii")


def test_reads_the_tunnel_counter(tmp_path: Path) -> None:
    _write_counter(tmp_path, "123456789\n")

    meter = SystemTunnelMeter(interfaces_folder=tmp_path, tunnel_interface_name="wg0")

    assert meter.read_received_bytes() == 123_456_789


def test_a_missing_tunnel_or_unreadable_counter_reads_as_none(tmp_path: Path) -> None:
    assert (
        SystemTunnelMeter(interfaces_folder=tmp_path, tunnel_interface_name="wg0").read_received_bytes()
        is None
    )
    _write_counter(tmp_path, "not a number")
    assert (
        SystemTunnelMeter(interfaces_folder=tmp_path, tunnel_interface_name="wg0").read_received_bytes()
        is None
    )


@pytest.mark.parametrize("name", ["", "../etc", "wg0/statistics", "a" * 16, ".."])
def test_refuses_names_that_are_not_interface_names(tmp_path: Path, name: str) -> None:
    with pytest.raises(ConfigurationError):
        SystemTunnelMeter(interfaces_folder=tmp_path, tunnel_interface_name=name)
