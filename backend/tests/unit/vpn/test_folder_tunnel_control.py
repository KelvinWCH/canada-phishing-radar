from pathlib import Path

from phishing_radar.vpn.folder_tunnel_control import FolderTunnelControl
from phishing_radar.vpn.models.vpn_exit import TunnelState


def test_a_request_is_written_as_one_word_the_sidecar_can_compare(tmp_path: Path) -> None:
    FolderTunnelControl(tmp_path).request_state(TunnelState.DOWN)

    assert (tmp_path / "request").read_text(encoding="ascii") == "down\n"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["request"]


def test_the_state_the_sidecar_wrote_is_read_back(tmp_path: Path) -> None:
    (tmp_path / "state").write_text("up\n", encoding="ascii")

    assert FolderTunnelControl(tmp_path).find_state() is TunnelState.UP


def test_no_state_file_means_no_answer(tmp_path: Path) -> None:
    assert FolderTunnelControl(tmp_path).find_state() is None


def test_an_unexpected_state_counts_as_no_answer(tmp_path: Path) -> None:
    (tmp_path / "state").write_text("sideways\n", encoding="ascii")

    assert FolderTunnelControl(tmp_path).find_state() is None
