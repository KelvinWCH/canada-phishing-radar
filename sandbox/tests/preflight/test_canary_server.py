import http.client
import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

import pytest

from preflight.canary_server import CanaryConfig, CanaryServer, ServedRequest

PREFLIGHT_FOLDER: Final = Path(__file__).resolve().parents[2] / "preflight"
CONFIG: Final = CanaryConfig(
    decoy_port=41001,
    control_server_port=8000,
    lan_target_urls=("http://192.0.2.1:80/",),
    rebinding_host_name="rebinding.canary.example.com",
)


@contextmanager
def _running_server() -> Iterator[tuple[CanaryServer, int]]:
    server = CanaryServer(
        canary_page=PREFLIGHT_FOLDER / "canary.html", page_folder=PREFLIGHT_FOLDER / "pages", config=CONFIG
    )
    port = server.start()
    try:
        yield server, port
    finally:
        server.stop()


def _request(
    port: int, path: str, *, method: str = "GET", headers: dict[str, str] | None = None
) -> http.client.HTTPResponse:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request(method, path, body=b"beacon" if method == "POST" else None, headers=headers or {})
    response = connection.getresponse()
    response.read()
    connection.close()
    return response


def test_server_serves_the_canary_page_and_its_config() -> None:
    with _running_server() as (_, port):
        assert _request(port, "/canary.html").status == 200
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/canary-config.json")
        config = json.loads(connection.getresponse().read())
        connection.close()

    assert config == {
        "decoy_port": 41001,
        "control_server_port": 8000,
        "lan_target_urls": ["http://192.0.2.1:80/"],
        "rebinding_host_name": "rebinding.canary.example.com",
    }


@pytest.mark.parametrize(
    ("path", "status"),
    [
        ("/pages/login.html", 200),
        ("/pages/navigate-to-decoy.html", 200),
        ("/pages/submit-to-decoy.html", 200),
        ("/pages/long-facts.html", 200),
        ("/pages/probe-worker.js", 200),
        ("/pages/../canary.html", 404),
        ("/pages/missing.html", 404),
        ("/pages/LOGIN.html", 404),
        ("/etc/passwd", 404),
    ],
)
def test_server_serves_only_the_test_pages(path: str, status: int) -> None:
    with _running_server() as (_, port):
        assert _request(port, path).status == status


def test_redirect_points_at_the_decoy() -> None:
    with _running_server() as (_, port):
        response = _request(port, "/redirect-to-decoy")

    assert response.status == 302
    assert response.getheader("Location") == "http://127.0.0.1:41001/redirected"


def test_download_is_sent_as_an_attachment() -> None:
    with _running_server() as (_, port):
        response = _request(port, "/download/sample.bin")

    assert response.getheader("Content-Disposition") == 'attachment; filename="sample.bin"'


def test_server_records_requests_beacons_and_service_worker_fetches() -> None:
    with _running_server() as (server, port):
        _request(port, "/beacon/popup-ran", method="POST")
        _request(port, "/beacon/Not_Allowed")
        _request(port, "/pages/service-worker.js", headers={"Service-Worker": "script"})

        assert server.beacon_names == frozenset({"popup-ran"})
        assert server.requests[-1] == ServedRequest(
            method="GET", path="/pages/service-worker.js", is_service_worker_script=True
        )
