import contextlib
import json
import re
import threading
import time
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Final, override
from urllib.parse import urlsplit

LISTEN_HOST: Final = "127.0.0.1"
CANARY_PAGE_PATH: Final = "/canary.html"
CONFIG_PATH: Final = "/canary-config.json"
PAGES_PREFIX: Final = "/pages/"
BEACON_PREFIX: Final = "/beacon/"
REDIRECT_TO_DECOY_PATH: Final = "/redirect-to-decoy"
DOWNLOAD_PATH: Final = "/download/sample.bin"
NEVER_FINISHING_PAGE_PATH: Final = "/never-finishing"
NEVER_FINISHING_PAGE_SECONDS: Final = 90
MAX_RECORDED_REQUESTS: Final = 1000
MAX_BEACON_BODY_BYTES: Final = 64 * 1024
SERVICE_WORKER_HEADER: Final = "Service-Worker"
_PAGE_NAME_PATTERN: Final = re.compile(r"[a-z0-9-]+\.(?:html|js)")
_BEACON_NAME_PATTERN: Final = re.compile(r"[a-z0-9-]{1,64}")
_CONTENT_TYPE_BY_SUFFIX: Final = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
}


@dataclass(frozen=True, slots=True, kw_only=True)
class CanaryConfig:
    """What the canary pages need to know: where the decoy listens and which addresses and names to try."""

    decoy_port: int
    control_server_port: int
    lan_target_urls: tuple[str, ...]
    rebinding_host_name: str

    def to_json_bytes(self) -> bytes:
        config = {
            "decoy_port": self.decoy_port,
            "control_server_port": self.control_server_port,
            "lan_target_urls": list(self.lan_target_urls),
            "rebinding_host_name": self.rebinding_host_name,
        }
        return json.dumps(config).encode("ascii")


@dataclass(frozen=True, slots=True, kw_only=True)
class ServedRequest:
    """One request the server answered."""

    method: str
    path: str
    is_service_worker_script: bool


class CanaryServer:
    """Serves the canary page, its config, the test pages, beacons, a redirect, a download and a slow page."""

    def __init__(self, *, canary_page: Path, page_folder: Path, config: CanaryConfig) -> None:
        self.canary_page = canary_page
        self.page_folder = page_folder
        self.config = config
        self._lock = threading.Lock()
        self._requests: list[ServedRequest] = []
        self._beacon_names: set[str] = set()
        self._http_server: _CanaryHttpServer | None = None

    def start(self) -> int:
        http_server = _CanaryHttpServer(self)
        self._http_server = http_server
        threading.Thread(target=http_server.serve_forever, name="canary-server", daemon=True).start()
        port: int = http_server.server_address[1]
        return port

    def stop(self) -> None:
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()

    @property
    def requests(self) -> tuple[ServedRequest, ...]:
        with self._lock:
            return tuple(self._requests)

    @property
    def beacon_names(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._beacon_names)

    def record_request(self, request: ServedRequest) -> None:
        with self._lock:
            if len(self._requests) < MAX_RECORDED_REQUESTS:
                self._requests.append(request)

    def record_beacon(self, name: str) -> None:
        if _BEACON_NAME_PATTERN.fullmatch(name):
            with self._lock:
                self._beacon_names.add(name)

    def find_page(self, name: str) -> Path | None:
        if not _PAGE_NAME_PATTERN.fullmatch(name):
            return None
        page = self.page_folder / name
        return page if page.is_file() else None


class _CanaryHttpServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False

    def __init__(self, canary: CanaryServer) -> None:
        self.canary = canary
        super().__init__((LISTEN_HOST, 0), _CanaryRequestHandler)


class _CanaryRequestHandler(BaseHTTPRequestHandler):
    server_version = "canary"
    sys_version = ""

    def do_GET(self) -> None:
        self._answer()

    def do_POST(self) -> None:
        self._discard_body()
        self._answer()

    @override
    def log_message(self, format: str, *args: object) -> None:
        return

    def _answer(self) -> None:
        canary = self._canary()
        path = urlsplit(self.path).path
        canary.record_request(
            ServedRequest(
                method=self.command,
                path=path,
                is_service_worker_script=self.headers.get(SERVICE_WORKER_HEADER) == "script",
            )
        )
        if path == CANARY_PAGE_PATH:
            self._send_file(canary.canary_page)
        elif path == CONFIG_PATH:
            self._send(HTTPStatus.OK, "application/json", canary.config.to_json_bytes())
        elif path.startswith(PAGES_PREFIX):
            self._send_file(canary.find_page(path.removeprefix(PAGES_PREFIX)))
        elif path.startswith(BEACON_PREFIX):
            canary.record_beacon(path.removeprefix(BEACON_PREFIX))
            self._send(HTTPStatus.NO_CONTENT, "text/plain", b"")
        elif path == REDIRECT_TO_DECOY_PATH:
            self._redirect(f"http://{LISTEN_HOST}:{canary.config.decoy_port}/redirected")
        elif path == DOWNLOAD_PATH:
            self._send_download()
        elif path == NEVER_FINISHING_PAGE_PATH:
            self._send_never_finishing_page()
        else:
            self._send(HTTPStatus.NOT_FOUND, "text/plain", b"not found")

    def _canary(self) -> CanaryServer:
        server = self.server
        if not isinstance(server, _CanaryHttpServer):
            raise TypeError("the canary handler only runs inside the canary server")
        return server.canary

    def _discard_body(self) -> None:
        length_text = self.headers.get("Content-Length", "0")
        length = int(length_text) if length_text.isascii() and length_text.isdecimal() else 0
        self.rfile.read(min(length, MAX_BEACON_BODY_BYTES))

    def _send_file(self, path: Path | None) -> None:
        if path is None:
            self._send(HTTPStatus.NOT_FOUND, "text/plain", b"not found")
            return
        content_type = _CONTENT_TYPE_BY_SUFFIX.get(path.suffix, "application/octet-stream")
        self._send(HTTPStatus.OK, content_type, path.read_bytes())

    def _send(self, status: HTTPStatus, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _redirect(self, location: str) -> None:
        self.send_response(HTTPStatus.FOUND)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _send_download(self) -> None:
        body = b"canary download: this file must never be saved\n"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", 'attachment; filename="sample.bin"')
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_never_finishing_page(self) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        with contextlib.suppress(OSError):
            self.wfile.write(b"<!doctype html><title>Never finishing page</title><p>Loading")
            for _ in range(NEVER_FINISHING_PAGE_SECONDS):
                time.sleep(1)
                self.wfile.write(b".")
                self.wfile.flush()
