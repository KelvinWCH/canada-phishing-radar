import threading
from types import TracebackType
from typing import Self

from websockets.exceptions import ConnectionClosed
from websockets.sync.server import ServerConnection, serve


class ReplayServer:
    """Serves on 127.0.0.1 from a background thread; connection number ``n`` receives ``sessions[n]``."""

    def __init__(self, sessions: list[list[str]]) -> None:
        self._sessions = sessions
        self._lock = threading.Lock()
        self._connection_count = 0
        self._user_agents: list[str] = []
        self._server = serve(self._handle, "127.0.0.1", 0, compression=None)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        port: int = self._server.socket.getsockname()[1]
        return f"ws://127.0.0.1:{port}/"

    @property
    def connection_count(self) -> int:
        with self._lock:
            return self._connection_count

    @property
    def user_agents(self) -> list[str]:
        with self._lock:
            return list(self._user_agents)

    def close(self) -> None:
        self._server.shutdown()
        self._thread.join(timeout=5)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    def _handle(self, connection: ServerConnection) -> None:
        with self._lock:
            session_number = self._connection_count
            self._connection_count += 1
            if connection.request is not None:
                self._user_agents.append(connection.request.headers.get("User-Agent", ""))
        messages = self._sessions[session_number] if session_number < len(self._sessions) else []
        is_last_session = session_number >= len(self._sessions) - 1
        try:
            for message in messages:
                connection.send(message)
            if is_last_session:
                for _ in connection:
                    pass
        except ConnectionClosed:
            return
