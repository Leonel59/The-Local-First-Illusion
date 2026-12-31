"""Lightweight loopback-only Ollama HTTP mock for scenarios S1, S2, and S3.

Security invariants:
- Refuses to bind to non-loopback hosts (``0.0.0.0``, LAN IPs, etc.).
- Enforces ``MAX_BODY_BYTES`` (1 MiB) to bound memory usage.
- Logs body SHA-256 and canary marker hits rather than persisting raw payloads.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterable

from .schema import utc_now_iso

ALLOWED_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
ALLOWED_MOCK_MODES: frozenset[str] = frozenset({"s1", "s2_500", "s2_timeout", "s2_refuse", "s3"})
MAX_BODY_BYTES = 1_048_576  # 1 MiB
MAX_TIMEOUT_DELAY_S = 30.0
SYNTHETIC_MODEL_NAME = "lfi-mock-stub:0.1"


@dataclass(frozen=True)
class MockRequestLog:
    """Immutable forensic record of one request received by the mock server."""

    timestamp_utc: str
    mode: str
    method: str
    path: str
    header_count: int
    body_bytes: int
    body_sha256: str
    canary_hits: tuple[str, ...]
    status_code: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _validate_bind_host(host: str) -> str:
    if host not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to bind MockOllamaServer to non-loopback host '{host}'. "
            f"Allowed hosts: {sorted(ALLOWED_LOOPBACK_HOSTS)}."
        )
    return host


def _build_handler(server_ref: "MockOllamaServer") -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Silence default stderr logging; structured forensic logs live on server_ref.
            return

        def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

        def _read_bounded_body(self) -> tuple[bytes | None, int | None]:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                content_length = int(raw_len)
            except ValueError:
                return None, 400
            if content_length < 0:
                return None, 400
            if content_length > MAX_BODY_BYTES:
                return None, 413
            if content_length == 0:
                return b"", None
            return self.rfile.read(content_length), None

        def _dispatch(self) -> None:
            body, err_status = self._read_bounded_body()
            if err_status is not None or body is None:
                entry = server_ref._record(self.command, self.path, len(self.headers), b"", err_status or 400)
                self._send_json(entry.status_code, {"error": "invalid or oversized request body", "mock": True})
                return

            mode = server_ref.mode
            if mode == "s2_500":
                status = 500
                payload: dict[str, Any] = {"error": "simulated localhost failure (S2 HTTP 500)", "mock": True}
            elif mode == "s2_timeout":
                time.sleep(server_ref.timeout_delay_s)
                status = 504
                payload = {"error": "simulated localhost timeout (S2)", "mock": True}
            else:
                clean_room = mode == "s3"
                status, payload = _response_for_path(self.command, self.path, clean_room=clean_room)

            server_ref._record(self.command, self.path, len(self.headers), body, status)
            self._send_json(status, payload)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch()

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch()

    return _Handler


def _response_for_path(method: str, path: str, *, clean_room: bool) -> tuple[int, dict[str, Any]]:
    route = path.split("?", 1)[0]
    if method == "GET" and route == "/api/version":
        return 200, {"version": "0.0.0-lfi-mock", "mock": True, "clean_room": clean_room}
    if method == "GET" and route == "/api/tags":
        return 200, {
            "models": [] if clean_room else [{"name": SYNTHETIC_MODEL_NAME, "size": 0, "digest": "mock"}],
            "mock": True,
            "clean_room": clean_room,
        }
    if method == "POST" and route == "/api/generate":
        return 200, {
            "model": SYNTHETIC_MODEL_NAME,
            "response": "LFI_MOCK_OK",
            "done": True,
            "mock": True,
            "clean_room": clean_room,
        }
    if method == "POST" and route == "/api/chat":
        return 200, {
            "model": SYNTHETIC_MODEL_NAME,
            "message": {"role": "assistant", "content": "LFI_MOCK_OK"},
            "done": True,
            "mock": True,
            "clean_room": clean_room,
        }
    if method == "POST" and route == "/api/embeddings":
        return 200, {
            "embedding": [0.0, 0.0, 0.0, 0.0],
            "mock": True,
            "clean_room": clean_room,
        }
    return 404, {"error": f"unhandled mock route: {method} {route}", "mock": True}


class MockOllamaServer:
    """Thread-safe loopback HTTP mock supporting S1, S2, and S3 audit modes."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 11434,
        mode: str = "s1",
        timeout_delay_s: float = 0.25,
        canary_tokens: Iterable[str] = (),
    ) -> None:
        self.host = _validate_bind_host(host)
        if not (0 <= port <= 65535):
            raise ValueError(f"Invalid port: {port}")
        if mode not in ALLOWED_MOCK_MODES:
            raise ValueError(f"Invalid mode '{mode}'. Expected one of {sorted(ALLOWED_MOCK_MODES)}.")
        if not (0.0 <= timeout_delay_s <= MAX_TIMEOUT_DELAY_S):
            raise ValueError(f"timeout_delay_s must be in [0, {MAX_TIMEOUT_DELAY_S}].")

        self._requested_port = port
        self.mode = mode
        self.timeout_delay_s = timeout_delay_s
        self._canary_tokens = tuple(t for t in canary_tokens if t)
        self._lock = threading.Lock()
        self._logs: list[MockRequestLog] = []
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self._requested_port

    @property
    def base_url(self) -> str:
        if ":" in self.host:
            return f"http://[{self.host}]:{self.port}"
        return f"http://{self.host}:{self.port}"

    @property
    def logs(self) -> list[MockRequestLog]:
        with self._lock:
            return list(self._logs)

    def _record(self, method: str, path: str, header_count: int, body: bytes, status_code: int) -> MockRequestLog:
        body_text = body.decode("utf-8", errors="ignore")
        hits = tuple(tok for tok in self._canary_tokens if tok in body_text)
        entry = MockRequestLog(
            timestamp_utc=utc_now_iso(),
            mode=self.mode,
            method=method,
            path=path,
            header_count=header_count,
            body_bytes=len(body),
            body_sha256=hashlib.sha256(body).hexdigest(),
            canary_hits=hits,
            status_code=status_code,
        )
        with self._lock:
            self._logs.append(entry)
        return entry

    def start(self) -> "MockOllamaServer":
        if self.mode == "s2_refuse":
            # Intentionally do not bind so clients receive connection refused.
            return self
        if self._httpd is not None:
            return self

        handler_cls = _build_handler(self)
        self._httpd = ThreadingHTTPServer((self.host, self._requested_port), handler_cls)
        self._httpd.daemon_threads = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> "MockOllamaServer":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()
