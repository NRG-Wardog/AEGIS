"""HTTP plumbing: the bounded local server, safe responses and request framing."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from aegis_limits import MAX_STUDIO_BODY
from generic_policy import strict_json

HOST = "127.0.0.1"
MAX_BODY_BYTES = MAX_STUDIO_BODY
MAX_CONCURRENT_REQUESTS = 12
REQUEST_TIMEOUT_SECONDS = 8
BUSY_SEND_TIMEOUT_SECONDS = 0.5
BUSY_RESPONSE = (
    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
)

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
}


class BadRequest(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class LocalServer(ThreadingHTTPServer):
    """Threaded server that answers 503 at once when every slot is busy."""

    daemon_threads = True
    request_queue_size = 16

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(MAX_CONCURRENT_REQUESTS)
        super().__init__(*args, **kwargs)

    def process_request(self, request, address):
        if not self.slots.acquire(False):
            try:
                request.settimeout(BUSY_SEND_TIMEOUT_SECONDS)
                request.sendall(BUSY_RESPONSE)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            self.slots.release()


class StudioRequestHandler(BaseHTTPRequestHandler):
    server_version = "PolicyChatbot"
    sys_version = ""

    def setup(self):
        super().setup()
        self.connection.settimeout(REQUEST_TIMEOUT_SECONDS)

    def log_message(self, format, *args) -> None:
        # Request line and status only; bodies (policy text, answers) are never logged.
        if not getattr(self.server, "quiet", False):
            super().log_message(format, *args)

    # --- responses ---------------------------------------------------------------

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, payload: dict) -> None:
        self._send(status, json.dumps(payload).encode("utf-8"), "application/json")

    def _send_unauthorized(self) -> None:
        self._drain_body()
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="AEGIS Policy Studio"')
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    # --- requests ----------------------------------------------------------------

    def _origins(self) -> set[str]:
        port = self.server.server_address[1]
        return {f"{HOST}:{port}", f"localhost:{port}"}

    def _drain_body(self) -> None:
        """Consume a bounded unread request body before answering early.

        Without this the client can be still writing when the connection is
        closed, which Windows reports as an aborted connection instead of the
        intended 4xx response.
        """
        lengths = self.headers.get_all("Content-Length", [])
        if self.headers.get("Transfer-Encoding") or len(lengths) != 1:
            return
        try:
            length = int(lengths[0])
        except ValueError:
            return
        if 0 <= length <= MAX_BODY_BYTES:
            try:
                self.rfile.read(length)
            except OSError:
                pass

    def _reject(self, status: int, message: str) -> None:
        """Refuse a request whose body has not been read yet."""
        self._drain_body()
        raise BadRequest(status, message)

    def _check_host(self) -> None:
        # Blocks DNS-rebinding: only requests addressed to this local server are served.
        if self.headers.get("Host", "") not in self._origins():
            self._reject(403, "forbidden host")

    def _read_json(self) -> dict:
        if (
            self.headers.get("Transfer-Encoding")
            or len(self.headers.get_all("Content-Length", [])) != 1
        ):
            raise BadRequest(400, "ambiguous request framing")
        origin = self.headers.get("Origin")
        if origin is not None and origin.removeprefix("http://") not in self._origins():
            self._reject(403, "forbidden origin")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise BadRequest(411, "Content-Length required") from None
        if length < 0 or length > MAX_BODY_BYTES:
            raise BadRequest(413, "request body too large")
        content_type = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if content_type != "application/json":
            # Drain the already bounded body before answering; otherwise the
            # client can see a TCP reset instead of the 415.
            self.rfile.read(length)
            raise BadRequest(415, "Content-Type must be application/json")
        try:
            body = strict_json(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise BadRequest(400, "body must be valid JSON") from None
        if not isinstance(body, dict):
            raise BadRequest(400, "body must be a JSON object")
        return body
