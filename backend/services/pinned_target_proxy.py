"""Loopback-only HTTP proxy that connects one authorized origin to one IP."""

from __future__ import annotations

import http.client
import logging
import select
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, urlunsplit

from utils.ssrf_guard import SSRFValidationError, ValidatedTarget, _canonical_host

logger = logging.getLogger(__name__)
_MAX_REQUEST_BODY = 10 * 1024 * 1024
_HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


class PinnedTargetProxy:
    """Proxy ZAP requests only to the already validated address."""

    def __init__(self, target: ValidatedTarget):
        self.target = target
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return "127.0.0.1"

    @property
    def port(self) -> int:
        if self.server is None:
            raise RuntimeError("Pinned target proxy is not running.")
        return int(self.server.server_address[1])

    def __enter__(self) -> PinnedTargetProxy:
        proxy = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_CONNECT(self):
                proxy._handle_connect(self)

            def do_GET(self):
                proxy._handle_http(self)

            def do_HEAD(self):
                proxy._handle_http(self)

            def do_POST(self):
                proxy._handle_http(self)

            def do_PUT(self):
                proxy._handle_http(self)

            def do_PATCH(self):
                proxy._handle_http(self)

            def do_DELETE(self):
                proxy._handle_http(self)

            def do_OPTIONS(self):
                proxy._handle_http(self)

            def do_TRACE(self):
                proxy._handle_http(self)

            def log_message(self, _format, *_args):
                return

        class Server(ThreadingHTTPServer):
            allow_reuse_address = True
            daemon_threads = True

        self.server = Server((self.host, 0), Handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            name="secureflow-pinned-target-proxy",
            daemon=True,
        )
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
        if self.thread is not None:
            self.thread.join(timeout=5)

    def _parse_authority(self, authority: str, default_port: int) -> tuple[str, int]:
        parsed = urlsplit(f"//{authority}")
        if parsed.username is not None or parsed.password is not None or not parsed.hostname:
            raise SSRFValidationError("Proxy request has an invalid destination.")
        try:
            hostname = _canonical_host(parsed.hostname)
            port = parsed.port or default_port
        except ValueError as exc:
            raise SSRFValidationError("Proxy request has an invalid destination.") from exc
        if hostname != self.target.hostname or port != self.target.port:
            raise SSRFValidationError("Proxy request is outside the authorized target origin.")
        return hostname, port

    def _connect_pinned(self, port: int) -> socket.socket:
        if port != self.target.port:
            raise SSRFValidationError("Proxy request is outside the authorized target origin.")
        return socket.create_connection((self.target.address, port), timeout=30)

    def _http_connection(self, port: int) -> http.client.HTTPConnection:
        if port != self.target.port:
            raise SSRFValidationError("Proxy request is outside the authorized target origin.")
        return http.client.HTTPConnection(self.target.address, port, timeout=30)

    def _handle_connect(self, handler: BaseHTTPRequestHandler) -> None:
        try:
            if self.target.scheme != "https":
                raise SSRFValidationError("CONNECT is not allowed for this target origin.")
            self._parse_authority(handler.path, 443)
            upstream = self._connect_pinned(self.target.port)
        except (OSError, ValueError) as exc:
            self._send_error(handler, 403 if isinstance(exc, ValueError) else 502)
            return

        try:
            handler.send_response(200, "Connection Established")
            handler.end_headers()
            handler.wfile.flush()
            self._relay(handler.connection, upstream)
        except OSError:
            logger.debug("Pinned HTTPS tunnel ended.")
        finally:
            upstream.close()
            handler.close_connection = True

    def _handle_http(self, handler: BaseHTTPRequestHandler) -> None:
        try:
            parsed = urlsplit(handler.path)
            if parsed.scheme.lower() != self.target.scheme or not parsed.hostname:
                raise SSRFValidationError("Proxy request is outside the authorized target origin.")
            hostname, port = self._parse_authority(
                parsed.netloc,
                443 if parsed.scheme.lower() == "https" else 80,
            )
            if parsed.scheme.lower() != "http":
                raise SSRFValidationError("HTTPS targets must use CONNECT.")
            transfer_encoding = handler.headers.get("Transfer-Encoding")
            if transfer_encoding:
                raise SSRFValidationError("Chunked proxy requests are not supported.")
            content_length = int(handler.headers.get("Content-Length", "0"))
            if content_length < 0 or content_length > _MAX_REQUEST_BODY:
                self._send_error(handler, 413)
                return
            body = handler.rfile.read(content_length) if content_length else None
        except (ValueError, SSRFValidationError):
            self._send_error(handler, 403)
            return

        request_path = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
        headers = {
            key: value
            for key, value in handler.headers.items()
            if key.lower() not in _HOP_BY_HOP_HEADERS | {"host"}
        }
        is_ipv6 = ":" in hostname
        host_header = f"[{hostname}]" if is_ipv6 else hostname
        default_port = 443 if self.target.scheme == "https" else 80
        headers["Host"] = host_header if port == default_port else f"{host_header}:{port}"
        headers["Connection"] = "close"

        upstream = self._http_connection(port)
        try:
            upstream.request(handler.command, request_path, body=body, headers=headers)
            response = upstream.getresponse()
            handler.send_response(response.status, response.reason)
            for key, value in response.getheaders():
                if key.lower() not in _HOP_BY_HOP_HEADERS:
                    handler.send_header(key, value)
            handler.send_header("Connection", "close")
            handler.end_headers()
            while chunk := response.read(64 * 1024):
                handler.wfile.write(chunk)
            handler.wfile.flush()
        except (OSError, http.client.HTTPException, ValueError) as exc:
            logger.debug("Pinned HTTP request failed (%s)", type(exc).__name__)
            if not handler.wfile.closed:
                self._send_error(handler, 502)
        finally:
            upstream.close()
            handler.close_connection = True

    @staticmethod
    def _send_error(handler: BaseHTTPRequestHandler, status: int) -> None:
        try:
            handler.send_error(status)
        except OSError:
            pass

    @staticmethod
    def _relay(client: socket.socket, upstream: socket.socket) -> None:
        sockets = {client, upstream}
        while sockets:
            readable, _, _ = select.select(sockets, [], [], 120)
            if not readable:
                return
            for source in readable:
                destination = upstream if source is client else client
                try:
                    data = source.recv(64 * 1024)
                except OSError:
                    data = b""
                if data:
                    destination.sendall(data)
                else:
                    sockets.remove(source)
                    try:
                        destination.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
