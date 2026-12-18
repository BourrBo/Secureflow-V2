from __future__ import annotations

import ipaddress
import os
import re
import tempfile
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import HTTPException
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from services.rate_limit_service import enforce_rate_limits, ip_rate_limit

_UPLOAD_PATH = re.compile(r"^/api/(?:sast|iac|sca|secrets)/scan-local$")
_DEFAULT_REQUEST_BODY_MB = int(os.getenv("MAX_REQUEST_BODY_MB", "10"))
_UPLOAD_ZIP_MB = int(os.getenv("MAX_UPLOAD_ZIP_MB", "200"))
_DEFAULT_UPLOAD_REQUEST_MB = int(
    os.getenv("MAX_UPLOAD_REQUEST_MB", str(_UPLOAD_ZIP_MB + 5))
)


class RequestBodyTooLarge(Exception):
    pass


class ClientDisconnected(Exception):
    pass


class RateLimitMiddleware:
    """Shared IP throttling and bounded request buffering for every ASGI route."""

    def __init__(
        self,
        app,
        *,
        request_body_limit_bytes: int | None = None,
        upload_body_limit_bytes: int | None = None,
        trusted_proxy_cidrs: str | None = None,
    ):
        self.app = app
        self.request_body_limit_bytes = (
            request_body_limit_bytes
            if request_body_limit_bytes is not None
            else _DEFAULT_REQUEST_BODY_MB * 1024 * 1024
        )
        self.upload_body_limit_bytes = (
            upload_body_limit_bytes
            if upload_body_limit_bytes is not None
            else _DEFAULT_UPLOAD_REQUEST_MB * 1024 * 1024
        )
        if self.request_body_limit_bytes <= 0 or self.upload_body_limit_bytes <= 0:
            raise ValueError("Request body limits must be positive")

        configured_proxies = (
            os.getenv("TRUSTED_PROXY_CIDRS", "")
            if trusted_proxy_cidrs is None
            else trusted_proxy_cidrs
        )
        try:
            self.trusted_proxies = tuple(
                ipaddress.ip_network(value.strip(), strict=False)
                for value in configured_proxies.split(",")
                if value.strip()
            )
        except ValueError as exc:
            raise ValueError("TRUSTED_PROXY_CIDRS contains an invalid CIDR") from exc

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        if scope.get("path") != "/health":
            try:
                client_ip = self._client_ip(scope)
                await run_in_threadpool(
                    enforce_rate_limits, [ip_rate_limit(client_ip)]
                )
            except HTTPException as exc:
                response = JSONResponse(
                    {"detail": exc.detail},
                    status_code=exc.status_code,
                    headers=exc.headers,
                )
                await response(scope, receive, send)
                return

        body_limit = self._body_limit(scope.get("path", ""))
        declared_length = self._content_length(scope)
        if declared_length == -1:
            response = JSONResponse(
                {"detail": "Invalid Content-Length"},
                status_code=400,
            )
            await response(scope, receive, send)
            return
        if declared_length is not None and declared_length > body_limit:
            await self._body_too_large(scope, receive, send, body_limit)
            return

        try:
            with tempfile.SpooledTemporaryFile(max_size=1024 * 1024) as body_file:
                body_size = await self._buffer_request_body(
                    receive, body_file, body_limit
                )
                body_file.seek(0)
                replay_receive = self._replay_body(body_file, body_size, receive)
                await self.app(scope, replay_receive, send)
        except ClientDisconnected:
            return
        except RequestBodyTooLarge:
            await self._body_too_large(scope, receive, send, body_limit)

    def _body_limit(self, path: str) -> int:
        if _UPLOAD_PATH.fullmatch(path):
            return self.upload_body_limit_bytes
        return self.request_body_limit_bytes

    @staticmethod
    def _content_length(scope) -> int | None:
        values = [
            value.decode("ascii", errors="ignore").strip()
            for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]
        if not values:
            return None
        if len(set(values)) != 1 or not values[0].isdigit():
            return -1
        return int(values[0])

    async def _buffer_request_body(self, receive, body_file, body_limit: int) -> int:
        body_size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                raise ClientDisconnected
            if message["type"] != "http.request":
                continue
            chunk = message.get("body", b"")
            body_size += len(chunk)
            if body_size > body_limit:
                raise RequestBodyTooLarge
            body_file.write(chunk)
            if not message.get("more_body", False):
                return body_size

    @staticmethod
    def _replay_body(
        body_file, body_size: int, receive
    ) -> Callable[[], Awaitable[dict[str, Any]]]:
        sent_empty_body = False

        async def replay():
            nonlocal sent_empty_body
            if body_file.tell() < body_size:
                chunk = body_file.read(min(64 * 1024, body_size - body_file.tell()))
                return {
                    "type": "http.request",
                    "body": chunk,
                    "more_body": body_file.tell() < body_size,
                }
            if body_size == 0 and not sent_empty_body:
                sent_empty_body = True
                return {"type": "http.request", "body": b"", "more_body": False}
            return await receive()

        return replay

    async def _body_too_large(self, scope, receive, send, body_limit: int) -> None:
        limit_mb = max(1, body_limit // (1024 * 1024))
        response = JSONResponse(
            {"detail": f"Request body exceeds the {limit_mb} MB limit"},
            status_code=413,
        )
        await response(scope, receive, send)

    def _client_ip(self, scope) -> str:
        client = scope.get("client")
        peer = self._parse_ip(str(client[0])) if client else None
        if peer is None:
            return "unknown"
        if not any(peer in network for network in self.trusted_proxies):
            return str(peer)

        forwarded_values = [
            value.decode("latin-1")
            for name, value in scope.get("headers", [])
            if name.lower() == b"x-forwarded-for"
        ]
        if not forwarded_values:
            return str(peer)
        forwarded = ",".join(forwarded_values).split(",")
        chain = [self._parse_ip(value.strip()) for value in forwarded]
        if any(address is None for address in chain):
            return str(peer)

        current = peer
        for address in reversed(chain):
            if not any(current in network for network in self.trusted_proxies):
                break
            current = address
        return str(current)

    @staticmethod
    def _parse_ip(value: str):
        try:
            return ipaddress.ip_address(value)
        except ValueError:
            return None
