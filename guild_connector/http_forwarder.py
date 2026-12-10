"""Asynchronous HTTP forwarding to customer-configured local origins."""

from __future__ import annotations

import asyncio
import re
import ssl
from base64 import b64encode
from collections.abc import AsyncGenerator, Iterable, Sequence
from datetime import UTC, datetime
from http.cookiejar import Cookie, CookieJar, DefaultCookiePolicy
from urllib.request import Request

import httpx

from .method_policy import parse_blocked_methods
from .models import (
    LEGACY_TLS_PROFILE,
    Delivery,
    Destination,
    ProtocolError,
    ProxyResponse,
)
from .protocol import (
    MAX_IN_FLIGHT,
    MAX_STREAM_BYTES,
    MAX_STREAM_CHUNK_BYTES,
    response_body_limit,
)
from .urls import request_url

_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")


class _RejectCookies(DefaultCookiePolicy):
    def set_ok(self, cookie: Cookie, request: Request) -> bool:
        # A pooled client must not retain authentication state between callers.
        return False


def _client(verify: bool | ssl.SSLContext) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        limits=httpx.Limits(max_connections=MAX_IN_FLIGHT),
        verify=verify,
        trust_env=False,
        follow_redirects=False,
        timeout=None,
        cookies=CookieJar(policy=_RejectCookies()),
    )


def _default_trust(ca_file: str | None) -> ssl.SSLContext:
    if ca_file is None:
        return httpx.create_ssl_context(trust_env=False)
    context = ssl.create_default_context()
    context.load_verify_locations(cafile=ca_file)
    return context


def _destination_context(
    destination: Destination, shared_ca: str | None
) -> ssl.SSLContext:
    try:
        context = (
            ssl.create_default_context(cafile=destination.ca_file)
            if destination.ca_file is not None
            else _default_trust(shared_ca)
        )
        if destination.tls_profile == LEGACY_TLS_PROFILE:
            context.verify_flags |= ssl.VERIFY_X509_STRICT
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.maximum_version = ssl.TLSVersion.TLSv1
            context.set_ciphers("AES256-SHA:AES128-SHA:@SECLEVEL=0")
    except (OSError, ValueError) as error:
        raise ProtocolError(
            f"Cannot configure TLS for destination {ascii(destination.id)}. Check the CA file and TLS profile support."
        ) from error
    return context


class HttpForwarder:
    def __init__(
        self,
        *,
        ca_file: str | None = None,
        blocked_methods: Sequence[str] = (),
        destinations: Iterable[Destination] = (),
    ) -> None:
        self._blocked_methods = parse_blocked_methods(blocked_methods)
        self._client = _client(_default_trust(ca_file))
        self._destination_clients = {
            destination: _client(_destination_context(destination, ca_file))
            for destination in destinations
            if destination.has_tls_settings
        }

    async def aclose(self) -> None:
        await asyncio.gather(
            self._client.aclose(),
            *(client.aclose() for client in self._destination_clients.values()),
        )

    async def forward(
        self, destination: Destination, delivery: Delivery
    ) -> ProxyResponse:
        prepared = self._prepare(destination, delivery)
        if isinstance(prepared, ProxyResponse):
            return prepared
        client, url, headers = prepared
        # Redirects are responses; following one here could send credentials to
        # an origin that the customer did not configure for this target.
        async with client.stream(
            delivery.method,
            url,
            content=delivery.body,
            headers=headers,
            timeout=delivery.timeout,
        ) as response:
            result = ProxyResponse(
                delivery.id, response.status_code, dict(response.headers), b""
            )
            limit = response_body_limit(result)
            too_large = ProxyResponse(delivery.id, 502, {}, b"", "response_too_large")
            if limit < 0:
                return too_large
            body = bytearray()
            async for chunk in response.aiter_raw(
                chunk_size=min(MAX_STREAM_CHUNK_BYTES, limit + 1)
            ):
                if len(body) + len(chunk) > limit:
                    return too_large
                body.extend(chunk)
            return ProxyResponse(
                delivery.id, result.status, result.headers, bytes(body)
            )

    async def stream_forward(
        self, destination: Destination, delivery: Delivery
    ) -> AsyncGenerator[dict[str, object], None]:
        prepared = self._prepare(destination, delivery)
        if isinstance(prepared, ProxyResponse):
            if prepared.error_code:
                yield {
                    "type": "error",
                    "id": delivery.id,
                    "error_code": prepared.error_code,
                }
            else:
                yield {
                    "type": "response_start",
                    "id": delivery.id,
                    "response_status": prepared.status,
                    "response_headers": prepared.headers,
                }
                if prepared.body:
                    yield {
                        "type": "response_chunk",
                        "id": delivery.id,
                        "response_body_base64": b64encode(prepared.body).decode(),
                    }
                yield {"type": "response_end", "id": delivery.id}
            return
        client, url, headers = prepared
        async with client.stream(
            delivery.method,
            url,
            content=delivery.body,
            headers=headers,
            timeout=delivery.timeout,
        ) as response:
            result = ProxyResponse(
                delivery.id, response.status_code, dict(response.headers), b""
            )
            if response_body_limit(result) < 0:
                yield {
                    "type": "error",
                    "id": delivery.id,
                    "error_code": "response_too_large",
                }
                return
            yield {
                "type": "response_start",
                "id": delivery.id,
                "response_status": result.status,
                "response_headers": result.headers,
            }
            total = 0
            async for raw in response.aiter_raw():
                for offset in range(0, len(raw), MAX_STREAM_CHUNK_BYTES):
                    chunk = raw[offset : offset + MAX_STREAM_CHUNK_BYTES]
                    total += len(chunk)
                    if total > MAX_STREAM_BYTES:
                        yield {
                            "type": "error",
                            "id": delivery.id,
                            "error_code": "response_too_large",
                        }
                        return
                    yield {
                        "type": "response_chunk",
                        "id": delivery.id,
                        "response_body_base64": b64encode(chunk).decode(),
                    }
            yield {"type": "response_end", "id": delivery.id}

    def _prepare(
        self, destination: Destination, delivery: Delivery
    ) -> tuple[httpx.AsyncClient, httpx.URL, dict[str, str]] | ProxyResponse:
        client = (
            self._destination_clients.get(destination)
            if destination.has_tls_settings
            else self._client
        )
        if delivery.target_id != destination.id or client is None:
            return ProxyResponse(delivery.id, 502, {}, b"", "unknown_target")
        try:
            url = request_url(destination.url, delivery.endpoint, delivery.query)
        except ValueError:
            return ProxyResponse(delivery.id, 502, {}, b"", "destination_not_allowed")
        remaining = (delivery.expires_at - datetime.now(UTC)).total_seconds()
        if remaining <= 0:
            return ProxyResponse(delivery.id, 502, {}, b"", "delivery_expired")
        if (
            not re.fullmatch(r"[A-Z]{1,16}", delivery.method)
            or delivery.method == "CONNECT"
        ):
            return ProxyResponse(delivery.id, 502, {}, b"", "invalid_request")
        override_headers = {
            "x-http-method-override",
            "x-method-override",
            "x-http-method",
        }
        if delivery.method in self._blocked_methods or (
            self._blocked_methods
            and any(name.lower() in override_headers for name in delivery.headers)
        ):
            return ProxyResponse(
                delivery.id,
                403,
                {"Content-Type": "text/plain; charset=utf-8"},
                b"Request blocked by the connector HTTP method policy.",
            )
        hop_headers = {
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "host",
            "content-length",
        }
        for name, value in delivery.headers.items():
            if (
                not _HEADER_NAME.fullmatch(name)
                or not value.isascii()
                or any(
                    (ord(char) < 32 and char != "\t") or ord(char) == 127
                    for char in value
                )
            ):
                return ProxyResponse(delivery.id, 502, {}, b"", "invalid_request")
            if name.lower() == "connection":
                hop_headers.update(part.strip().lower() for part in value.split(","))
        headers = {
            key: value
            for key, value in delivery.headers.items()
            if key.lower() not in hop_headers
        }
        return client, url, headers
