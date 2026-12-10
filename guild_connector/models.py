"""Request and response objects exchanged with Guild."""

from __future__ import annotations

from base64 import b64decode
from dataclasses import dataclass, field
from datetime import UTC, datetime
from math import isfinite
from uuid import UUID

import httpx

from .urls import parse_origin


class ProtocolError(ValueError):
    """An invalid configuration or Guild response."""


LEGACY_TLS_PROFILE = "tls10_aes_sha"
_INVALID_DESTINATION = (
    "use a target ID of 1-255 characters and an HTTP(S) URL with a hostname "
    "and optional port; no credentials, path, query, or fragment"
)


@dataclass(frozen=True)
class Destination:
    id: str
    origin: str
    tls_profile: str = "default"
    ca_file: str | None = None
    url: httpx.URL = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        try:
            if not isinstance(self.id, str) or not self.id or len(self.id) > 255:
                raise ValueError("Invalid target ID")
            object.__setattr__(self, "url", parse_origin(self.origin))
        except ValueError:
            raise ProtocolError(_INVALID_DESTINATION) from None
        if self.tls_profile not in ("default", LEGACY_TLS_PROFILE):
            raise ProtocolError("Unknown destination TLS profile")
        if self.ca_file is not None and (
            not isinstance(self.ca_file, str)
            or not self.ca_file.strip()
            or "\0" in self.ca_file
        ):
            raise ProtocolError("Expected a PEM CA file path")
        if self.has_tls_settings and self.url.scheme != "https":
            raise ProtocolError("Destination TLS settings require HTTPS")

    @property
    def has_tls_settings(self) -> bool:
        return self.tls_profile != "default" or self.ca_file is not None

    @classmethod
    def from_config(cls, target_id: str, entry: object) -> Destination:
        if isinstance(entry, str):
            return cls(target_id, entry)
        if not isinstance(entry, dict):
            raise ProtocolError(_INVALID_DESTINATION)
        if "url" not in entry or entry.keys() - {"url", "tls_profile", "ca_file"}:
            raise ProtocolError("Expected url and optional tls_profile and ca_file")
        if "ca_file" in entry and entry["ca_file"] is None:
            raise ProtocolError("Expected a PEM CA file path")
        return cls(
            target_id,
            entry["url"],
            tls_profile=entry.get("tls_profile", "default"),
            ca_file=entry.get("ca_file"),
        )


@dataclass(frozen=True)
class Delivery:
    id: str
    target_id: str
    method: str
    endpoint: str
    query: str | None
    headers: dict[str, str]
    body: bytes
    expires_at: datetime
    timeout: httpx.Timeout = field(default_factory=lambda: httpx.Timeout(30))
    stream_response: bool = False

    @classmethod
    def from_payload(cls, payload: dict[str, object]) -> Delivery:
        try:
            text_fields = (
                "id",
                "target_id",
                "method",
                "endpoint",
                "body_base64",
                "expires_at",
            )
            stream_response = payload.get("stream_response", False)
            if type(stream_response) is not bool:
                raise ValueError("Invalid streaming mode")
            if (
                set(payload)
                != {*text_fields, "type", "headers", "query", "timeout"}
                | ({"stream_response"} if "stream_response" in payload else set())
                or payload["type"] != "request"
            ):
                raise ValueError("Invalid request fields")
            values: dict[str, str] = {}
            for field in text_fields:
                value = payload[field]
                if not isinstance(value, str):
                    raise ValueError("Invalid field type")
                values[field] = value
            query = payload["query"]
            if query is not None and not isinstance(query, str):
                raise ValueError("Invalid query")
            headers = payload["headers"]
            if not isinstance(headers, dict) or not all(
                isinstance(key, str) and isinstance(value, str)
                for key, value in headers.items()
            ):
                raise ValueError("Invalid headers")
            expires_at = datetime.fromisoformat(values["expires_at"])
            if expires_at.utcoffset() is None:
                raise ValueError("Expiry must include a timezone")
            timeouts = payload["timeout"]
            if (
                not isinstance(timeouts, dict)
                or set(timeouts) != {"connect", "read", "write", "pool"}
                or any(
                    value is not None
                    and (
                        type(value) not in (int, float)
                        or not isfinite(value)
                        or value < 0
                    )
                    for value in timeouts.values()
                )
            ):
                raise ValueError("Invalid HTTP timeouts")
            return cls(
                id=str(UUID(values["id"])),
                target_id=values["target_id"],
                method=values["method"],
                endpoint=values["endpoint"],
                query=query,
                headers=dict(headers),
                body=b64decode(values["body_base64"], validate=True),
                expires_at=expires_at,
                timeout=httpx.Timeout(**timeouts),
                stream_response=stream_response,
            )
        except (KeyError, TypeError, ValueError) as error:
            raise ProtocolError("Invalid delivery from Guild tunnel gateway") from error

    def is_expired(self) -> bool:
        return datetime.now(UTC) >= self.expires_at


@dataclass(frozen=True)
class ProxyResponse:
    delivery_id: str
    status: int
    headers: dict[str, str]
    body: bytes
    error_code: str | None = None
