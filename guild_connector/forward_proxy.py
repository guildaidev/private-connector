"""Forward proxy configuration for outbound connections to Guild."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path
from unicodedata import category
from urllib.parse import quote

import httpx

from .models import ProtocolError
from .urls import parse_origin


class ProxyCredentialsError(httpx.ProxyError):
    """The configured proxy credentials are unavailable."""


@dataclass(frozen=True)
class ForwardProxy:
    origin: httpx.URL
    credentials_file: Path | None = None

    @classmethod
    def from_config(cls, config: dict[str, object]) -> ForwardProxy | None:
        if "forward_proxy" not in config:
            if "forward_proxy_credentials_file" in config:
                raise ProtocolError(
                    "forward_proxy_credentials_file requires forward_proxy"
                )
            return None
        try:
            value = config["forward_proxy"]
            if not isinstance(value, str):
                raise ValueError
            origin = parse_origin(value)
        except ValueError:
            raise ProtocolError(
                "Setting forward_proxy must be an HTTP(S) proxy origin "
                "with a hostname and optional port"
            ) from None
        if "forward_proxy_credentials_file" not in config:
            return cls(origin)
        path = config["forward_proxy_credentials_file"]
        if not isinstance(path, str) or not path.strip():
            raise ProtocolError(
                "forward_proxy_credentials_file must be a non-empty file path"
            )
        return cls(origin, Path(path))

    async def connection_url(self) -> str:
        if self.credentials_file is None:
            return str(self.origin)
        try:
            contents = await asyncio.to_thread(
                self.credentials_file.read_text, encoding="utf-8"
            )
            credentials = json.loads(contents)
            if not isinstance(credentials, dict):
                raise ValueError
            username, password = credentials["username"], credentials["password"]
            if (
                not isinstance(username, str)
                or not username
                or ":" in username
                or not isinstance(password, str)
                or any(category(c) == "Cc" for c in username + password)
            ):
                raise ValueError
            userinfo = f"{quote(username, safe='')}:{quote(password, safe='')}".encode(
                "ascii"
            )
            return str(self.origin.copy_with(userinfo=userinfo))
        except OSError:
            raise ProxyCredentialsError(
                "Cannot read the forward proxy credentials file"
            ) from None
        except (KeyError, ValueError, httpx.InvalidURL):
            raise ProxyCredentialsError(
                "Invalid forward proxy credentials. Check the username and password in the JSON file"
            ) from None
