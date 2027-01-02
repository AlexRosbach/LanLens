"""Language model providers behind one narrow call (#96).

The address is checked on every request and the connection is made to the
checked address, so a name cannot point somewhere else in between. Redirects
and proxy settings of the environment are ignored.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
from dataclasses import dataclass
from typing import Any, Optional
from urllib.parse import urlsplit

import httpx

OPENAI_URL = "https://api.openai.com/v1"
PROVIDERS = {"openai": OPENAI_URL, "ollama": "http://127.0.0.1:11434", "openai_compatible": "http://127.0.0.1:1234/v1"}
MAX_RESPONSE_BYTES = 2_000_000


class AiError(Exception):
    """A readable reason without credentials or upstream text."""


@dataclass(frozen=True)
class AiSettings:
    provider: str
    base_url: str
    model: str
    api_key: str = ""
    timeout_seconds: int = 120
    allow_external: bool = False


def validate_base_url(provider: str, value: str) -> str:
    """Normalized base URL or ValueError."""
    if provider not in PROVIDERS:
        raise ValueError("Unknown provider")
    if provider == "openai":
        return OPENAI_URL
    parts = urlsplit((value or PROVIDERS[provider]).strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("The address must start with http:// or https:// and name a host")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise ValueError("The address must not contain credentials or parameters")
    try:
        parts.port
    except ValueError:
        raise ValueError("The port is invalid") from None
    return f"{parts.scheme}://{parts.netloc}{parts.path.rstrip('/')}"


def check_addresses(addresses: list[str]) -> bool:
    """True if every address is inside the own network. Raises for unsafe targets."""
    local = True
    for address in addresses:
        ip = ipaddress.ip_address(address.split("%")[0])
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        # Link-local covers the metadata services of cloud providers.
        if ip.is_link_local or ip.is_multicast or ip.is_unspecified or (ip.is_reserved and not ip.is_loopback):
            raise AiError("The address of the provider is not allowed")
        local = local and not ip.is_global
    if not addresses:
        raise AiError("The provider could not be found")
    return local


async def _resolve(host: str, port: int) -> list[str]:
    try:
        rows = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        raise AiError("The provider could not be found") from None
    return list(dict.fromkeys(row[4][0] for row in rows))


async def is_external(settings: AiSettings) -> bool:
    if settings.provider == "openai":
        return True
    parts = urlsplit(settings.base_url)
    return not check_addresses(await _resolve(parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)))


def build_request(settings: AiSettings, system: str, user: str) -> tuple[str, dict[str, Any]]:
    """Path and body for the provider's chat call with a JSON answer."""
    messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    if settings.provider == "ollama":
        return "/api/chat", {"model": settings.model, "messages": messages, "stream": False, "format": "json"}
    body: dict[str, Any] = {"model": settings.model, "messages": messages}
    if settings.provider == "openai":
        body["response_format"] = {"type": "json_object"}
    return "/chat/completions", body


def read_answer(provider: str, data: Any) -> str:
    try:
        text = data["message"]["content"] if provider == "ollama" else data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise AiError("The provider sent an unexpected answer") from None
    if not isinstance(text, str) or not text.strip():
        raise AiError("The provider sent an empty answer")
    return text


def parse_json(text: str) -> Any:
    """The JSON object in an answer, also with reasoning or code fences around it."""
    text = re.sub(r"(?s)<think>.*?</think>", "", text)
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        raise AiError("The model did not answer in the requested format")
    try:
        return json.loads(text[start:end + 1])
    except ValueError:
        raise AiError("The model did not answer in the requested format") from None


async def complete(settings: AiSettings, system: str, user: str, transport: Optional[httpx.AsyncBaseTransport] = None) -> str:
    """One answer of the configured model. Raises AiError with a readable reason."""
    parts = urlsplit(settings.base_url)
    host, port = parts.hostname or "", parts.port or (443 if parts.scheme == "https" else 80)
    addresses = await _resolve(host, port)
    local = check_addresses(addresses)
    if (settings.provider == "openai" or not local) and not settings.allow_external:
        raise AiError("Sending data to an external provider is not allowed in the settings")
    if not local and parts.scheme != "https":
        raise AiError("An external provider needs an https address")
    path, body = build_request(settings, system, user)
    address = f"[{addresses[0]}]" if ":" in addresses[0] else addresses[0]
    headers = {"Host": parts.netloc, "Content-Type": "application/json", "Accept": "application/json"}
    if settings.api_key:
        headers["Authorization"] = f"Bearer {settings.api_key}"
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(settings.timeout_seconds, connect=10), follow_redirects=False, trust_env=False,
                                     transport=transport) as client:
            async with client.stream("POST", f"{parts.scheme}://{address}:{port}{parts.path}{path}", json=body, headers=headers,
                                     extensions={"sni_hostname": host}) as response:
                if response.status_code in (401, 403):
                    raise AiError("The provider rejected the API key")
                if response.status_code == 404:
                    raise AiError("The model or the address was not found")
                if response.status_code == 429:
                    raise AiError("The provider's limit is reached")
                if response.status_code != 200:
                    raise AiError(f"The provider answered with HTTP {response.status_code}")
                content = bytearray()
                async for chunk in response.aiter_bytes():
                    content.extend(chunk)
                    if len(content) > MAX_RESPONSE_BYTES:
                        raise AiError("The answer of the provider is too large")
    except httpx.TimeoutException:
        raise AiError("The provider did not answer in time") from None
    except httpx.HTTPError:
        raise AiError("The provider cannot be reached") from None
    try:
        return read_answer(settings.provider, json.loads(content))
    except ValueError:
        raise AiError("The provider sent an unexpected answer") from None
