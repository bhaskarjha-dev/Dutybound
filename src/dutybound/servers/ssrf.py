"""SSRF-hardened Fetch validator and HTTP client blocking RFC1918, loopback, and cloud metadata."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

import httpx

BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "169.254.169.254",
    }
)

_Resolver = Callable[[str, int], list[str]]


class SSRFBlockedError(ValueError):
    """Raised when a URL fails scheme, hostname, or resolved IP SSRF checks."""


def is_forbidden_ip(ip_str: str) -> bool:
    """Return True for loopback, private RFC1918, link-local/metadata, CGNAT, or reserved IPs."""
    cleaned = ip_str.split("%", 1)[0]
    addr = ipaddress.ip_address(cleaned)
    cgnat = ipaddress.ip_network("100.64.0.0/10")
    ec2_v6 = ipaddress.ip_address("fd00:ec2::254")
    if addr == ec2_v6:
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in cgnat:
        return True
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _default_resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def validate_fetch_url(
    url: str,
    *,
    allowed_hosts: set[str] | None = None,
    resolver: _Resolver | None = None,
) -> str:
    """Validate URL scheme, hostname, optional allowlist, and all DNS-resolved IPs."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise SSRFBlockedError(f"Blocked non-HTTP(S) scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise SSRFBlockedError("Blocked URL containing embedded credentials")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFBlockedError("Blocked URL with empty hostname")
    if (
        hostname in BLOCKED_HOSTNAMES
        or hostname.endswith(".internal")
        or hostname.endswith(".local")
    ):
        raise SSRFBlockedError(f"Blocked forbidden hostname: {hostname}")

    if allowed_hosts is not None and hostname not in {h.lower() for h in allowed_hosts}:
        raise SSRFBlockedError(f"Host '{hostname}' is not in egress allowlist")

    try:
        ipaddress.ip_address(hostname)
        if is_forbidden_ip(hostname):
            raise SSRFBlockedError(f"Blocked direct forbidden IP: {hostname}")
        return url
    except ValueError:
        pass

    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    resolve_fn = resolver or _default_resolve
    try:
        ips = resolve_fn(hostname, port)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {hostname}: {exc}") from exc
    if not ips:
        raise SSRFBlockedError(f"No IP addresses resolved for {hostname}")
    for ip_str in ips:
        if is_forbidden_ip(ip_str):
            raise SSRFBlockedError(f"Blocked DNS-resolved forbidden IP {ip_str} for {hostname}")
    return url


async def safe_fetch_text(
    url: str,
    *,
    allowed_hosts: set[str] | None = None,
    resolver: _Resolver | None = None,
    timeout_s: float = 10.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Fetch a public reference URL after SSRF validation (redirects disabled)."""
    validate_fetch_url(url, allowed_hosts=allowed_hosts, resolver=resolver)
    async with httpx.AsyncClient(
        follow_redirects=False,
        timeout=timeout_s,
        transport=transport,
    ) as client:
        resp = await client.get(url)
        if 300 <= resp.status_code < 400 and "location" in resp.headers:
            validate_fetch_url(
                resp.headers["location"],
                allowed_hosts=allowed_hosts,
                resolver=resolver,
            )
            raise SSRFBlockedError("Redirects disabled for SSRF-guarded Fetch")
        resp.raise_for_status()
        return {
            "url": url,
            "status_code": resp.status_code,
            "content": resp.text[:32_768],
        }
