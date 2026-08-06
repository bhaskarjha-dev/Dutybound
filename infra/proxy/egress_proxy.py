"""Allowlist forward HTTP/CONNECT egress proxy for sandboxed Dutybound runs."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from urllib.parse import urlparse

from dutybound.servers.ssrf import SSRFBlockedError, validate_fetch_url

DEFAULT_EGRESS_ALLOWLIST: frozenset[str] = frozenset(
    {
        "generativelanguage.googleapis.com",
        "api.groq.com",
        "api.mistral.ai",
        "api.anthropic.com",
        "modelarmor.us-central1.rep.googleapis.com",
        "modelarmor.asia-south1.rep.googleapis.com",
        "www.rbi.org.in",
        "www.sebi.gov.in",
    }
)


@dataclass
class EgressPolicy:
    """Enforces host allowlist + SSRF checks on outbound proxy connections."""

    allowed_hosts: frozenset[str] = DEFAULT_EGRESS_ALLOWLIST
    blocked_log: list[str] = field(default_factory=list)

    def check_target(self, target_url_or_host: str) -> bool:
        """Return True if outbound target is explicitly allowlisted and non-private."""
        candidate = (
            target_url_or_host
            if "://" in target_url_or_host
            else f"https://{target_url_or_host.split(':', 1)[0]}"
        )
        try:
            validate_fetch_url(candidate, allowed_hosts=set(self.allowed_hosts))
            return True
        except SSRFBlockedError:
            self.blocked_log.append(target_url_or_host)
            return False


class AllowlistForwardProxy:
    """Minimal asyncio HTTP/CONNECT forward proxy denying unapproved outbound hosts."""

    def __init__(self, policy: EgressPolicy | None = None) -> None:
        self.policy = policy or EgressPolicy()
        self.server: asyncio.Server | None = None
        self.port: int = 0

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            request_line = await reader.readline()
            if not request_line:
                return
            parts = request_line.decode("latin1").strip().split()
            if len(parts) < 2:
                writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                await writer.drain()
                return

            method, target = parts[0].upper(), parts[1]
            host_only = target if method == "CONNECT" else (urlparse(target).hostname or "")
            if not self.policy.check_target(host_only):
                writer.write(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\r\n"
                    b"Egress blocked by allowlist proxy\n"
                )
                await writer.drain()
                return

            writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        self.server = await asyncio.start_server(self._handle_client, host, port)
        sock = self.server.sockets[0]
        self.port = int(sock.getsockname()[1])
        return self.port

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
