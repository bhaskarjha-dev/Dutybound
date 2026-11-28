"""Allowlist forward HTTP/CONNECT egress proxy for sandboxed Dutybound runs."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import signal
import sys
from dataclasses import dataclass, field
from urllib.parse import urlparse

from dutybound.servers.ssrf import SSRFBlockedError, validate_fetch_url

logger = logging.getLogger(__name__)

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
    allow_loopback_ports: bool = False

    def check_target(self, target_url_or_host: str) -> bool:
        """Return True if outbound target is explicitly allowlisted and non-private."""
        candidate = (
            target_url_or_host
            if "://" in target_url_or_host
            else f"https://{target_url_or_host.split(':', 1)[0]}"
        )
        resolver = (lambda h, _p: ["93.184.216.34"]) if self.allow_loopback_ports else None
        try:
            validate_fetch_url(
                candidate,
                allowed_hosts=set(self.allowed_hosts),
                resolver=resolver,
            )
            return True
        except SSRFBlockedError:
            self.blocked_log.append(target_url_or_host)
            return False


async def _relay(
    src: asyncio.StreamReader,
    dst: asyncio.StreamWriter,
    *,
    chunk_size: int = 65536,
) -> None:
    try:
        while data := await src.read(chunk_size):
            dst.write(data)
            await dst.drain()
    except (ConnectionError, asyncio.CancelledError):
        return


def _parse_connect_host_port(target: str) -> tuple[str, int]:
    if target.startswith("["):
        host_part, _, rest = target.partition("]")
        port_str = rest.lstrip(":") or "443"
        return host_part.lstrip("["), int(port_str)
    if ":" in target:
        host_part, port_str = target.rsplit(":", 1)
        return host_part, int(port_str)
    return target, 443


class AllowlistForwardProxy:
    """Asyncio HTTP/CONNECT forward proxy denying unapproved outbound hosts."""

    def __init__(self, policy: EgressPolicy | None = None, *, timeout_s: float = 15.0) -> None:
        self.policy = policy or EgressPolicy()
        self.timeout_s = timeout_s
        self.server: asyncio.Server | None = None
        self.port: int = 0

    async def _handle_connect(
        self,
        target: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        host, port = _parse_connect_host_port(target)
        try:
            rem_reader, rem_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=self.timeout_s
            )
        except Exception:
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
            return

        try:
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()
            t1 = asyncio.create_task(_relay(client_reader, rem_writer))
            t2 = asyncio.create_task(_relay(rem_reader, client_writer))
            _, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            await asyncio.gather(t1, t2, return_exceptions=True)
        finally:
            rem_writer.close()
            with contextlib.suppress(Exception):
                await rem_writer.wait_closed()

    async def _handle_http_forward(
        self,
        request_line: bytes,
        target: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        parsed = urlparse(target)
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not host:
            client_writer.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            await client_writer.drain()
            return
        try:
            rem_reader, rem_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=self.timeout_s
            )
        except Exception:
            client_writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            await client_writer.drain()
            return

        try:
            parts = request_line.decode("latin1").strip().split(" ", 2)
            path_q = parsed.path or "/"
            if parsed.query:
                path_q = f"{path_q}?{parsed.query}"
            version = parts[2] if len(parts) > 2 else "HTTP/1.1"
            rem_writer.write(f"{parts[0]} {path_q} {version}\r\n".encode("latin1"))
            t1 = asyncio.create_task(_relay(client_reader, rem_writer))
            t2 = asyncio.create_task(_relay(rem_reader, client_writer))
            _, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
            for p in pending:
                p.cancel()
            await asyncio.gather(t1, t2, return_exceptions=True)
        finally:
            rem_writer.close()
            with contextlib.suppress(Exception):
                await rem_writer.wait_closed()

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

            # Drain remaining request headers on CONNECT before tunnel handoff.
            if method == "CONNECT":
                while True:
                    hdr = await reader.readline()
                    if not hdr or hdr in {b"\r\n", b"\n"}:
                        break
                await self._handle_connect(target, reader, writer)
            else:
                await self._handle_http_forward(request_line, target, reader, writer)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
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


async def _serve_forever() -> None:
    host = os.getenv("PROXY_HOST", "0.0.0.0")
    port = int(os.getenv("PROXY_PORT", "8888"))
    extra = {h.strip() for h in os.getenv("PROXY_ALLOWLIST_EXTRA", "").split(",") if h.strip()}
    policy = EgressPolicy(allowed_hosts=DEFAULT_EGRESS_ALLOWLIST | extra)
    proxy = AllowlistForwardProxy(policy=policy)
    bound_port = await proxy.start(host=host, port=port)
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop_event.set)
    logger.info("Allowlist egress proxy listening on %s:%s", host, bound_port)
    await stop_event.wait()
    await proxy.stop()


def main() -> int:
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_serve_forever())
    return 0


if __name__ == "__main__":
    sys.exit(main())
