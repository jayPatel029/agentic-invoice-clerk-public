"""Egress proxy: the agent's only route to the internet.

Accepts exactly one thing: `CONNECT <host>:443` where <host> is an exact entry
in the allowlist. It then splices bytes both ways (TLS stays end-to-end; the
proxy never sees plaintext). Everything else gets an error and is logged:
plain HTTP forwarding, other ports, IP literals, subdomains, malformed requests.

Run: python -m services.egress.proxy  (listens on 0.0.0.0:3128)
"""

import asyncio
import contextlib
import logging
import os
import re
from collections.abc import Awaitable, Callable
from pathlib import Path

from shared.logs import setup_logging

log = logging.getLogger("egress")

MAX_HEADER_BYTES = 8192
HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
OpenUpstream = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]


def normalise_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def load_allowlist(path: Path) -> frozenset[str]:
    hosts: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        host = normalise_host(line)
        if not HOSTNAME.match(host):
            raise ValueError(f"not a plain hostname (no wildcards, IPs or URLs): {line!r}")
        hosts.add(host)
    if not hosts:
        raise ValueError("allowlist is empty")
    return frozenset(hosts)


async def _default_upstream(
    host: str, port: int
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection(host, port)


class EgressProxy:
    def __init__(
        self,
        allowlist: frozenset[str],
        open_upstream: OpenUpstream = _default_upstream,
        idle_timeout: float = 120.0,
        connect_timeout: float = 10.0,
    ) -> None:
        self.allowlist = allowlist
        self.open_upstream = open_upstream
        self.idle_timeout = idle_timeout
        self.connect_timeout = connect_timeout

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        try:
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=10)
            except asyncio.LimitOverrunError:
                return await self._reply(writer, 431, "Request Header Fields Too Large")
            except (asyncio.IncompleteReadError, TimeoutError):
                return await self._reply(writer, 400, "Bad Request")
            if len(head) > MAX_HEADER_BYTES:
                return await self._reply(writer, 431, "Request Header Fields Too Large")

            request_line = head.split(b"\r\n", 1)[0].decode("latin-1")
            parts = request_line.split(" ")
            if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
                return await self._reply(writer, 400, "Bad Request")
            method, target, _ = parts
            if method != "CONNECT":
                log.warning("egress_denied reason=method method=%s peer=%s", method[:16], peer)
                return await self._reply(writer, 405, "Method Not Allowed")

            host, port = self._parse_target(target)
            if host is None or port != 443 or host not in self.allowlist:
                log.warning("ALERT egress_denied target=%r peer=%s", target[:255], peer)
                return await self._reply(writer, 403, "Forbidden")

            try:
                up_r, up_w = await asyncio.wait_for(
                    self.open_upstream(host, port), timeout=self.connect_timeout
                )
            except (OSError, TimeoutError) as e:
                log.warning("egress_upstream_failed host=%s error=%s", host, type(e).__name__)
                return await self._reply(writer, 502, "Bad Gateway")

            log.info("egress_allowed host=%s peer=%s", host, peer)
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await self._splice(reader, writer, up_r, up_w)
        finally:
            writer.close()

    @staticmethod
    def _parse_target(target: str) -> tuple[str | None, int | None]:
        host, sep, port = target.rpartition(":")
        if not sep or not port.isdigit():
            return None, None
        host = normalise_host(host)
        if not HOSTNAME.match(host):  # rejects IP literals, brackets, userinfo, paths
            return None, None
        return host, int(port)

    async def _splice(
        self,
        a_r: asyncio.StreamReader,
        a_w: asyncio.StreamWriter,
        b_r: asyncio.StreamReader,
        b_w: asyncio.StreamWriter,
    ) -> None:
        async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while data := await asyncio.wait_for(src.read(65536), timeout=self.idle_timeout):
                    dst.write(data)
                    await dst.drain()
            except (OSError, TimeoutError, asyncio.IncompleteReadError):
                pass
            finally:
                dst.close()

        await asyncio.gather(pipe(a_r, b_w), pipe(b_r, a_w))

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, code: int, text: str) -> None:
        writer.write(
            f"HTTP/1.1 {code} {text}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode()
        )
        with contextlib.suppress(OSError):
            await writer.drain()


async def main() -> None:
    setup_logging("egress")
    allowlist = load_allowlist(
        Path(os.environ.get("EGRESS_ALLOWLIST", "policies/egress-allowlist.txt"))
    )
    proxy = EgressProxy(allowlist)
    server = await asyncio.start_server(
        proxy.handle,
        "0.0.0.0",  # noqa: S104  # container-internal
        int(os.environ.get("EGRESS_PORT", "3128")),
        limit=MAX_HEADER_BYTES,
    )
    log.info("egress_listening allowlist=%s", ",".join(sorted(allowlist)))
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
