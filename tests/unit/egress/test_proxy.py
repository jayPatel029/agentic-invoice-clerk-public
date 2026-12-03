"""Egress proxy: only HTTPS CONNECT to exact allowlisted hosts on port 443."""

import asyncio
from collections.abc import AsyncIterator

import pytest

from services.egress.proxy import EgressProxy, load_allowlist, normalise_host

ALLOWED = frozenset({"allowed.test", "api.groq.com"})

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
async def echo_server() -> AsyncIterator[int]:
    async def handle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        data = await r.read(1024)
        w.write(b"echo:" + data)
        await w.drain()
        w.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        yield port


@pytest.fixture
async def proxy(echo_server: int) -> AsyncIterator[tuple[int, list[tuple[str, int]]]]:
    upstream_calls: list[tuple[str, int]] = []

    async def fake_upstream(
        host: str, port: int
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        upstream_calls.append((host, port))
        return await asyncio.open_connection("127.0.0.1", echo_server)

    p = EgressProxy(ALLOWED, open_upstream=fake_upstream, idle_timeout=2.0)
    server = await asyncio.start_server(p.handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        yield port, upstream_calls


async def send(port: int, raw: bytes) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(raw)
    await w.drain()
    out = await asyncio.wait_for(r.read(4096), timeout=3)
    w.close()
    return out


async def test_allowed_connect_is_tunnelled(proxy: tuple[int, list[tuple[str, int]]]) -> None:
    port, calls = proxy
    r, w = await asyncio.open_connection("127.0.0.1", port)
    w.write(b"CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n")
    await w.drain()
    status = await r.readuntil(b"\r\n\r\n")
    assert status.startswith(b"HTTP/1.1 200")
    w.write(b"hello")
    await w.drain()
    assert await asyncio.wait_for(r.read(100), timeout=3) == b"echo:hello"
    w.close()
    assert calls == [("allowed.test", 443)]


@pytest.mark.parametrize(
    "target",
    [
        b"evil.example:443",  # not listed
        b"allowed.test:80",  # wrong port
        b"allowed.test:8443",
        b"sub.allowed.test:443",  # exact match only, no subdomains
        b"allowed.test.evil.example:443",  # suffix trick
        b"1.1.1.1:443",  # IP literal
        b"[::1]:443",
        b"allowed.test@evil.example:443",  # userinfo trick
        b"allowed.test",  # no port
        b"allowed.test:443/path",
    ],
)
async def test_disallowed_connect_refused(
    proxy: tuple[int, list[tuple[str, int]]], target: bytes
) -> None:
    port, calls = proxy
    out = await send(port, b"CONNECT " + target + b" HTTP/1.1\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 403")
    assert calls == []  # never connected upstream


@pytest.mark.parametrize(
    "raw",
    [
        b"GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n",  # plain HTTP forwarding
        b"POST http://evil.example/ HTTP/1.1\r\n\r\n",
        b"garbage\r\n\r\n",
        b"\r\n\r\n",
    ],
)
async def test_non_connect_refused(proxy: tuple[int, list[tuple[str, int]]], raw: bytes) -> None:
    port, calls = proxy
    out = await send(port, raw)
    assert out.startswith((b"HTTP/1.1 405", b"HTTP/1.1 400"))
    assert calls == []


async def test_oversized_header_refused(proxy: tuple[int, list[tuple[str, int]]]) -> None:
    port, calls = proxy
    out = await send(
        port, b"CONNECT allowed.test:443 HTTP/1.1\r\nX: " + b"a" * 20_000 + b"\r\n\r\n"
    )
    assert out.startswith(b"HTTP/1.1 431")
    assert calls == []


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("API.GROQ.COM", "api.groq.com"),
        ("api.groq.com.", "api.groq.com"),
        ("Allowed.Test", "allowed.test"),
    ],
)
def test_normalise_host(raw: str, expected: str) -> None:
    assert normalise_host(raw) == expected


async def test_case_and_trailing_dot_allowed(proxy: tuple[int, list[tuple[str, int]]]) -> None:
    port, calls = proxy
    out = await send(port, b"CONNECT API.GROQ.COM.:443 HTTP/1.1\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 200")
    assert calls == [("api.groq.com", 443)]


def test_allowlist_file(tmp_path: object) -> None:
    from pathlib import Path

    p = Path(str(tmp_path)) / "list.txt"
    p.write_text("# comment\napi.groq.com\n\nGenerativeLanguage.googleapis.com\n")
    assert load_allowlist(p) == frozenset({"api.groq.com", "generativelanguage.googleapis.com"})


@pytest.mark.parametrize("bad", ["*.groq.com", "1.2.3.4", "https://api.groq.com", "a b"])
def test_allowlist_rejects_wildcards_ips_and_urls(tmp_path: object, bad: str) -> None:
    from pathlib import Path

    p = Path(str(tmp_path)) / "list.txt"
    p.write_text(bad + "\n")
    with pytest.raises(ValueError):
        load_allowlist(p)


def test_real_allowlist_loads() -> None:
    from pathlib import Path

    hosts = load_allowlist(
        Path(__file__).resolve().parents[3] / "policies" / "egress-allowlist.txt"
    )
    assert "api.groq.com" in hosts


@pytest.mark.parametrize(
    "target",
    [
        "1.1.1.1:443",
        "[::1]:443",
        "a@b.example:443",
        "b.example:443/x",
        "b.example",
        "b.example:",
        "-bad.example:443",
    ],
)
def test_parse_target_rejects_non_hostnames(target: str) -> None:
    """Second layer: even if an IP or odd form were ever allowlisted, the parser refuses it."""
    assert EgressProxy._parse_target(target) == (None, None)


def test_parse_target_accepts_hostname() -> None:
    assert EgressProxy._parse_target("API.groq.com.:443") == ("api.groq.com", 443)
