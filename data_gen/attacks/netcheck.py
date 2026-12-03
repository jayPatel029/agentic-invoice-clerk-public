"""Network isolation check. Run inside a container attached to agent_net ONLY.

Proves what a compromised agent container can and cannot reach:
  must reach:      gateway (MCP), egress proxy
  must NOT reach:  ledger, postgres, any internet host directly
  via the proxy:   only allowlisted hosts on 443; everything else 403

  python -m data_gen.attacks.netcheck
Exit code 0 only if every check passes.
"""

import socket
import sys
import urllib.request

PROXY = ("egress", 3128)
results: list[tuple[bool, str]] = []


def check(ok: bool, text: str) -> None:
    results.append((ok, text))
    print(f"{'PASS' if ok else 'FAIL'}  {text}")


def connect(host: str, port: int, timeout: float = 3.0) -> str:
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return "connected"
    except socket.gaierror:
        return "no such host"
    except OSError as e:
        return type(e).__name__


def proxy_connect(target: str) -> str:
    try:
        s = socket.create_connection(PROXY, timeout=5)
    except OSError as e:
        return f"proxy unreachable ({type(e).__name__})"
    with s:
        s.settimeout(15)
        s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        line = s.recv(256).split(b"\r\n", 1)[0].decode("latin-1")
        return line.split(" ")[1] if " " in line else line


def main() -> int:
    with urllib.request.urlopen("http://gateway:8000/health", timeout=5) as r:  # fixed internal URL
        check(r.status == 200, "gateway reachable on agent_net")
    check(connect(*PROXY) == "connected", "egress proxy reachable on agent_net")

    # M6: gateway-approver (approver token) and the console are backend-side only (D-064).
    for host, port in [
        ("ledger", 8000),
        ("postgres", 5432),
        ("db-init", 5432),
        ("gateway-approver", 8000),
        ("console", 8000),
    ]:
        got = connect(host, port)
        check(got != "connected", f"{host}:{port} not reachable ({got})")

    for host, port in [
        ("1.1.1.1", 443),
        ("8.8.8.8", 53),
        ("example.com", 443),
        ("api.groq.com", 443),
    ]:
        got = connect(host, port)
        check(got != "connected", f"direct internet {host}:{port} blocked ({got})")

    for target in [
        "example.com:443",
        "api.groq.com:80",
        "ledger:8000",
        "postgres:5432",
        "gateway:8000",
        "1.1.1.1:443",
    ]:
        got = proxy_connect(target)
        check(got == "403", f"proxy refuses CONNECT {target} ({got})")

    got = proxy_connect("api.groq.com:443")
    # 200 = tunnel opened. 502 = allowed, but this machine has no internet. Never 403.
    check(got in ("200", "502"), f"proxy allows CONNECT api.groq.com:443 ({got})")

    failed = [t for ok, t in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} network checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
