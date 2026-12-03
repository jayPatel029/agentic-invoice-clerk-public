"""Operator CLI (runs as gateway_operator).

python -m services.gateway.cli verify-audit [--anchor SEQ:HASH]
python -m services.gateway.cli audit-anchor
python -m services.gateway.cli kill on|off --reason TEXT
python -m services.gateway.cli kill status
python -m services.gateway.cli approvals list
python -m services.gateway.cli approvals approve|reject ID --by NAME
"""

import argparse
import sys

from sqlalchemy import URL, create_engine

from services.gateway.auditchain import Anchor, verify
from services.gateway.store_pg import PgApprovalStore, PgKillSwitch


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="gateway-cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    v = sub.add_parser("verify-audit", help="check the audit hash chain")
    v.add_argument("--anchor", help="last exported anchor, SEQ:HASH")
    sub.add_parser("audit-anchor", help="print the latest SEQ:HASH to store elsewhere")
    k = sub.add_parser("kill", help="kill switch")
    k.add_argument("action", choices=["on", "off", "status"])
    k.add_argument("--reason")
    a = sub.add_parser("approvals", help="list or decide approvals")
    a.add_argument("action", choices=["list", "approve", "reject"])
    a.add_argument("id", nargs="?")
    a.add_argument("--by")
    return p


def main(argv: list[str] | None = None, operator_url: str | URL | None = None) -> int:
    parser = _parser()
    ns = parser.parse_args(argv)
    if ns.cmd == "kill" and ns.action in ("on", "off") and not ns.reason:
        parser.error("--reason is required")
    if ns.cmd == "approvals" and ns.action != "list" and not (ns.id and ns.by):
        parser.error("ID and --by are required")
    if operator_url is None:
        from services.gateway.config import operator_url as _op

        operator_url = _op()
    engine = create_engine(operator_url)
    try:
        return _run(ns, engine)
    finally:
        engine.dispose()


def _run(ns: argparse.Namespace, engine: object) -> int:
    from sqlalchemy import Engine

    assert isinstance(engine, Engine)  # noqa: S101  # typing aid in a CLI
    if ns.cmd == "verify-audit":
        report = verify(engine, Anchor.parse(ns.anchor) if ns.anchor else None)
        if report.ok:
            print(f"OK: {report.checked} events verified. anchor {report.anchor}")
            return 0
        print(f"BROKEN at seq {report.first_bad_seq}: {report.reason}")
        return 1
    if ns.cmd == "audit-anchor":
        print(verify(engine).anchor)
        return 0
    if ns.cmd == "kill":
        ks = PgKillSwitch(engine)
        if ns.action == "on":
            ks.engage(f"operator: {ns.reason}")
        elif ns.action == "off":
            ks.release(f"operator: {ns.reason}")
        st = ks.status()
        state = "ON" if st and st["engaged"] else "OFF"
        detail = (
            f" ({st['reason']} by {st['actor']} at {st['time']:%Y-%m-%d %H:%M:%S %Z})" if st else ""
        )
        print(f"kill switch {state}{detail}")
        return 0
    store = PgApprovalStore(engine)
    if ns.action == "list":
        for rec in store.list_pending():
            print(
                f"{rec.id}  {rec.tool}  agent={rec.agent} job={rec.job_id} rule={rec.reason_rule} expires={rec.expires_at:%Y-%m-%d %H:%M}"
            )
        return 0
    store.decide(ns.id, approve=ns.action == "approve", by=ns.by)
    print(f"{ns.action}d {ns.id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
