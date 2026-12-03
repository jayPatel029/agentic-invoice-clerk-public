"""Hash chain for audit events, and the verifier.

    hash(n) = SHA-256( prev_hash(n) || canonical_json(event n, including seq) )

Including `seq` in the hashed content makes reordering visible. `prev_hash`
links each event to the one before, so a deletion or an edit breaks the chain.
Truncating the newest events, or rewriting everything, keeps the chain
internally valid; only a copy of the latest (seq, hash) kept elsewhere (the
"anchor") reveals that. This is tamper-evident, not tamper-proof.
"""

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import Engine, text

GENESIS = "0" * 64


def canonical_args(args: Any) -> str:
    return json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def canonical_event(
    *,
    seq: int,
    time: datetime,
    stage: str,
    agent: str | None,
    job_id: str | None,
    tool: str,
    args: str,
    decision: str,
    rule: str,
    policy_hash: str | None,
    outcome: str | None,
    approval_id: str | None,
) -> str:
    body = {
        "seq": seq,
        "time": time.astimezone(UTC).isoformat(timespec="microseconds"),
        "stage": stage,
        "agent": agent,
        "job_id": job_id,
        "tool": tool,
        "args": args,
        "decision": decision,
        "rule": rule,
        "policy_hash": policy_hash,
        "outcome": outcome,
        "approval_id": approval_id,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def chain_hash(prev_hash: str, canonical: str) -> str:
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Anchor:
    seq: int
    hash: str

    def __str__(self) -> str:
        return f"{self.seq}:{self.hash}"

    @classmethod
    def parse(cls, value: str) -> "Anchor":
        seq, _, h = value.partition(":")
        if not seq.isdigit() or len(h) != 64:
            raise ValueError("anchor must look like <seq>:<64 hex chars>")
        return cls(int(seq), h)


@dataclass(frozen=True)
class VerifyReport:
    ok: bool
    checked: int
    last_seq: int
    last_hash: str
    first_bad_seq: int | None = None
    reason: str = ""

    @property
    def anchor(self) -> Anchor:
        return Anchor(self.last_seq, self.last_hash)


_COLUMNS = "seq, time, stage, agent, job_id, tool, args, decision, rule, policy_hash, outcome, approval_id, prev_hash, hash"


def verify(engine: Engine, anchor: Anchor | None = None) -> VerifyReport:
    """Walk the whole chain in seq order. Report the first broken event."""
    prev, expected, checked = GENESIS, 1, 0
    anchor_seen = anchor is None
    with engine.connect() as c:
        rows = c.execution_options(stream_results=True, yield_per=1000).execute(
            text(f"SELECT {_COLUMNS} FROM audit_events ORDER BY seq")  # noqa: S608  # fixed column list
        )
        for r in rows:
            if r.seq != expected:
                return _bad(
                    checked,
                    prev,
                    expected,
                    f"missing event: expected seq {expected}, found {r.seq}",
                )
            if r.prev_hash != prev:
                return _bad(checked, prev, r.seq, "prev_hash does not match the previous event")
            canonical = canonical_event(
                seq=r.seq,
                time=r.time,
                stage=r.stage,
                agent=r.agent,
                job_id=r.job_id,
                tool=r.tool,
                args=r.args,
                decision=r.decision,
                rule=r.rule,
                policy_hash=r.policy_hash,
                outcome=r.outcome,
                approval_id=r.approval_id,
            )
            if chain_hash(prev, canonical) != r.hash:
                return _bad(checked, prev, r.seq, "content does not match its hash")
            if anchor is not None and r.seq == anchor.seq:
                if r.hash != anchor.hash:
                    return _bad(
                        checked, prev, r.seq, "anchor hash does not match: history was rewritten"
                    )
                anchor_seen = True
            prev, expected, checked = r.hash, expected + 1, checked + 1
    if not anchor_seen and anchor is not None:
        return VerifyReport(
            False,
            checked,
            expected - 1,
            prev,
            anchor.seq,
            "anchor event is missing: log was truncated",
        )
    return VerifyReport(True, checked, expected - 1, prev)


def _bad(checked: int, last_hash: str, seq: int, reason: str) -> VerifyReport:
    return VerifyReport(False, checked, seq - 1, last_hash, seq, reason)
