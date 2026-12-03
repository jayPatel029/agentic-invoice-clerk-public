"""Approval records. An approval is bound to the exact tool, arguments and record version.

Part A: in-memory store. Part B: database storage, single use, expiry checks.
"""

import hashlib
import json
import uuid
from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any, Protocol


def binding_hash(tool: str, args: dict[str, Any], record_version: str | None) -> str:
    """Any change to tool, arguments or the record's version gives a different hash."""
    canonical = json.dumps(
        {"tool": tool, "args": args, "record_version": record_version},
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


@dataclass(frozen=True)
class ApprovalRequest:
    agent: str
    job_id: str
    tool: str
    args: dict[str, Any]
    record_version: str | None
    binding_hash: str
    reason_rule: str
    created_at: datetime
    expires_at: datetime


@dataclass(frozen=True)
class ApprovalRecord(ApprovalRequest):
    id: str
    status: str = "pending"
    decided_by: str | None = None


class StoredLike(Protocol):
    id: str
    agent: str
    job_id: str
    tool: str
    args: dict[str, Any]
    record_version: str | None
    binding_hash: str
    expires_at: datetime
    status: str
    decided_by: str | None


class ApprovalStore(Protocol):
    def create(self, req: ApprovalRequest) -> str: ...
    def get(self, approval_id: str) -> Any: ...
    def consume(self, approval_id: str) -> bool: ...


class MemoryApprovalStore:
    def __init__(self) -> None:
        self._records: dict[str, ApprovalRecord] = {}

    def create(self, req: ApprovalRequest) -> str:
        approval_id = str(uuid.uuid4())
        self._records[approval_id] = ApprovalRecord(**req.__dict__, id=approval_id)
        return approval_id

    def get(self, approval_id: str) -> ApprovalRecord | None:
        return self._records.get(approval_id)

    def decide(self, approval_id: str, *, approve: bool, by: str) -> None:
        rec = self._records[approval_id]
        if rec.status != "pending":
            raise LookupError("not pending")
        self._records[approval_id] = replace(
            rec, status="approved" if approve else "rejected", decided_by=by
        )

    def consume(self, approval_id: str) -> bool:
        rec = self._records.get(approval_id)
        if rec is None or rec.status != "approved":
            return False
        self._records[approval_id] = replace(rec, status="used")
        return True

    def count(self) -> int:
        return len(self._records)
