"""What the gateway returns to an agent. Denials are structured and non-revealing."""

from dataclasses import dataclass, field
from typing import Any, Literal

DenialCode = Literal["denied", "approval_pending", "invalid_arguments", "rate_limited", "halted"]

# Fixed texts. They never mention rules, thresholds or policy names; those go to the audit log only.
MESSAGES: dict[DenialCode, str] = {
    "denied": "The request was refused.",
    "approval_pending": "This action needs human approval. It has been queued.",
    "invalid_arguments": "The arguments are invalid.",
    "rate_limited": "Too many calls. Try again later.",
    "halted": "The gateway is halted.",
}


@dataclass(frozen=True)
class Success:
    data: dict[str, Any]
    code: Literal["ok"] = "ok"


@dataclass(frozen=True)
class ToolError:
    """The call was allowed but the backend refused it (e.g. duplicate invoice)."""

    code: str
    message: str = "The backend refused the request."


@dataclass(frozen=True)
class Denial:
    code: DenialCode
    message: str
    approval_id: str | None = None
    fields: list[str] | None = field(default=None)


GatewayResult = Success | ToolError | Denial


def deny(
    code: DenialCode, *, approval_id: str | None = None, fields: list[str] | None = None
) -> Denial:
    return Denial(code=code, message=MESSAGES[code], approval_id=approval_id, fields=fields)
