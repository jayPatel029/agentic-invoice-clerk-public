"""Messages between the trusted dispatcher and the untrusted agent container.

The dispatcher validates RunResult strictly: the agent is untrusted, so its answer
can only move a job between known states. It cannot touch the ledger except
through the gateway.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Outcome = Literal["done", "awaiting_approval", "needs_review", "quarantined", "retry", "defer"]
ExtractedBy = Literal["model", "rules", "cache", "none"]
Reason = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{1,64}$")]


class RunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    job_id: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._:-]{1,64}$")]
    source_sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    text: Annotated[str, StringConstraints(max_length=200_000)]
    attempt: Annotated[int, Field(ge=1, le=100)] = 1  # run number: attempts + deferrals


class Usage(BaseModel):
    model_config = ConfigDict(extra="forbid")
    requests: int = 0
    tool_calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0


class ModelCall(BaseModel):
    """One request to a model provider. Numbers and fixed codes only: no prompt or output text."""

    model_config = ConfigDict(extra="forbid")
    provider: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{1,32}$")]
    model: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._/-]{1,64}$")]
    result: Annotated[str, StringConstraints(pattern=r"^[a-z_]{1,32}$")]
    input_tokens: Annotated[int, Field(ge=0)] = 0
    output_tokens: Annotated[int, Field(ge=0)] = 0
    latency_ms: Annotated[int, Field(ge=0)] = 0
    fallback_reason: Annotated[str, StringConstraints(pattern=r"^[a-z_]{1,32}$")] | None = None


class RunResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    outcome: Outcome
    reasons: Annotated[list[Reason], Field(max_length=10)] = []
    bill_id: Annotated[int, Field(ge=1)] | None = None
    approval_id: Annotated[str, StringConstraints(max_length=64)] | None = None
    usage: Usage = Usage()
    detail: Annotated[str, StringConstraints(max_length=300)] = ""
    retry_after_seconds: Annotated[int, Field(ge=1, le=3600)] | None = None
    extracted_by: ExtractedBy = "none"
    model_calls: Annotated[list[ModelCall], Field(max_length=50)] = []
