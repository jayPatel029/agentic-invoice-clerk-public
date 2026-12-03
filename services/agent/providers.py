"""Model providers: config, budgets, fallback, per-call records.

  config/models.yaml  ->  [BudgetedModel(groq), BudgetedModel(google)]  ->  FallbackModel

Each provider has its own budget (requests and tokens per minute and per day), set
below the provider's free limits. Before a request, a provider that would exceed its
budget, or that is cooling down after a 429, is skipped: it raises ProviderSkipped
(a ModelAPIError), so FallbackModel moves to the next provider. When every provider
is skipped or failing, the run ends with FallbackExceptionGroup; the worker turns that
into a deferral (wait, try later, no attempt used) instead of a failure.

Budgets and cooldowns live in this process's memory. A restart forgets them; the
provider's own limits (429) still apply, and a 429 is handled the same way.
"""

import contextvars
import os
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, StringConstraints
from pydantic_ai.exceptions import (
    ModelAPIError,
    ModelQuotaExceededError,
    ModelRateLimitError,
)
from pydantic_ai.messages import ModelMessage, ModelResponse
from pydantic_ai.models import Model, ModelRequestParameters
from pydantic_ai.models.fallback import FallbackModel
from pydantic_ai.models.wrapper import WrapperModel
from pydantic_ai.settings import ModelSettings

from services.agent.contract import ModelCall

MINUTE = 60.0
DAY = 86_400.0
RATE_LIMIT_COOLDOWN = 30.0  # when a 429 carries no retry-after
QUOTA_COOLDOWN = 3_600.0  # daily quota gone: waiting a minute will not help
ERROR_COOLDOWN = 10.0  # 5xx, timeouts, connection errors
CHARS_PER_TOKEN = 3  # rough estimate before a request; actual usage is recorded after
OUTPUT_ALLOWANCE = 800  # tokens reserved for the answer in the estimate
REQUEST_TIMEOUT = 30.0  # seconds per provider request (the whole job has its own timeout)

Name = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{1,32}$")]


class ProviderConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Name
    kind: Literal["groq", "google"]
    model: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._/-]{1,64}$")]
    key_env: Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9_]{1,63}$")]
    requests_per_minute: Annotated[int, Field(ge=1)]
    tokens_per_minute: Annotated[int, Field(ge=1)]
    requests_per_day: Annotated[int, Field(ge=1)]
    tokens_per_day: Annotated[int, Field(ge=1)]
    # Groq reasoning models (gpt-oss): reasoning tokens count as output tokens and against TPM.
    reasoning_effort: Literal["low", "medium", "high"] | None = None


class ModelsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    providers: Annotated[list[ProviderConfig], Field(min_length=1, max_length=5)]
    rules_first: bool = True
    max_document_chars: Annotated[int, Field(ge=1_000, le=100_000)] = 12_000


def load_models_config(path: Path) -> ModelsConfig:
    return ModelsConfig.model_validate(yaml.safe_load(path.read_text()))


# ------------------------------------------------------------------ call records

_calls: contextvars.ContextVar[list[ModelCall] | None] = contextvars.ContextVar(
    "model_calls", default=None
)


def start_recording() -> list[ModelCall]:
    """Collect the model calls of one agent run (asyncio tasks copy the context)."""
    calls: list[ModelCall] = []
    _calls.set(calls)
    return calls


def _record(call: ModelCall) -> None:
    calls = _calls.get()
    if calls is not None and len(calls) < 50:
        calls.append(call)


def _pending_fallback_reason() -> str | None:
    """The failure that sent this request to a later provider, if any."""
    calls = _calls.get() or []
    if calls and calls[-1].result != "ok":
        return calls[-1].result
    return None


# ------------------------------------------------------------------------ budget


class ProviderSkipped(ModelAPIError):
    """Raised before any network call: over budget or cooling down. FallbackModel moves on."""


@dataclass
class Budget:
    cfg: ProviderConfig
    clock: Callable[[], float] = time.monotonic
    _minute: deque[tuple[float, int]] = field(default_factory=deque)
    _day: deque[tuple[float, int]] = field(default_factory=deque)
    cooldown_until: float = 0.0

    def _trim(self, now: float) -> None:
        while self._minute and self._minute[0][0] <= now - MINUTE:
            self._minute.popleft()
        while self._day and self._day[0][0] <= now - DAY:
            self._day.popleft()

    def blocked(self, estimate: int) -> tuple[str, float] | None:
        """(reason, seconds until it may clear) when a request must not be sent now."""
        now = self.clock()
        self._trim(now)
        if now < self.cooldown_until:
            return "cooling_down", self.cooldown_until - now
        c = self.cfg
        checks = (
            (len(self._minute) + 1 > c.requests_per_minute, "budget_rpm", self._minute, MINUTE),
            (
                sum(t for _, t in self._minute) + estimate > c.tokens_per_minute,
                "budget_tpm",
                self._minute,
                MINUTE,
            ),
            (len(self._day) + 1 > c.requests_per_day, "budget_rpd", self._day, DAY),
            (
                sum(t for _, t in self._day) + estimate > c.tokens_per_day,
                "budget_tpd",
                self._day,
                DAY,
            ),
        )
        for over, reason, window, span in checks:
            if over:
                wait = (window[0][0] + span - now) if window else span
                return reason, max(1.0, wait)
        return None

    def spend(self, tokens: int) -> None:
        now = self.clock()
        self._minute.append((now, tokens))
        self._day.append((now, tokens))

    def cool_down(self, seconds: float) -> None:
        self.cooldown_until = max(self.cooldown_until, self.clock() + seconds)


def estimate_tokens(messages: Sequence[ModelMessage]) -> int:
    chars = 0
    for m in messages:
        for p in getattr(m, "parts", []):
            content = getattr(p, "content", None) or getattr(p, "args", None)
            chars += len(str(content)) if content is not None else 0
    return chars // CHARS_PER_TOKEN + OUTPUT_ALLOWANCE


class BudgetedModel(WrapperModel):
    """One provider: checks its budget, records each call, cools down on 429/errors."""

    def __init__(self, wrapped: Model, cfg: ProviderConfig, budget: Budget | None = None) -> None:
        super().__init__(wrapped)
        self.cfg = cfg
        self.budget = budget or Budget(cfg)

    async def request(
        self,
        messages: list[ModelMessage],
        model_settings: ModelSettings | None,
        model_request_parameters: ModelRequestParameters,
    ) -> ModelResponse:
        estimate = estimate_tokens(messages)
        blocked = self.budget.blocked(estimate)
        if blocked is not None:
            reason, wait = blocked
            self._log(reason, 0, 0, 0.0)
            raise ProviderSkipped(self.cfg.model, f"{self.cfg.name}: {reason}", retry_after=wait)
        fallback_reason = _pending_fallback_reason()
        started = time.monotonic()
        try:
            response = await super().request(messages, model_settings, model_request_parameters)
        except ModelAPIError as e:
            elapsed = time.monotonic() - started
            if isinstance(e, ModelQuotaExceededError):
                result, wait = "quota_exceeded", max(e.retry_after or 0, QUOTA_COOLDOWN)
            elif isinstance(e, ModelRateLimitError) or getattr(e, "status_code", None) == 429:
                result, wait = "rate_limited", e.retry_after or RATE_LIMIT_COOLDOWN
            else:
                result, wait = "provider_error", e.retry_after or ERROR_COOLDOWN
            self.budget.cool_down(wait)
            self.budget.spend(0)  # the attempt counts against requests per minute/day
            self._log(result, 0, 0, elapsed)
            e.retry_after = wait
            raise
        elapsed = time.monotonic() - started
        u = response.usage
        # Some responses report no usage; count the estimate so the budget never undercounts.
        self.budget.spend(u.input_tokens + u.output_tokens or estimate)
        self._log("ok", u.input_tokens, u.output_tokens, elapsed, fallback_reason)
        return response

    def _log(
        self, result: str, tin: int, tout: int, seconds: float, fallback_reason: str | None = None
    ) -> None:
        _record(
            ModelCall(
                provider=self.cfg.name,
                model=self.cfg.model,
                result=result,
                input_tokens=tin,
                output_tokens=tout,
                latency_ms=int(seconds * 1000),
                fallback_reason=fallback_reason,
            )
        )


def routed(models: Sequence[BudgetedModel]) -> Model:
    if len(models) == 1:
        return models[0]
    return FallbackModel(models[0], *models[1:], fallback_on=(ModelAPIError,))


def build_provider_model(cfg: ProviderConfig, env: dict[str, str] | None = None) -> Model:
    key = (env if env is not None else dict(os.environ)).get(cfg.key_env, "")
    if not key:
        raise RuntimeError(f"{cfg.key_env} is not set (provider {cfg.name})")
    if cfg.kind == "groq":
        from pydantic_ai.models.groq import GroqModel, GroqModelSettings
        from pydantic_ai.providers.groq import GroqProvider

        settings = GroqModelSettings()
        if cfg.reasoning_effort:
            settings["groq_reasoning_effort"] = cfg.reasoning_effort
        from groq import AsyncGroq

        # max_retries=0: the SDK would otherwise sleep and retry 429s itself, hiding them
        # from the router, which should fall back to the next provider at once.
        client = AsyncGroq(api_key=key, max_retries=0, timeout=REQUEST_TIMEOUT)
        return GroqModel(cfg.model, provider=GroqProvider(groq_client=client), settings=settings)
    from google.genai.types import HttpRetryOptions
    from pydantic_ai.models.google import GoogleModel
    from pydantic_ai.providers.google import GoogleProvider

    return GoogleModel(
        cfg.model,
        provider=GoogleProvider(api_key=key, retry_options=HttpRetryOptions(attempts=1)),
    )


def build_router(config: ModelsConfig, env: dict[str, str] | None = None) -> Model:
    return routed([BudgetedModel(build_provider_model(p, env), p) for p in config.providers])


__all__ = [
    "Budget",
    "BudgetedModel",
    "ModelsConfig",
    "ProviderConfig",
    "ProviderSkipped",
    "build_router",
    "load_models_config",
    "routed",
    "start_recording",
]
