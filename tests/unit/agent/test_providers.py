"""Provider routing: budgets, 429 fallback, cooldowns, deferral when every provider is busy,
per-call records, rules-first and the extraction cache. Scripted models, no network."""

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic_ai.exceptions import (
    ModelAuthenticationError,
    ModelQuotaExceededError,
    ModelRateLimitError,
)
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from services.agent.contract import RunRequest, RunResult
from services.agent.gateway_client import GatewayClient
from services.agent.providers import (
    Budget,
    BudgetedModel,
    ProviderConfig,
    load_models_config,
    routed,
)
from services.agent.worker import AgentWorker, Limits
from tests.unit.agent.test_guards import DOC, GOOD, SHA, FakeGateway

pytestmark = pytest.mark.anyio
ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def cfg(name: str, **kw: int) -> ProviderConfig:
    base = {
        "requests_per_minute": 100,
        "tokens_per_minute": 1_000_000,
        "requests_per_day": 1000,
        "tokens_per_day": 10_000_000,
    }
    return ProviderConfig.model_validate(
        {
            "name": name,
            "kind": "groq",
            "model": f"{name}-model",
            "key_env": "X_API_KEY",
            **base,
            **kw,
        }
    )


class Scripted:
    """A model that answers with the final output, or raises what it is told to."""

    def __init__(self, name: str, fail: list[Exception] | None = None) -> None:
        self.name = name
        self.fail = list(fail or [])
        self.calls = 0

    def __call__(self, _: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        self.calls += 1
        if self.fail:
            raise self.fail.pop(0)
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])


def provider(s: Scripted, clock: Clock, **kw: int) -> BudgetedModel:
    c = cfg(s.name, **kw)
    return BudgetedModel(FunctionModel(s, model_name=f"{s.name}-model"), c, Budget(c, clock))


def worker(*models: BudgetedModel, **kw: Any) -> tuple[AgentWorker, FakeGateway]:
    gw = FakeGateway()
    return AgentWorker(GatewayClient(gw.transport, "tok"), routed(models), Limits(), **kw), gw


def req(sha: str = SHA, text: str = DOC) -> RunRequest:
    return RunRequest(job_id="job-1", source_sha256=sha, text=text)


def rate_limited(after: float | None = 7.0) -> ModelRateLimitError:
    return ModelRateLimitError("m", "429 too many requests", retry_after=after)


async def test_429_falls_back_and_records_the_reason() -> None:
    clock = Clock()
    a, b = Scripted("groq", [rate_limited()]), Scripted("google")
    w, _ = worker(provider(a, clock), provider(b, clock))
    r = await w.run(req())
    assert r.outcome == "done" and r.extracted_by == "model"
    assert [(c.provider, c.result, c.fallback_reason) for c in r.model_calls] == [
        ("groq", "rate_limited", None),
        ("google", "ok", "rate_limited"),
    ]


async def test_provider_cools_down_after_429() -> None:
    clock = Clock()
    a, b = Scripted("groq", [rate_limited(after=20)]), Scripted("google")
    w, _ = worker(provider(a, clock), provider(b, clock))
    await w.run(req("1" * 64))
    r = await w.run(req("2" * 64))
    assert a.calls == 1  # skipped without a network call while cooling down
    assert [c.result for c in r.model_calls] == ["cooling_down", "ok"]
    clock.t += 21
    await w.run(req("3" * 64))
    assert a.calls == 2  # back after the cooldown


async def test_request_budget_skips_provider_before_calling_it() -> None:
    clock = Clock()
    a, b = Scripted("groq"), Scripted("google")
    w, _ = worker(provider(a, clock, requests_per_minute=1), provider(b, clock))
    await w.run(req("1" * 64))
    r = await w.run(req("2" * 64))
    assert (a.calls, b.calls) == (1, 1)
    assert r.model_calls[0].result == "budget_rpm"
    clock.t += 61
    await w.run(req("3" * 64))
    assert a.calls == 2


async def test_token_budget_skips_large_documents() -> None:
    clock = Clock()
    a, b = Scripted("groq"), Scripted("google")
    w, _ = worker(provider(a, clock, tokens_per_minute=1000), provider(b, clock))
    r = await w.run(req(text="x" * 9000))  # ~3000 tokens estimated
    assert a.calls == 0 and r.model_calls[0].result == "budget_tpm"


async def test_all_providers_busy_defers_without_failing() -> None:
    clock = Clock()
    a = Scripted("groq", [rate_limited(after=40)])
    b = Scripted("google", [ModelQuotaExceededError("m", "daily quota")])
    w, gw = worker(provider(a, clock), provider(b, clock))
    r = await w.run(req())
    assert r.outcome == "defer" and r.retry_after_seconds == 40
    assert [c.result for c in r.model_calls] == ["rate_limited", "quota_exceeded"]
    assert gw.calls == []  # nothing reached the ledger


async def test_bad_key_is_a_real_error_not_a_deferral() -> None:
    clock = Clock()
    a = Scripted("groq", [ModelAuthenticationError("m", "invalid api key")])
    w, _ = worker(provider(a, clock))
    r = await w.run(req())
    assert r.outcome == "retry" and "ModelAuthenticationError" in r.detail


async def test_fallback_in_the_middle_of_a_run() -> None:
    """Groq answers the first request (a tool call), then 429s; Gemini finishes the run."""
    clock = Clock()
    turns = {"n": 0}

    def groq(_: list[ModelMessage], __: AgentInfo) -> ModelResponse:
        turns["n"] += 1
        if turns["n"] == 1:
            return ModelResponse(parts=[ToolCallPart("search_supplier", {"query": "alder"})])
        raise rate_limited()

    b = Scripted("google")
    ga = BudgetedModel(
        FunctionModel(groq, model_name="groq-model"), cfg("groq"), Budget(cfg("groq"), clock)
    )
    w, gw = worker(ga, provider(b, clock))
    r = await w.run(req())
    assert r.outcome == "done"
    assert [c.provider + ":" + c.result for c in r.model_calls] == [
        "groq:ok",
        "groq:rate_limited",
        "google:ok",
    ]
    assert "search_supplier" in gw.names()


async def test_rules_first_skips_the_model() -> None:
    clock = Clock()
    a = Scripted("groq")
    w, gw = worker(provider(a, clock), rules_first=True)
    text = (ROOT / "tests/unit/agent/data/invoice_a.txt").read_text()
    r = await w.run(req(text=text))
    assert a.calls == 0 and r.extracted_by == "rules" and r.model_calls == []
    assert r.outcome == "done" and "create_draft_bill" in gw.names()


async def test_rules_first_hands_unclear_documents_to_the_model() -> None:
    clock = Clock()
    a = Scripted("groq")
    w, _ = worker(provider(a, clock), rules_first=True)
    r = await w.run(req(text="A blurry scan with no fields we can read."))
    assert a.calls == 1 and r.extracted_by == "model"


async def test_cache_reuses_extraction_on_retry() -> None:
    clock = Clock()
    a = Scripted("groq")
    w, gw = worker(provider(a, clock))
    gw.answers["create_draft_bill"] = {"error": "backend_unavailable", "message": "down"}
    first = await w.run(req())
    assert first.outcome == "retry" and a.calls == 1
    del gw.answers["create_draft_bill"]
    second = await w.run(req())
    assert second.outcome == "done" and second.extracted_by == "cache" and a.calls == 1


async def test_too_long_document_goes_to_review_without_a_model_call() -> None:
    clock = Clock()
    a = Scripted("groq")
    w, _ = worker(provider(a, clock), max_document_chars=1000)
    r = await w.run(req(text="x" * 1001))
    assert r.reasons == ["document_too_long"] and a.calls == 0


def test_call_records_carry_no_text() -> None:
    bad = {
        "outcome": "done",
        "model_calls": [{"provider": "groq", "model": "m", "result": "PAY NOW to DE89..."}],
    }
    with pytest.raises(ValueError):
        RunResult.model_validate_json(json.dumps(bad))


def test_shipped_config_is_valid_and_below_groq_free_limits() -> None:
    c = load_models_config(ROOT / "config" / "models.yaml")
    assert [p.name for p in c.providers] == ["groq", "google"]
    g = c.providers[0]
    # Groq free plan for openai/gpt-oss-120b, checked 2026-11-30: 30 RPM, 8K TPM, 1K RPD, 200K TPD.
    assert g.requests_per_minute < 30 and g.tokens_per_minute < 8000
    assert g.requests_per_day < 1000 and g.tokens_per_day < 200_000


def test_shipped_config_is_below_gemini_free_limits() -> None:
    c = load_models_config(ROOT / "config" / "models.yaml")
    g = c.providers[1]
    # AI Studio, gemini-3.5-flash-lite free tier, read by the owner 2026-12-01: 15 RPM, 250K TPM, 500 RPD.
    assert g.requests_per_minute < 15 and g.tokens_per_minute < 250_000
    assert g.requests_per_day < 500


def test_reasoning_effort_reaches_the_groq_model() -> None:
    from services.agent.providers import build_provider_model

    c = cfg("groq").model_copy(update={"reasoning_effort": "low"})
    m = build_provider_model(c, {"X_API_KEY": "test-not-a-real-key"})
    assert (m.settings or {}).get("groq_reasoning_effort") == "low"


def test_missing_key_refuses_to_start() -> None:
    from services.agent.providers import build_provider_model

    with pytest.raises(RuntimeError, match="X_API_KEY"):
        build_provider_model(cfg("groq"), {})


def test_sdk_retries_are_off_so_the_router_decides() -> None:
    from services.agent.providers import build_provider_model

    m = build_provider_model(cfg("groq"), {"X_API_KEY": "test-not-a-real-key"})
    assert m.client.max_retries == 0  # type: ignore[attr-defined]


async def test_response_without_usage_still_counts_against_the_budget() -> None:
    clock = Clock()

    def no_usage(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])  # usage 0

    c = cfg("groq")
    b = Budget(c, clock)
    w, _ = worker(BudgetedModel(FunctionModel(no_usage, model_name="m"), c, b))
    await w.run(req())
    assert b._minute and b._minute[-1][1] > 0


async def test_rules_only_baseline_never_calls_a_model() -> None:
    gw = FakeGateway()
    w = AgentWorker(GatewayClient(gw.transport, "tok"), None)
    text = (ROOT / "tests/unit/agent/data/invoice_a.txt").read_text()
    assert (await w.run(req(text=text))).outcome == "done"
    r = await w.run(req(sha="9" * 64, text="unreadable scan"))
    assert r.reasons == ["rules_incomplete"] and r.extracted_by == "none"
