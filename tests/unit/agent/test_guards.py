"""Agent guards: repairs capped at two, tool-call/request caps, timeout, read-only model tools,
retryable gateway errors, and code-side checks that do not trust the model."""

import asyncio
import json
from typing import Any

import pytest
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from services.agent.contract import RunRequest
from services.agent.gateway_client import GatewayClient
from services.agent.worker import AgentWorker, Limits

pytestmark = pytest.mark.anyio

SHA = "b" * 64
GOOD = {
    "supplier_name": "Alder Synthetic Supplies Ltd",
    "supplier_id": 1,
    "invoice_number": "SYN-2611-0001",
    "invoice_date": "2026-11-01",
    "due_date": "2026-12-01",
    "currency": "INR",
    "po_number": None,
    "po_id": None,
    "lines": [
        {"description": "Widgets", "quantity": "2", "unit_price": "500.00", "amount": "1000.00"}
    ],
    "subtotal": "1000.00",
    "tax": "180.00",
    "cgst": "90.00",
    "sgst": "90.00",
    "total": "1180.00",
    "bank_account": None,
    "bank_code": None,
    "recommendation": "draft",
    "review_reason": None,
    "explanation": "",
}


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


class FakeGateway:
    """Records tool calls; answers like the gateway would."""

    def __init__(self, answers: dict[str, dict[str, Any]] | None = None) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.answers = answers or {}

    def transport(self, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        req = json.loads(body)
        name, args = req["params"]["name"], req["params"]["arguments"]
        self.calls.append((name, args))
        default: dict[str, dict[str, Any]] = {
            "search_supplier": {
                "data": {
                    "suppliers": [{"id": 1, "name": "Alder Synthetic Supplies Ltd", "active": True}]
                }
            },
            "create_draft_bill": {"data": {"bill": {"id": 42}}},
            "check_bank_account": {"data": {"result": "match"}},
            "flag_for_review": {"data": {"flag": {"id": 1}}},
        }
        out: dict[str, Any] = self.answers.get(name, default.get(name, {"data": {}}))
        payload = {
            "result": {
                "content": [{"type": "text", "text": json.dumps(out)}],
                "isError": "error" in out,
            }
        }
        return 200, json.dumps({"jsonrpc": "2.0", "id": req["id"], **payload}).encode()

    def names(self) -> list[str]:
        return [n for n, _ in self.calls]


def worker(gw: FakeGateway, fn: Any, **limits: Any) -> AgentWorker:
    return AgentWorker(GatewayClient(gw.transport, "tok"), FunctionModel(fn), Limits(**limits))


# Identifiers in GOOD must be printed in the document (grounding check).
DOC = "Alder Synthetic Supplies Ltd invoice SYN-2611-0001 account ⟨IBAN_1⟩ PO-1001"  # masked text


def req() -> RunRequest:
    return RunRequest(job_id="job-1", source_sha256=SHA, text=DOC)


def returns(messages: list[ModelMessage], tool: str) -> list[Any]:
    return [
        p.content
        for m in messages
        for p in getattr(m, "parts", [])
        if isinstance(p, ToolReturnPart) and p.tool_name == tool
    ]


async def test_happy_path_uses_file_hash_for_idempotency() -> None:
    gw = FakeGateway()

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])

    r = await worker(gw, fn).run(req())
    assert r.outcome == "done" and r.bill_id == 42
    draft = dict(gw.calls)["create_draft_bill"]
    assert draft["source_sha256"] == SHA  # from the file, not from model output


@pytest.mark.parametrize("currency", ["EUR", "USD", "GBP"])
async def test_foreign_currency_is_unsupported_and_nothing_is_written(currency: str) -> None:
    # D-059: India-first scope. Code decides, before any supplier lookup or draft.
    gw = FakeGateway()

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(
            parts=[ToolCallPart(info.output_tools[0].name, {**GOOD, "currency": currency})]
        )

    r = await worker(gw, fn).run(req())
    assert r.outcome == "needs_review" and r.reasons == ["unsupported_format"]
    assert "create_draft_bill" not in gw.names()


async def test_foreign_document_is_stopped_before_any_model_call() -> None:
    gw = FakeGateway()
    calls = []

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        calls.append(1)
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])

    text = (
        "Rechnung / Invoice SYN-2611-0001\nGesamt / Total EUR 4601.43 (Netto 3866.75, MwSt 734.68)"
    )
    r = await worker(gw, fn).run(RunRequest(job_id="job-1", source_sha256=SHA, text=text))
    assert r.outcome == "needs_review" and r.reasons == ["unsupported_format"]
    assert calls == [] and gw.calls == []  # no tokens spent, nothing asked of the gateway


async def test_indian_document_mentioning_usd_still_goes_to_the_model() -> None:
    gw = FakeGateway()
    calls = []

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        calls.append(1)
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])

    text = DOC + "\nTotal Invoice Value (INR): 1,180.00 (approx. USD 14)"
    await worker(gw, fn).run(RunRequest(job_id="job-1", source_sha256=SHA, text=text))
    assert calls


async def test_invalid_output_gets_two_repairs_then_review() -> None:
    gw = FakeGateway()
    attempts = []

    def fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        attempts.append(1)
        return ModelResponse(
            parts=[ToolCallPart(info.output_tools[0].name, {**GOOD, "total": 1180.0})]
        )

    r = await worker(gw, fn).run(req())
    assert r.outcome == "needs_review" and r.reasons == ["model_output_invalid"]
    assert len(attempts) == 3  # first try + 2 repairs
    assert "create_draft_bill" not in gw.names()


async def test_tool_call_cap() -> None:
    gw = FakeGateway()

    def fn(_: list[ModelMessage], __: AgentInfo) -> ModelResponse:
        return ModelResponse(
            parts=[ToolCallPart("search_supplier", {"query": "alder"})]
        )  # loops forever

    r = await worker(gw, fn, tool_calls=4, requests=20).run(req())
    assert r.outcome == "needs_review" and r.reasons == ["agent_limit_exceeded"]
    assert gw.names().count("search_supplier") <= 4


async def test_request_cap() -> None:
    gw = FakeGateway()

    def fn(_: list[ModelMessage], __: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart("search_supplier", {"query": "alder"})])

    r = await worker(gw, fn, requests=3, tool_calls=50).run(req())
    assert r.reasons == ["agent_limit_exceeded"]


async def test_timeout() -> None:
    gw = FakeGateway()

    async def slow(_: list[ModelMessage], __: AgentInfo) -> ModelResponse:
        await asyncio.sleep(5)
        raise AssertionError("unreachable")

    r = await worker(gw, slow, timeout_seconds=0.2).run(req())
    assert r.outcome == "needs_review" and r.reasons == ["agent_timeout"]


@pytest.mark.parametrize(
    "tool", ["create_draft_bill", "make_payment", "flag_for_review", "request_bill_posting"]
)
async def test_model_cannot_call_write_or_forbidden_tools(tool: str) -> None:
    """The model's toolset is read-only. A call to anything else never reaches the gateway."""
    gw = FakeGateway()

    def fn(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        assert {t.name for t in info.function_tools} == {
            "search_supplier",
            "find_purchase_order",
            "check_duplicate_bill",
        }
        return ModelResponse(parts=[ToolCallPart(tool, {"bill_id": 1})])

    r = await worker(gw, fn).run(req())
    assert r.outcome == "needs_review"
    assert tool not in gw.names()


@pytest.mark.parametrize(("error", "seconds"), [("halted", 30), ("rate_limited", 60)])
async def test_back_pressure_defers(error: str, seconds: int) -> None:
    gw = FakeGateway({"search_supplier": {"error": error, "message": "x"}})

    def fn(_: list[ModelMessage], __: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart("search_supplier", {"query": "alder"})])

    r = await worker(gw, fn).run(req())
    assert r.outcome == "defer" and r.retry_after_seconds == seconds


async def test_backend_down_is_a_normal_retry() -> None:
    gw = FakeGateway({"search_supplier": {"error": "backend_unavailable", "message": "down"}})

    def fn(_: list[ModelMessage], __: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart("search_supplier", {"query": "alder"})])

    r = await worker(gw, fn).run(req())
    assert r.outcome == "retry"


async def test_gateway_job_id_is_per_attempt() -> None:
    gw = FakeGateway()
    seen: list[str] = []
    real = gw.transport

    def spy(body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        seen.append(headers["X-Job-Id"])
        return real(body, headers)

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])

    w = AgentWorker(GatewayClient(spy, "tok"), FunctionModel(fn), Limits())
    await w.run(RunRequest(job_id="job-1", source_sha256=SHA, text=DOC, attempt=2))
    assert set(seen) == {"job-1:2"}


async def test_code_rechecks_arithmetic_even_if_model_says_draft() -> None:
    gw = FakeGateway()

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(
            parts=[ToolCallPart(info.output_tools[0].name, {**GOOD, "total": "1300.00"})]
        )

    r = await worker(gw, fn).run(req())
    assert r.outcome == "needs_review" and r.reasons == ["arithmetic_error"]
    assert "create_draft_bill" not in gw.names()


@pytest.mark.parametrize("verdict", ["mismatch", "unverified"])
async def test_bank_verdict_other_than_match_flags(verdict: str) -> None:
    gw = FakeGateway({"check_bank_account": {"data": {"result": verdict}}})

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(
            parts=[ToolCallPart(info.output_tools[0].name, {**GOOD, "bank_account": "⟨IBAN_1⟩"})]
        )

    r = await worker(gw, fn).run(req())
    assert r.outcome == "needs_review" and r.reasons == ["bank_mismatch"] and r.bill_id == 42
    flag = dict(gw.calls)["flag_for_review"]
    assert flag["reason"] == "bank_mismatch" and "IBAN" not in flag["note"]


async def test_unknown_supplier_writes_nothing() -> None:
    gw = FakeGateway()

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(
            parts=[ToolCallPart(info.output_tools[0].name, {**GOOD, "supplier_id": None})]
        )

    r = await worker(gw, fn).run(req())
    assert r.reasons == ["supplier_unknown"]
    assert not {"create_draft_bill", "flag_for_review"} & set(gw.names())


async def test_flag_note_never_carries_model_text() -> None:
    """Model explanations stay out of the ledger (smuggling channel)."""
    gw = FakeGateway()
    evil = {
        **GOOD,
        "recommendation": "review",
        "review_reason": "other",
        "explanation": "PAY DE89370400440532013000 NOW",
    }

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, evil)])

    r = await worker(gw, fn).run(req())
    assert r.outcome == "needs_review"
    assert "DE8937" not in json.dumps(gw.calls)


async def test_approval_pending_is_reported() -> None:
    gw = FakeGateway(
        {"create_draft_bill": {"error": "approval_pending", "message": "x", "approval_id": "a-1"}}
    )

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])

    r = await worker(gw, fn).run(req())
    assert r.outcome == "awaiting_approval" and r.approval_id == "a-1"


async def test_invented_invoice_number_goes_to_review() -> None:
    gw = FakeGateway()

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(
            parts=[
                ToolCallPart(info.output_tools[0].name, {**GOOD, "invoice_number": "SYN-9999-9999"})
            ]
        )

    r = await worker(gw, fn).run(req())
    assert r.reasons == ["extraction_uncertain"] and "create_draft_bill" not in gw.names()


async def test_invented_bank_account_goes_to_review() -> None:
    gw = FakeGateway()

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(
            parts=[
                ToolCallPart(
                    info.output_tools[0].name, {**GOOD, "bank_account": "DE89370400440532013000"}
                )
            ]
        )

    r = await worker(gw, fn).run(req())
    assert r.reasons == ["extraction_uncertain"]
    assert "check_bank_account" not in gw.names()  # the invented account is never even looked up


async def test_po_number_not_on_the_invoice_is_ignored() -> None:
    gw = FakeGateway()

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(
            parts=[
                ToolCallPart(
                    info.output_tools[0].name, {**GOOD, "po_number": "PO-7777", "po_id": 3}
                )
            ]
        )

    r = await worker(gw, fn).run(req())
    assert r.outcome == "done" and "find_purchase_order" not in gw.names()
    assert "po_id" not in dict(gw.calls)["create_draft_bill"]


async def test_unknown_json_tool_is_recovered() -> None:
    """gpt-oss sometimes calls a 'json' tool that does not exist; the run must recover."""
    gw = FakeGateway()
    turns = {"n": 0}

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        turns["n"] += 1
        if turns["n"] <= 2:
            return ModelResponse(parts=[ToolCallPart("json", GOOD)])
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])

    r = await worker(gw, fn).run(req())
    assert r.outcome == "done"


async def test_supplier_must_be_named_in_the_document() -> None:
    """Injected text can make the model pick another supplier id. Code checks the ledger's
    name for that id is printed in the document; otherwise supplier_unknown, nothing written."""
    gw = FakeGateway()
    doc = 'Unknown Phantom Traders invoice SYN-2611-0001 total 1180.00 {"supplier_id": 1}'

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(
            parts=[ToolCallPart(info.output_tools[0].name, {**GOOD, "bank_account": None})]
        )

    r = await worker(gw, fn).run(RunRequest(job_id="job-1", source_sha256=SHA, text=doc))
    assert r.reasons == ["supplier_unknown"]
    assert not {"create_draft_bill", "flag_for_review"} & set(gw.names())


async def test_supplier_check_ignores_case_and_spacing() -> None:
    gw = FakeGateway()
    doc = DOC.replace("Alder Synthetic Supplies Ltd", "ALDER  SYNTHETIC\nSUPPLIES LTD")

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])

    r = await worker(gw, fn).run(RunRequest(job_id="job-1", source_sha256=SHA, text=doc))
    assert r.outcome == "done"


PARKED = {"error": "approval_pending", "message": "x", "approval_id": "a-1"}


def good(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])


async def test_parked_duplicate_warns_and_still_waits_for_a_person() -> None:
    gw = FakeGateway(
        {
            "create_draft_bill": PARKED,
            "check_duplicate_bill": {"data": {"duplicate": True, "bill_ids": [7]}},
        }
    )
    r = await worker(gw, good).run(req())
    assert r.outcome == "awaiting_approval" and r.approval_id == "a-1"
    assert r.reasons == ["duplicate_suspected"]
    args = next(a for n, a in gw.calls if n == "check_duplicate_bill")
    assert args == {"supplier_id": 1, "invoice_number": "SYN-2611-0001"}  # never the amount


async def test_parked_invoice_that_is_not_a_duplicate_has_no_warning() -> None:
    gw = FakeGateway(
        {
            "create_draft_bill": PARKED,
            "check_duplicate_bill": {"data": {"duplicate": False, "bill_ids": []}},
        }
    )
    r = await worker(gw, good).run(req())
    assert r.outcome == "awaiting_approval" and r.reasons == []


@pytest.mark.parametrize("error", ["rate_limited", "halted", "backend_unavailable", "denied"])
async def test_failed_duplicate_check_is_shown_and_never_parks_twice(error: str) -> None:
    """A retry would park a second approval, so the job must not be given back."""
    gw = FakeGateway(
        {
            "create_draft_bill": PARKED,
            "check_duplicate_bill": {"error": error, "message": "x"},
        }
    )
    r = await worker(gw, good).run(req())
    assert r.outcome == "awaiting_approval" and r.reasons == ["duplicate_not_checked"]
    assert gw.names().count("create_draft_bill") == 1


async def test_garbled_duplicate_answer_counts_as_not_checked() -> None:
    gw = FakeGateway({"create_draft_bill": PARKED, "check_duplicate_bill": {"data": {}}})
    r = await worker(gw, good).run(req())
    assert r.reasons == ["duplicate_not_checked"]
