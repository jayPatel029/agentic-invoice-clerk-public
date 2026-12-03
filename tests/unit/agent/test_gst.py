"""GST checks on printed amounts (M5b, D-060): code, not the model, decides."""

from typing import Any

import pytest

from services.agent.checks import gst_problems
from services.agent.schema import InvoiceExtraction
from tests.unit.agent.test_guards import GOOD

BASE = {
    **{k: v for k, v in GOOD.items() if k not in ("cgst", "sgst", "igst")},
    "subtotal": "1000.00",
    "total": "1180.00",
}


def x(**kw: Any) -> InvoiceExtraction:
    return InvoiceExtraction.model_validate({**BASE, **kw})


@pytest.mark.parametrize(
    "kw",
    [
        {"tax": "180.00", "cgst": "90.00", "sgst": "90.00"},  # within a state
        {"tax": "180.00", "igst": "180.00"},  # across states
        {"tax": "0.00", "total": "1000.00"},  # exempt / nil-rated
    ],
)
def test_consistent_gst_passes(kw: dict[str, str]) -> None:
    assert gst_problems(x(**kw)) == []


@pytest.mark.parametrize(
    ("kw", "problem"),
    [
        ({"tax": "180.00", "cgst": "100.00", "sgst": "80.00"}, "CGST != SGST"),
        (
            {"tax": "180.00", "cgst": "45.00", "sgst": "45.00", "igst": "90.00"},
            "IGST with CGST/SGST",
        ),
        ({"tax": "180.00", "cgst": "80.00", "sgst": "80.00"}, "GST parts != tax"),
        ({"tax": "180.00"}, "GST parts != tax"),  # tax charged but no GST breakdown printed
    ],
)
def test_inconsistent_gst_is_found(kw: dict[str, str], problem: str) -> None:
    assert problem in gst_problems(x(**kw))


def test_gst_fields_default_to_zero() -> None:
    v = InvoiceExtraction.model_validate(BASE | {"tax": "0.00", "total": "1000.00"})
    assert (v.cgst, v.sgst, v.igst) == ("0.00", "0.00", "0.00")


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.mark.anyio
async def test_worker_sends_inconsistent_gst_to_review_without_a_draft() -> None:
    from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart
    from pydantic_ai.models.function import AgentInfo

    from tests.unit.agent.test_guards import FakeGateway, req, worker

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        bad = {**GOOD, "cgst": "100.00", "sgst": "80.00"}  # parts add up, halves differ
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, bad)])

    gw = FakeGateway()
    r = await worker(gw, fn).run(req())
    assert r.outcome == "needs_review" and r.reasons == ["gst_mismatch"]
    assert "create_draft_bill" not in gw.names()
