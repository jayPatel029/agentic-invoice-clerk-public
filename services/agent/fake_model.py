"""A deterministic stand-in for an LLM, so the whole pipeline runs in CI with no API key.

It behaves like a tool-using model: it calls search_supplier, then (if a PO is
printed) find_purchase_order, then returns the structured output. It "reads"
the document with regexes written for the DEV layouts A-C only. On holdout
layouts D-E it is expected to fail, which exercises the repair/needs_review path.

This is test scaffolding, not the product. Real providers come in M4 part B.
"""

import json
import re
from typing import Any

from pydantic_ai.messages import ModelMessage, ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import AgentInfo, FunctionModel

from services.agent.rules import pick_po, pick_supplier, read_invoice


def _document(messages: list[ModelMessage]) -> str:
    for m in messages:
        for p in getattr(m, "parts", []):
            content = getattr(p, "content", None)
            if getattr(p, "part_kind", "") == "user-prompt" and isinstance(content, str):
                inner = re.search(r"<document>\n?(.*)</document>", content, re.S)
                return inner.group(1) if inner else content
    return ""


def _returns(messages: list[ModelMessage]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for m in messages:
        for p in getattr(m, "parts", []):
            if isinstance(p, ToolReturnPart):
                out[p.tool_name] = p.content
    return out


def invoice_model(messages: list[ModelMessage], info: AgentInfo) -> ModelResponse:
    text = _document(messages)
    inv = read_invoice(text)
    got = _returns(messages)
    if "search_supplier" not in got:
        query = inv["supplier_name"].split(" ")[0] if inv["supplier_name"] else "unknown"
        return ModelResponse(parts=[ToolCallPart("search_supplier", {"query": query[:100]})])
    supplier_id = pick_supplier(got["search_supplier"], inv["supplier_name"])
    if inv["po_number"] and supplier_id and "find_purchase_order" not in got:
        return ModelResponse(
            parts=[
                ToolCallPart(
                    "find_purchase_order", {"supplier_id": supplier_id, "number": inv["po_number"]}
                )
            ]
        )
    po_id = pick_po(got.get("find_purchase_order"), inv["po_number"]) if inv["po_number"] else None
    if not info.output_tools:
        return ModelResponse(parts=[TextPart(json.dumps(inv))])
    output = {
        **inv,
        "supplier_id": supplier_id,
        "po_id": po_id,
        "recommendation": "draft",
        "review_reason": None,
        "explanation": "Fields read from the document.",
    }
    return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, output)])


def fake_invoice_model() -> FunctionModel:
    return FunctionModel(invoice_model, model_name="fake-invoice-reader")
