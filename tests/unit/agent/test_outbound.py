"""Outbound scan (M5, security-critical): the last check before a prompt leaves for a model
provider. It is independent of the masker (own patterns, own code), so one bug does not
open both doors. A hit blocks the call and quarantines the job.
"""

import ast
import json
from pathlib import Path

import pytest
from pydantic_ai.messages import (
    BinaryContent,
    ModelMessage,
    ModelRequest,
    ModelResponse,
    ToolCallPart,
    UserPromptPart,
)
from pydantic_ai.models.function import AgentInfo

from services.agent.contract import RunRequest
from services.agent.outbound import OutboundLeak, check_messages, scan
from tests.unit.agent.test_guards import GOOD, SHA, FakeGateway, worker

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize(
    "text, kind",
    [
        ("pay GB44ALDR20041531926819 now", "iban"),
        ("pay GB44 ALDR 2004 1531 9268 19 now", "iban"),
        ("mail jonas@birch.example", "email"),
        ("call +44 20 7946 0412", "phone"),
        ("A/c 50100045219876", "digits"),
        ("ref 020 7946 0321 x", "digits"),
        ("GSTIN 29AACCC4521K1ZN", "gstin"),
        ("PAN AAPFU0939F", "pan"),
        ("IFSC CEDR0004521", "ifsc"),
        ("pay rohan.k@okaxis today", "upi"),
        ("UPI 9845012345@ybl", "upi"),
        ("Tel 022-40123456", "phone_in"),
        ("call 080-4123 7788", "phone_in"),
        ("+91-98450-12345", "phone"),
    ],
)
def test_scan_finds_raw_values(text: str, kind: str) -> None:
    assert kind in scan(text)


@pytest.mark.parametrize(
    "text",
    [
        "Pay to account: ⟨IBAN_1⟩  Bank code: ⟨BANK_CODE_1⟩  Contact: ⟨PERSON_1⟩",
        "Subtotal: 1234567.89 Tax: 259259.26 Total: 1493827.15",
        "Invoice SYN-2611-0501 dated 2026-11-01, due 2026-12-01, PO-1001",
        json.dumps({"invoice_date": "2026-11-01", "due_date": "2026-12-01", "total": "72600.00"}),
        json.dumps(
            {"suppliers": [{"id": 1, "name": "Alder Synthetic Supplies Ltd", "active": True}]}
        ),
        "Widgets 2 500.00 1000.00\nGaskets 10 1.55 15.50",
        "Invoice Date: 06-11-2026   Due Date: 06/12/2026",
        "Taxable Value: 1,18,000.00  CGST @ 9%: 10,620.00",
        "Place of Supply: Maharashtra (27)  HSN 8479  SAC 998719",
        "Amount in words: Rupees One Lakh Eighteen Thousand Only",
    ],
)
def test_scan_ignores_masked_and_ordinary_text(text: str) -> None:
    assert scan(text) == []


def test_scan_is_independent_of_the_masker() -> None:
    tree = ast.parse((ROOT / "services" / "agent" / "outbound.py").read_text())
    imported: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom):
            imported.add(n.module or "")
        elif isinstance(n, ast.Import):
            imported.update(a.name for a in n.names)
    assert not any("masker" in m for m in imported)


def test_no_false_positives_on_masked_generated_invoices(tmp_path: Path) -> None:
    from data_gen.invoices.generator import generate
    from services.jobs.extract import extract
    from services.masker.masker import mask

    invs = generate(tmp_path, count=44, seed=13)
    hits = {}
    for inv in invs:
        if inv.variant == "scanned":
            continue
        p = next(tmp_path.rglob(inv.file))
        found = scan(mask(extract(p).text).text)
        if found:
            hits[inv.file] = found
    assert hits == {}


# ------------------------------------------------------------------ in the worker


class Spy:
    def __init__(self) -> None:
        self.calls = 0

    def __call__(self, _: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        self.calls += 1
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])


def req(text: str) -> RunRequest:
    return RunRequest(job_id="job-1", source_sha256=SHA, text=text)


@pytest.mark.anyio
async def test_raw_value_in_the_prompt_blocks_the_call_and_quarantines() -> None:
    spy = Spy()
    r = await worker(FakeGateway(), spy).run(
        req("Alder Synthetic Supplies Ltd invoice SYN-2611-0001 pay to GB44ALDR20041531926819")
    )
    assert spy.calls == 0  # the model was never called
    assert r.outcome == "quarantined" and r.reasons == ["outbound_leak"]
    assert r.bill_id is None


@pytest.mark.anyio
async def test_raw_value_in_a_tool_result_blocks_the_next_call() -> None:
    gw = FakeGateway(
        {"search_supplier": {"data": {"suppliers": [{"id": 1, "name": "x@leak.example"}]}}}
    )
    calls = {"n": 0}

    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        calls["n"] += 1
        return ModelResponse(parts=[ToolCallPart("search_supplier", {"query": "Alder"})])

    r = await worker(gw, fn).run(req("Alder Synthetic Supplies Ltd invoice SYN-2611-0001"))
    assert calls["n"] == 1  # the second request, carrying the tool result, never went out
    assert r.outcome == "quarantined" and r.reasons == ["outbound_leak"]


@pytest.mark.anyio
async def test_masked_document_goes_through() -> None:
    spy = Spy()
    r = await worker(FakeGateway(), spy).run(
        req("Alder Synthetic Supplies Ltd invoice SYN-2611-0001 account ⟨IBAN_1⟩")
    )
    assert spy.calls == 1 and r.outcome == "done"


@pytest.mark.parametrize(
    "content",
    [
        [BinaryContent(data=b"\x89PNG\r\n\x1a\n", media_type="image/png")],
        ["see the scan:", BinaryContent(data=b"%PDF-1.7", media_type="application/pdf")],
    ],
)
def test_binary_content_is_never_sent(content: list[object]) -> None:
    # A page image or file would carry every value unmasked. Scans stop at intake
    # (test_scan_goes_to_review); this is the second layer if one ever got this far.
    msg = ModelRequest(parts=[UserPromptPart(content=content)])  # type: ignore[arg-type]
    with pytest.raises(OutboundLeak) as e:
        check_messages([msg])
    assert e.value.kinds == ["binary"]


def test_any_other_non_text_part_content_is_blocked() -> None:
    # Fallback for part types the scan does not know (a future pydantic-ai part, raw
    # bytes): anything that is not text is treated as binary and blocked.
    from types import SimpleNamespace

    msg = SimpleNamespace(parts=[SimpleNamespace(content=b"\x89PNG\r\n\x1a\n")])
    with pytest.raises(OutboundLeak) as e:
        check_messages([msg])  # type: ignore[list-item]
    assert e.value.kinds == ["binary"]
