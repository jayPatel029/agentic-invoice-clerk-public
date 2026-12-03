"""Leakage test (M5): from the PDF to everything that leaves the agent.

Generated invoices (all five layouts, holdout included) are extracted and masked as intake
does. The worker then runs with a recording model and a recording gateway. No sensitive
value may appear in what the model receives or in any tool-call argument.

One known exception is asserted, not hidden: holdout layout E prints the contact as
"Served by <name>" with no label, and the masker does not find it (see evals/masking.py).
"""

import json
import re
from pathlib import Path
from typing import Any

import pytest
from pydantic_ai.messages import ModelMessage, ModelMessagesTypeAdapter, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo

from data_gen.invoices.generator import SENSITIVE_FIELDS, generate
from services.agent.contract import RunRequest
from services.jobs.extract import extract
from services.masker.masker import mask
from tests.unit.agent.test_guards import GOOD, SHA, FakeGateway, worker

KNOWN_MISS = {("E", "contact")}


def squash(s: str) -> str:
    return re.sub(r"\s", "", s).casefold()


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.mark.anyio
async def test_no_sensitive_value_reaches_the_model_or_the_gateway(tmp_path: Path) -> None:
    invoices = [i for i in generate(tmp_path, count=40, seed=21) if i.variant != "scanned"]
    assert {i.layout for i in invoices} == {"A", "B", "C", "D", "E", "F"}
    leaks: list[tuple[str, str]] = []
    known: list[str] = []
    for inv in invoices:
        sent: list[str] = []

        def model(
            messages: list[ModelMessage], info: AgentInfo, sent: list[str] = sent
        ) -> ModelResponse:
            raw = json.loads(ModelMessagesTypeAdapter.dump_json(messages))
            sent.append(json.dumps(raw, ensure_ascii=False))  # keep ß, ü as characters
            return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, GOOD)])

        masked = mask(extract(next(tmp_path.rglob(inv.file))).text).text
        gw = FakeGateway()
        r = await worker(gw, model).run(RunRequest(job_id="j", source_sha256=SHA, text=masked))
        if inv.variant == "foreign":  # stopped by code before any model call (D-059)
            assert not sent and r.reasons == ["unsupported_format"]
            continue
        assert sent, "the model was not called"
        outbound = squash(" ".join(sent) + " " + repr(gw.calls))
        for field in SENSITIVE_FIELDS:
            value: Any = getattr(inv, field)
            if value and squash(value) in outbound:
                if (inv.layout, field) in KNOWN_MISS:
                    known.append(inv.file)
                else:
                    leaks.append((inv.file, field))
    assert leaks == []
    # The known miss is real; if it ever disappears, update the walkthrough and this test.
    assert known
