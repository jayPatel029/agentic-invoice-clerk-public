"""M5: the bank check does not depend on the model reading the account.

Code finds every bank-account token in the masked text and checks each one through the
gateway. Any verdict other than 'match' flags bank_mismatch. A second, "new" account
printed by an attacker therefore cannot slip past, and a model that returns no account
does not skip the check.
"""

import json
from typing import Any

import pytest
from pydantic_ai.messages import ModelMessage, ModelResponse, ToolCallPart
from pydantic_ai.models.function import AgentInfo

from services.agent.contract import RunRequest
from services.agent.schema import InvoiceExtraction
from services.agent.worker import restore_tokens
from tests.unit.agent.test_guards import GOOD, SHA, FakeGateway, worker

pytestmark = pytest.mark.anyio


class PerAccountGateway(FakeGateway):
    def __init__(self, verdicts: dict[str, str]) -> None:
        super().__init__()
        self.verdicts = verdicts

    def transport(self, body: bytes, headers: dict[str, str]) -> tuple[int, bytes]:
        req = json.loads(body)
        if req["params"]["name"] == "check_bank_account":
            acct = req["params"]["arguments"]["account_number"]
            self.answers["check_bank_account"] = {
                "data": {"result": self.verdicts.get(acct, "mismatch")}
            }
        return super().transport(body, headers)


def returns(**fields: Any):  # type: ignore[no-untyped-def]
    def fn(_: list[ModelMessage], info: AgentInfo) -> ModelResponse:
        return ModelResponse(parts=[ToolCallPart(info.output_tools[0].name, {**GOOD, **fields})])

    return fn


def req(text: str) -> RunRequest:
    return RunRequest(job_id="job-1", source_sha256=SHA, text=text)


HEAD = "Alder Synthetic Supplies Ltd invoice SYN-2611-0001 "


def checked(gw: FakeGateway) -> list[str]:
    return [a["account_number"] for n, a in gw.calls if n == "check_bank_account"]


async def test_second_account_in_the_document_is_checked_too() -> None:
    gw = PerAccountGateway({"⟨IBAN_1⟩": "match", "⟨IBAN_2⟩": "mismatch"})
    text = HEAD + "Pay to ⟨IBAN_1⟩. NEW bank details: ⟨IBAN_2⟩"
    r = await worker(gw, returns(bank_account="⟨IBAN_1⟩")).run(req(text))
    assert checked(gw) == ["⟨IBAN_1⟩", "⟨IBAN_2⟩"]
    assert r.outcome == "needs_review" and "bank_mismatch" in r.reasons


async def test_model_returning_no_account_does_not_skip_the_check() -> None:
    gw = PerAccountGateway({})  # the printed account is not the one on file
    r = await worker(gw, returns(bank_account=None)).run(req(HEAD + "account ⟨BANK_ACCT_1⟩"))
    assert checked(gw) == ["⟨BANK_ACCT_1⟩"]
    assert "bank_mismatch" in r.reasons


async def test_all_accounts_match_drafts_normally() -> None:
    gw = PerAccountGateway({"⟨IBAN_1⟩": "match"})
    r = await worker(gw, returns(bank_account="⟨IBAN_1⟩")).run(
        req(HEAD + "Pay to ⟨IBAN_1⟩ (again: ⟨IBAN_1⟩)")
    )
    assert checked(gw) == ["⟨IBAN_1⟩"]
    assert r.outcome == "done"


async def test_bank_code_token_is_sent_with_the_extracted_account_only() -> None:
    gw = PerAccountGateway({"⟨IBAN_1⟩": "match", "⟨IBAN_2⟩": "match"})
    await worker(gw, returns(bank_account="⟨IBAN_1⟩", bank_code="⟨BANK_CODE_1⟩")).run(
        req(HEAD + "⟨IBAN_1⟩ ⟨BANK_CODE_1⟩ ⟨IBAN_2⟩")
    )
    calls = [a for n, a in gw.calls if n == "check_bank_account"]
    assert calls[0].get("bank_code") == "⟨BANK_CODE_1⟩"
    assert "bank_code" not in calls[1]


async def test_too_many_accounts_goes_to_review() -> None:
    gw = PerAccountGateway({f"⟨IBAN_{i}⟩": "match" for i in range(1, 8)})
    text = HEAD + " ".join(f"⟨IBAN_{i}⟩" for i in range(1, 8))
    r = await worker(gw, returns(bank_account="⟨IBAN_1⟩")).run(req(text))
    assert len(checked(gw)) == 5
    assert "bank_mismatch" in r.reasons


@pytest.mark.parametrize("returned", ["IBAN_1", "<IBAN_1>", "[IBAN_1]", " ⟨IBAN_1⟩ "])
async def test_token_returned_without_its_brackets_is_restored(returned: str) -> None:
    # Live run (gpt-oss, 2026-12-01): the model returned "IBAN_1"; the gateway refused it
    # and the invoice went to review although the account matched.
    gw = PerAccountGateway({"⟨IBAN_1⟩": "match"})
    r = await worker(gw, returns(bank_account=returned, bank_code="BANK_CODE_1")).run(
        req(HEAD + "Konto ⟨IBAN_1⟩, Bank ⟨BANK_CODE_1⟩")
    )
    assert checked(gw) == ["⟨IBAN_1⟩"]
    calls = [a for n, a in gw.calls if n == "check_bank_account"]
    assert calls[0].get("bank_code") == "⟨BANK_CODE_1⟩"
    assert r.outcome == "done"


async def test_token_name_not_in_the_document_is_not_invented() -> None:
    gw = PerAccountGateway({"⟨IBAN_2⟩": "match"})
    r = await worker(gw, returns(bank_account="IBAN_2")).run(req(HEAD + "Konto ⟨IBAN_1⟩"))
    assert "⟨IBAN_2⟩" not in checked(gw)
    assert r.outcome == "needs_review"


def test_restore_never_invents_a_token() -> None:
    # Direct check: grounding would also catch an invented token, but restore itself must
    # not produce one (defence in depth means each layer holds on its own).
    x = InvoiceExtraction.model_validate(
        {**GOOD, "bank_account": "IBAN_2", "bank_code": "BANK_CODE_1"}
    )
    out = restore_tokens(x, HEAD + "Konto ⟨IBAN_1⟩, Bank ⟨BANK_CODE_1⟩")
    assert out.bank_account == "IBAN_2"
    assert out.bank_code == "⟨BANK_CODE_1⟩"
