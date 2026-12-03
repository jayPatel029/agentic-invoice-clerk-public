"""Pipeline step 8: vault tokens are resolved only where the policy allows, for the calling
job only, and the audit log keeps the token (M5, security-critical)."""

import logging
from typing import Any

import pytest

from services.gateway.adapters.fake import FakeAdapter
from services.gateway.approvals import MemoryApprovalStore
from services.gateway.audit import MemoryAuditSink
from services.gateway.identity import AgentRegistry
from services.gateway.killswitch import MemoryKillSwitch
from services.gateway.pipeline import Gateway
from services.gateway.policy import load_policy
from services.gateway.ratelimit import MemoryRateLimiter
from services.gateway.results import Success, ToolError
from services.gateway.vault_resolver import TamperedToken, VaultTokenResolver
from tests.unit.gateway.conftest import POLICY, TOKEN, Clock, draft

JOB = "0b7c2a52-9f4e-4c41-8d2b-5d7f0c1a9e11"
OTHER_JOB = "5f0e9d1c-2b3a-4c5d-8e7f-a1b2c3d4e5f6"
ALDER_ACCOUNT = "50200041271935"


class Store:
    def __init__(self) -> None:
        self.rows = {
            (JOB, "⟨BANK_ACCT_1⟩"): ALDER_ACCOUNT,
            (JOB, "⟨BANK_CODE_1⟩"): "ALDB0002741",
            (JOB, "⟨IBAN_2⟩"): "50200000000000",
            (JOB, "⟨PERSON_1⟩"): "Aoife Brennan",
            (JOB, "⟨BANK_ACCT_9⟩"): "not<a>valid account!",
        }
        self.lookups: list[tuple[str, str]] = []

    def get(self, job_id: str, token: str) -> str | None:
        self.lookups.append((job_id, token))
        if token == "⟨IBAN_7⟩":
            raise TamperedToken
        return self.rows.get((job_id, token))


@pytest.fixture
def store() -> Store:
    return Store()


@pytest.fixture
def parts(store: Store) -> tuple[Gateway, FakeAdapter, MemoryAuditSink]:
    clock = Clock()
    adapter, audit = FakeAdapter.seeded(), MemoryAuditSink()
    gw = Gateway(
        agents=AgentRegistry.from_tokens(
            {"invoice-clerk": TOKEN}, {"invoice-clerk": load_policy(POLICY)}
        ),
        adapter=adapter,
        audit=audit,
        kill_switch=MemoryKillSwitch(),
        rate_limiter=MemoryRateLimiter(clock=clock),
        approvals=MemoryApprovalStore(),
        clock=clock,
        resolver=VaultTokenResolver(store),
    )
    return gw, adapter, audit


def call(gw: Gateway, tool: str, args: dict[str, Any], job: str = JOB) -> Any:
    return gw.handle(token=TOKEN, tool=tool, args=args, job_id=f"{job}:1")


def test_policy_lists_exactly_the_bank_check_fields() -> None:
    tools = load_policy(POLICY).policy.tools
    resolving = {name: t.resolve_fields for name, t in tools.items() if t.resolve_fields}
    assert resolving == {"check_bank_account": ("account_number", "bank_code")}


def test_bank_check_with_tokens_gets_the_real_values(parts: Any) -> None:
    gw, _, _ = parts
    r = call(gw, "check_bank_account", {"supplier_id": 1, "account_number": "⟨BANK_ACCT_1⟩",
                                        "bank_code": "⟨BANK_CODE_1⟩"})  # fmt: skip
    assert isinstance(r, Success) and r.data == {"result": "match"}
    r = call(gw, "check_bank_account", {"supplier_id": 1, "account_number": "⟨IBAN_2⟩"})
    assert isinstance(r, Success) and r.data == {"result": "mismatch"}


def test_audit_keeps_the_token_not_the_value(parts: Any) -> None:
    gw, _, audit = parts
    call(gw, "check_bank_account", {"supplier_id": 1, "account_number": "⟨BANK_ACCT_1⟩"})
    dump = repr([e for e in audit.events])
    assert "⟨BANK_ACCT_1⟩" in dump
    assert "50200041271935" not in dump and "ALDB" not in dump


def test_unknown_token_is_a_tool_error(parts: Any) -> None:
    gw, _, audit = parts
    r = call(gw, "check_bank_account", {"supplier_id": 1, "account_number": "⟨IBAN_5⟩"})
    assert isinstance(r, ToolError) and r.code == "unknown_token"
    assert audit.events[-1].outcome == "unknown_token"


def test_token_of_another_job_is_not_resolved(parts: Any, store: Store) -> None:
    gw, _, _ = parts
    r = call(
        gw, "check_bank_account", {"supplier_id": 1, "account_number": "⟨BANK_ACCT_1⟩"}, OTHER_JOB
    )
    assert isinstance(r, ToolError) and r.code == "unknown_token"
    assert store.lookups == [(OTHER_JOB, "⟨BANK_ACCT_1⟩")]


def test_job_id_that_is_not_a_job_uuid_resolves_nothing(parts: Any, store: Store) -> None:
    gw, _, _ = parts
    r = gw.handle(
        token=TOKEN,
        tool="check_bank_account",
        args={"supplier_id": 1, "account_number": "⟨BANK_ACCT_1⟩"},
        job_id="job-1",
    )
    assert isinstance(r, ToolError) and r.code == "unknown_token"
    assert store.lookups == []


def test_tokens_in_other_tools_stay_tokens(parts: Any, store: Store) -> None:
    gw, adapter, _ = parts
    body = draft()
    body["lines"][0]["description"] = "Widgets for ⟨PERSON_1⟩"
    r = call(gw, "create_draft_bill", body)
    assert isinstance(r, Success)
    (_, first_draft), *_ = adapter._by_key.values()
    assert first_draft.lines[0].description == "Widgets for ⟨PERSON_1⟩"
    assert store.lookups == []


def test_whole_token_in_an_unlisted_field_stays_a_token(parts: Any, store: Store) -> None:
    # The note is exactly one token, so only the policy's field list keeps it unresolved.
    gw, _, audit = parts
    bill = call(gw, "create_draft_bill", draft())
    assert isinstance(bill, Success)
    r = call(
        gw,
        "flag_for_review",
        {"bill_id": bill.data["bill"]["id"], "reason": "bank_mismatch", "note": "⟨PERSON_1⟩"},
    )
    assert isinstance(r, Success)
    assert store.lookups == []
    assert "Aoife" not in repr(audit.events)


def test_tampered_entry_is_a_tool_error_and_an_alert(
    parts: Any, caplog: pytest.LogCaptureFixture
) -> None:
    gw, _, _ = parts
    with caplog.at_level(logging.CRITICAL):
        r = call(gw, "check_bank_account", {"supplier_id": 1, "account_number": "⟨IBAN_7⟩"})
    assert isinstance(r, ToolError) and r.code == "token_unreadable"
    assert "ALERT" in caplog.text


def test_resolved_value_must_still_be_a_valid_field(parts: Any) -> None:
    gw, _, _ = parts
    r = call(gw, "check_bank_account", {"supplier_id": 1, "account_number": "⟨BANK_ACCT_9⟩"})
    assert isinstance(r, ToolError) and r.code == "unknown_token"


def test_token_must_be_the_whole_field(parts: Any, store: Store) -> None:
    gw, _, _ = parts
    r = call(gw, "check_bank_account", {"supplier_id": 1, "account_number": "x ⟨IBAN_1⟩"})
    assert r.code == "invalid_arguments"
    assert store.lookups == []
