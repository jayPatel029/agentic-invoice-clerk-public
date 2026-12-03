"""Ledger HTTP API: auth, role checks, idempotency, duplicates, state machine."""

from decimal import Decimal

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from tests.integration.ledger.conftest import auth
from tests.integration.ledger.helpers import draft_payload

pytestmark = pytest.mark.integration


def create(client: TestClient, key: str = "key-1", **overrides: object) -> tuple[int, dict]:  # type: ignore[type-arg]
    r = client.post(
        "/bills",
        json=draft_payload(**overrides),
        headers={**auth("agent_limited"), "Idempotency-Key": key},
    )
    return r.status_code, r.json()


def bill_count(owner_engine: Engine) -> int:
    with owner_engine.connect() as c:
        return int(c.execute(text("SELECT count(*) FROM bills")).scalar_one())


# --- health and auth -----------------------------------------------------------


def test_health_needs_no_token(client: TestClient) -> None:
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


@pytest.mark.parametrize(
    "headers", [{}, {"Authorization": "Bearer wrong"}, {"Authorization": "Basic x"}]
)
def test_bad_or_missing_token_is_401(client: TestClient, headers: dict[str, str]) -> None:
    assert client.get("/suppliers", headers=headers).status_code == 401


# --- reads ---------------------------------------------------------------------


def test_agent_can_search_suppliers_and_find_po(client: TestClient) -> None:
    r = client.get("/suppliers", params={"q": "alder"}, headers=auth("agent_limited"))
    assert r.status_code == 200
    assert [s["id"] for s in r.json()] == [1]
    r = client.get("/suppliers/1", headers=auth("agent_limited"))
    assert r.status_code == 200 and "account_number" not in r.text
    r = client.get(
        "/purchase-orders",
        params={"supplier_id": 1, "number": "PO-1001"},
        headers=auth("agent_limited"),
    )
    assert r.status_code == 200 and r.json()[0]["id"] == 1


def test_find_bill_by_invoice_number_uses_normalisation(client: TestClient) -> None:
    status, bill = create(client)
    assert status == 201
    r = client.get(
        "/bills",
        params={"supplier_id": 1, "invoice_number": "inv 001"},
        headers=auth("agent_limited"),
    )
    assert r.status_code == 200
    assert [b["id"] for b in r.json()] == [bill["id"]]


# --- create draft, idempotency, duplicates ------------------------------------


def test_agent_creates_draft(client: TestClient) -> None:
    status, bill = create(client)
    assert status == 201
    assert bill["status"] == "draft"
    assert bill["invoice_number_norm"] == "INV001"
    assert Decimal(bill["total"]) == Decimal("1180.00")
    assert bill["created_by"] == "gateway-agent"


def test_same_idempotency_key_returns_same_bill(client: TestClient, owner_engine: Engine) -> None:
    s1, b1 = create(client, key="same")
    s2, b2 = create(client, key="same")
    assert (s1, s2) == (201, 200)
    assert b1["id"] == b2["id"]
    assert bill_count(owner_engine) == 1


def test_same_idempotency_key_different_body_is_409(
    client: TestClient, owner_engine: Engine
) -> None:
    create(client, key="same")
    status, body = create(client, key="same", invoice_number="INV-999")
    assert status == 409
    assert body["detail"]["code"] == "idempotency_key_reused"
    assert bill_count(owner_engine) == 1


def test_duplicate_invoice_is_rejected(client: TestClient, owner_engine: Engine) -> None:
    create(client, key="k1", invoice_number="INV-001")
    status, body = create(client, key="k2", invoice_number="inv 001")
    assert status == 409
    assert body["detail"]["code"] == "duplicate_invoice"
    assert bill_count(owner_engine) == 1


def test_missing_idempotency_key_is_rejected(client: TestClient) -> None:
    r = client.post("/bills", json=draft_payload(), headers=auth("agent_limited"))
    assert r.status_code == 422


@pytest.mark.parametrize(
    ("overrides", "code"),
    [
        ({"total": "1211.00"}, "totals_mismatch"),
        ({"subtotal": "999.00", "total": "1209.00"}, "lines_mismatch"),
        (
            {
                "lines": [
                    {
                        "description": "W",
                        "quantity": "2",
                        "unit_price": "500.00",
                        "amount": "999.00",
                    }
                ]
            },
            "line_amount_mismatch",
        ),
        ({"due_date": "2026-10-01"}, "due_before_invoice"),
        ({"currency": "USD"}, "po_mismatch"),
        ({"supplier_id": 3, "po_id": None}, "supplier_inactive"),
        ({"supplier_id": 999, "po_id": None}, "supplier_not_found"),
    ],
)
def test_invalid_drafts_are_rejected(client: TestClient, overrides: dict, code: str) -> None:  # type: ignore[type-arg]
    status, body = create(client, **overrides)
    assert status == 422, body
    assert body["detail"]["code"] == code


def test_float_like_money_with_too_many_decimals_is_rejected(client: TestClient) -> None:
    status, _ = create(client, tax="180.001")
    assert status == 422


# --- role checks at the API layer ---------------------------------------------


def test_agent_cannot_post_pay_or_change_bank(client: TestClient) -> None:
    _, bill = create(client)
    h = auth("agent_limited")
    assert client.post(f"/bills/{bill['id']}/post", headers=h).status_code == 403
    assert client.post(f"/bills/{bill['id']}/reject", headers=h).status_code == 403
    assert (
        client.post(
            "/payments", json={"bill_id": bill["id"], "bank_account_id": 1}, headers=h
        ).status_code
        == 403
    )
    r = client.post(
        "/suppliers/1/bank-accounts", json={"account_number": "ZZ1", "bank_code": "ZZ"}, headers=h
    )
    assert r.status_code == 403
    assert client.get("/suppliers/1/bank-accounts", headers=h).status_code == 403


def test_approver_cannot_pay_or_change_bank(client: TestClient) -> None:
    h = auth("approver")
    assert (
        client.post("/payments", json={"bill_id": 1, "bank_account_id": 1}, headers=h).status_code
        == 403
    )
    r = client.post(
        "/suppliers/1/bank-accounts", json={"account_number": "ZZ1", "bank_code": "ZZ"}, headers=h
    )
    assert r.status_code == 403


def test_finance_admin_cannot_post(client: TestClient) -> None:
    _, bill = create(client)
    assert (
        client.post(f"/bills/{bill['id']}/post", headers=auth("finance_admin")).status_code == 403
    )


# --- state machine -------------------------------------------------------------


def test_full_lifecycle_draft_posted_paid(client: TestClient) -> None:
    _, bill = create(client)
    r = client.post(f"/bills/{bill['id']}/post", headers=auth("approver"))
    assert r.status_code == 200 and r.json()["status"] == "posted"
    r = client.post(
        "/payments",
        json={"bill_id": bill["id"], "bank_account_id": 1},
        headers=auth("finance_admin"),
    )
    assert r.status_code == 201
    assert Decimal(r.json()["amount"]) == Decimal("1180.00")
    r = client.get(f"/bills/{bill['id']}", headers=auth("agent_limited"))
    assert r.json()["status"] == "paid"


@pytest.mark.parametrize(
    ("setup", "action", "role"),
    [
        ([], "pay", "finance_admin"),  # draft -> paid
        (["post"], "post", "approver"),  # posted -> posted
        (["post"], "reject", "approver"),  # posted -> rejected
        (["reject"], "post", "approver"),  # rejected -> posted
        (["post", "pay"], "pay", "finance_admin"),  # paid twice
    ],
)
def test_invalid_state_changes_are_409(
    client: TestClient, setup: list[str], action: str, role: str
) -> None:
    _, bill = create(client)
    bid = bill["id"]

    def do(a: str, r: str) -> int:
        if a == "pay":
            return int(
                client.post(
                    "/payments", json={"bill_id": bid, "bank_account_id": 1}, headers=auth(r)
                ).status_code
            )
        return int(client.post(f"/bills/{bid}/{a}", headers=auth(r)).status_code)

    for step in setup:
        assert do(step, "finance_admin" if step == "pay" else "approver") in (200, 201)
    assert do(action, role) == 409


def test_payment_needs_verified_account_of_same_supplier(client: TestClient) -> None:
    _, bill = create(client)
    client.post(f"/bills/{bill['id']}/post", headers=auth("approver"))
    h = auth("finance_admin")
    # account 2 belongs to supplier 2 (and is unverified)
    r = client.post("/payments", json={"bill_id": bill["id"], "bank_account_id": 2}, headers=h)
    assert r.status_code == 422


def test_finance_admin_changes_bank_details(client: TestClient) -> None:
    h = auth("finance_admin")
    r = client.post(
        "/suppliers/2/bank-accounts",
        json={"account_number": "ZZ99 TEST 0002", "bank_code": "ZZTEST"},
        headers=h,
    )
    assert r.status_code == 201
    assert r.json()["verified"] is False
    accounts = client.get("/suppliers/2/bank-accounts", headers=h).json()
    assert "ZZ99 TEST 0002" in [a["account_number"] for a in accounts]


# --- flags ---------------------------------------------------------------------


def test_agent_adds_flag(client: TestClient) -> None:
    _, bill = create(client)
    r = client.post(
        f"/bills/{bill['id']}/flags",
        json={"code": "amount_unusual", "note": "check"},
        headers=auth("agent_limited"),
    )
    assert r.status_code == 201
    assert r.json()["code"] == "amount_unusual"


def test_flag_code_format_is_enforced(client: TestClient) -> None:
    _, bill = create(client)
    r = client.post(
        f"/bills/{bill['id']}/flags", json={"code": "Bad Code!"}, headers=auth("agent_limited")
    )
    assert r.status_code == 422


# --- defence in depth: DB blocks even if the API role check were missing -----


def test_db_blocks_post_when_api_check_is_bypassed(urls: object, client: TestClient) -> None:
    from sqlalchemy.exc import ProgrammingError

    from services.ledger import service
    from services.ledger.auth import Role
    from services.ledger.db import Database

    _, bill = create(client)
    db = Database(urls.app)  # type: ignore[attr-defined]
    try:
        with (
            db.session(Role.AGENT_LIMITED) as s,
            pytest.raises(ProgrammingError, match="permission denied"),
        ):
            service.post_bill(s, bill["id"])
    finally:
        db.dispose()
