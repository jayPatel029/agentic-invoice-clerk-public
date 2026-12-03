"""Bank account check: compares in the database, returns only match / mismatch / unverified.

The stored account number never leaves the ledger; the agent role still cannot read it.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import DBAPIError

from tests.integration.ledger.conftest import auth

pytestmark = pytest.mark.integration


def check(
    client: TestClient, supplier_id: int, role: str = "agent_limited", **body: object
) -> tuple[int, dict]:  # type: ignore[type-arg]
    r = client.post(f"/suppliers/{supplier_id}/bank-check", json=body, headers=auth(role))
    return r.status_code, r.json()


@pytest.mark.parametrize(
    ("supplier_id", "body", "expected"),
    [
        (1, {"account_number": "50200041271935", "bank_code": "ALDB0002741"}, "match"),
        (
            1,
            {"account_number": "5020-0041 2719/35", "bank_code": "aldb0002741"},
            "match",
        ),  # normalised
        (1, {"account_number": "50200041271935"}, "match"),  # bank code optional
        (
            1,
            {"account_number": "50200000000000", "bank_code": "ALDB0002741"},
            "mismatch",
        ),
        (
            1,
            {"account_number": "50200041271935", "bank_code": "OTHERBANK"},
            "mismatch",
        ),
        (
            1,
            {"account_number": "917020045588213"},
            "mismatch",
        ),  # another supplier's account
        (
            2,
            {"account_number": "917020045588213", "bank_code": "BRCH0000915"},
            "unverified",
        ),
        (999, {"account_number": "50200041271935"}, "mismatch"),  # unknown supplier
    ],
)
def test_bank_check_results(
    client: TestClient, supplier_id: int, body: dict[str, str], expected: str
) -> None:
    status, out = check(client, supplier_id, **body)
    assert status == 200
    assert out == {"result": expected}  # nothing else: no stored number, no account id


def test_approver_may_check(client: TestClient) -> None:
    assert check(client, 1, role="approver", account_number="50200041271935")[1] == {
        "result": "match"
    }


def test_requires_token(client: TestClient) -> None:
    assert client.post("/suppliers/1/bank-check", json={"account_number": "X"}).status_code == 401


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"account_number": ""},
        {"account_number": "A" * 65},
        {"account_number": "50200041271935", "extra": 1},
        {"account_number": 123},
        {"account_number": "50200041271935", "bank_code": "B" * 33},
    ],
)
def test_bad_body_rejected(client: TestClient, body: dict) -> None:  # type: ignore[type-arg]
    assert check(client, 1, **body)[0] == 422


def _as(engine: Engine, role: str, sql: str) -> object:
    with engine.begin() as c:
        c.execute(text(f"SET LOCAL ROLE {role}"))
        return c.execute(text(sql)).scalar_one()


def test_agent_role_still_cannot_read_account_numbers(app_engine: Engine) -> None:
    with pytest.raises(DBAPIError, match="permission denied"):
        _as(
            app_engine, "agent_limited", "SELECT account_number FROM supplier_bank_accounts LIMIT 1"
        )


def test_agent_role_can_only_call_the_function(app_engine: Engine) -> None:
    got = _as(
        app_engine,
        "agent_limited",
        "SELECT bank_account_check(1, '50200041271935', NULL)",
    )
    assert got == "match"


def test_function_is_security_definer_with_fixed_search_path(owner_engine: Engine) -> None:
    with owner_engine.connect() as c:
        row = c.execute(
            text(
                "SELECT prosecdef, proconfig, has_function_privilege('public', p.oid, 'EXECUTE') AS pub "
                "FROM pg_proc p WHERE proname = 'bank_account_check'"
            )
        ).one()
    assert row.prosecdef is True
    assert any(s.startswith("search_path=") for s in row.proconfig)
    assert row.pub is False  # PUBLIC cannot execute it
