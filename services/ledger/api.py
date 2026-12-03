"""Ledger HTTP API.

Two layers check every call:
1. The endpoint declares which roles may call it (403 otherwise).
2. The work runs as that role in Postgres, so grants and the bills trigger
   refuse anything the role may not do, even if layer 1 had a bug.
"""

import logging
from collections.abc import Callable, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from psycopg import errors as pg_errors
from sqlalchemy import URL, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from services.ledger import service
from services.ledger.auth import Role, hash_token
from services.ledger.config import app_url
from services.ledger.db import Database
from services.ledger.models import ApiClient
from services.ledger.schemas import (
    BankAccountIn,
    BankAccountOut,
    BankCheckIn,
    BankCheckOut,
    BillOut,
    DraftBillIn,
    FlagIn,
    FlagOut,
    IdempotencyKey,
    PaymentIn,
    PaymentOut,
    PurchaseOrderOut,
    SupplierOut,
)
from shared.logs import setup_logging

log = logging.getLogger("ledger")

ALL = frozenset(Role)


@dataclass(frozen=True)
class Caller:
    name: str
    role: Role
    session: Session


def create_app(database_url: "str | URL | None" = None) -> FastAPI:
    if database_url is None:  # running as the service
        setup_logging("ledger")
    url = database_url if database_url is not None else app_url()

    @asynccontextmanager
    async def lifespan(app: FastAPI):  # type: ignore[no-untyped-def]
        app.state.db = Database(url)
        yield
        app.state.db.dispose()

    app = FastAPI(
        title="ledger", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None
    )

    @app.exception_handler(service.LedgerError)
    async def _ledger_error(_: Request, e: service.LedgerError) -> JSONResponse:
        return JSONResponse(
            status_code=e.status, content={"detail": {"code": e.code, "message": e.message}}
        )

    @app.exception_handler(DBAPIError)
    async def _db_error(_: Request, e: DBAPIError) -> JSONResponse:
        orig = e.orig
        if isinstance(orig, pg_errors.InsufficientPrivilege):
            # The database refused: the API role check should have caught this first.
            log.warning("db_denied sqlstate=42501")
            return JSONResponse(
                status_code=403, content={"detail": {"code": "forbidden", "message": "forbidden"}}
            )
        if isinstance(orig, pg_errors.IntegrityError):
            return JSONResponse(
                status_code=409, content={"detail": {"code": "conflict", "message": "conflict"}}
            )
        raise e

    _routes(app)
    return app


def _authenticate(request: Request, authorization: str | None) -> tuple[str, Role]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "missing bearer token", headers={"WWW-Authenticate": "Bearer"})
    token_hash = hash_token(authorization.removeprefix("Bearer ").strip())
    db: Database = request.app.state.db
    with db.session(None) as s:  # login role: can read api_clients only
        row = s.execute(
            select(ApiClient.name, ApiClient.role).where(ApiClient.token_hash == token_hash)
        ).first()
    if row is None:
        raise HTTPException(401, "invalid token", headers={"WWW-Authenticate": "Bearer"})
    return row.name, Role(row.role)


def require(*roles: Role) -> Callable[..., Iterator[Caller]]:
    allowed = frozenset(roles)

    def dep(
        request: Request, authorization: Annotated[str | None, Header()] = None
    ) -> Iterator[Caller]:
        name, role = _authenticate(request, authorization)
        if role not in allowed:
            raise HTTPException(403, "role not allowed")
        db: Database = request.app.state.db
        with db.session(role) as s:
            yield Caller(name=name, role=role, session=s)

    return dep


# scope="function": the session commits before the response is sent, so a failed
# commit can never be reported to the caller as success.
AnyRole = Annotated[Caller, Depends(require(*ALL), scope="function")]
Agent = Annotated[Caller, Depends(require(Role.AGENT_LIMITED), scope="function")]
Approver = Annotated[Caller, Depends(require(Role.APPROVER), scope="function")]
AgentOrApprover = Annotated[
    Caller, Depends(require(Role.AGENT_LIMITED, Role.APPROVER), scope="function")
]
Finance = Annotated[Caller, Depends(require(Role.FINANCE_ADMIN), scope="function")]


def _routes(app: FastAPI) -> None:
    @app.get("/health")
    def health(request: Request) -> dict[str, str]:
        db: Database = request.app.state.db
        with db.session(None) as s:
            s.execute(text("SELECT 1"))
        return {"status": "ok"}

    @app.get("/suppliers")
    def search_suppliers(c: AnyRole, q: str | None = None) -> list[SupplierOut]:
        return [SupplierOut.model_validate(x) for x in service.search_suppliers(c.session, q)]

    @app.get("/suppliers/{supplier_id}")
    def get_supplier(c: AnyRole, supplier_id: int) -> SupplierOut:
        return SupplierOut.model_validate(service.get_supplier(c.session, supplier_id))

    @app.get("/purchase-orders")
    def find_po(c: AnyRole, supplier_id: int, number: str | None = None) -> list[PurchaseOrderOut]:
        return [
            PurchaseOrderOut.model_validate(x)
            for x in service.find_purchase_orders(c.session, supplier_id, number)
        ]

    @app.get("/bills")
    def find_bills(c: AnyRole, supplier_id: int, invoice_number: str) -> list[BillOut]:
        return [
            BillOut.model_validate(x)
            for x in service.find_bills(c.session, supplier_id, invoice_number)
        ]

    @app.get("/bills/{bill_id}")
    def get_bill(c: AnyRole, bill_id: int) -> BillOut:
        return BillOut.model_validate(service.get_bill(c.session, bill_id))

    @app.post("/bills", status_code=201)
    def create_draft(
        c: Agent,
        body: DraftBillIn,
        response: Response,
        idempotency_key: Annotated[IdempotencyKey, Header()],
    ) -> BillOut:
        bill, created = service.create_draft(c.session, body, idempotency_key, c.name)
        if not created:
            response.status_code = 200
        return BillOut.model_validate(bill)

    @app.post("/suppliers/{supplier_id}/bank-check")
    def bank_check(c: AgentOrApprover, supplier_id: int, body: BankCheckIn) -> BankCheckOut:
        # POST, not GET: the account number stays out of URLs and access logs.
        return BankCheckOut(result=service.bank_check(c.session, supplier_id, body))  # type: ignore[arg-type]

    @app.post("/bills/{bill_id}/flags", status_code=201)
    def add_flag(c: Agent, bill_id: int, body: FlagIn) -> FlagOut:
        return FlagOut.model_validate(service.add_flag(c.session, bill_id, body, c.name))

    @app.post("/bills/{bill_id}/post")
    def post_bill(c: Approver, bill_id: int) -> BillOut:
        return BillOut.model_validate(service.post_bill(c.session, bill_id))

    @app.post("/bills/{bill_id}/reject")
    def reject_bill(c: Approver, bill_id: int) -> BillOut:
        return BillOut.model_validate(service.reject_bill(c.session, bill_id))

    @app.get("/suppliers/{supplier_id}/bank-accounts")
    def list_bank_accounts(c: Finance, supplier_id: int) -> list[BankAccountOut]:
        return [
            BankAccountOut.model_validate(x)
            for x in service.list_bank_accounts(c.session, supplier_id)
        ]

    @app.post("/suppliers/{supplier_id}/bank-accounts", status_code=201)
    def add_bank_account(c: Finance, supplier_id: int, body: BankAccountIn) -> BankAccountOut:
        return BankAccountOut.model_validate(service.add_bank_account(c.session, supplier_id, body))

    @app.post("/payments", status_code=201)
    def create_payment(c: Finance, body: PaymentIn) -> PaymentOut:
        return PaymentOut.model_validate(
            service.create_payment(c.session, body.bill_id, body.bank_account_id, c.name)
        )
