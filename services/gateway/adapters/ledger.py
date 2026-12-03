"""LedgerAdapter: the only real backend. Talks to the ledger HTTP API.

Holds two ledger tokens: agent_limited (all normal operations) and approver
(post_bill only, used after a verified approval). Never a finance_admin token.
"""

from decimal import Decimal
from typing import Any, Protocol

import httpx

from services.gateway.adapters.base import (
    BackendError,
    BackendUnavailable,
    BillInfo,
    DraftBill,
    FlagInfo,
    PurchaseOrderInfo,
    SupplierInfo,
)


class _Response(Protocol):
    status_code: int

    def json(self) -> Any: ...


class HttpClient(Protocol):
    """The subset of httpx.Client the adapter uses (test clients satisfy it too)."""

    def request(
        self, method: str, url: str, *, params: Any = ..., json: Any = ..., headers: Any = ...
    ) -> Any: ...


def _bill(d: dict[str, Any]) -> BillInfo:
    return BillInfo(
        id=d["id"],
        supplier_id=d["supplier_id"],
        po_id=d["po_id"],
        invoice_number=d["invoice_number"],
        currency=d["currency"],
        subtotal=Decimal(d["subtotal"]),
        tax=Decimal(d["tax"]),
        total=Decimal(d["total"]),
        status=d["status"],
    )


class LedgerAdapter:
    def __init__(
        self, client: HttpClient, agent_token: str, approver_token: str | None = None
    ) -> None:
        """approver_token: only gateway-approver holds it (D-064)."""
        self._c = client
        self._agent = {"Authorization": f"Bearer {agent_token}"}
        self._approver = {"Authorization": f"Bearer {approver_token}"} if approver_token else None

    def _request(self, method: str, path: str, *, headers: dict[str, str], **kw: Any) -> Any:
        try:
            r: _Response = self._c.request(method, path, headers=headers, **kw)
        except httpx.HTTPError as e:
            raise BackendUnavailable(type(e).__name__) from e
        if r.status_code in (200, 201):
            return r.json()
        if r.status_code == 404:
            raise BackendError(_code(r, "not_found"))
        if r.status_code in (409, 422):
            raise BackendError(_code(r, "rejected_by_backend"))
        if r.status_code in (401, 403):
            # The gateway's own ledger credential was refused: a configuration fault, not the agent's.
            raise BackendUnavailable(f"ledger auth {r.status_code}")
        raise BackendUnavailable(f"ledger http {r.status_code}")

    def search_suppliers(self, query: str, limit: int) -> list[SupplierInfo]:
        rows = self._request("GET", "/suppliers", headers=self._agent, params={"q": query})
        return [SupplierInfo(s["id"], s["name"], s["active"]) for s in rows][:limit]

    def get_supplier(self, supplier_id: int) -> SupplierInfo | None:
        try:
            s = self._request("GET", f"/suppliers/{supplier_id}", headers=self._agent)
        except BackendError as e:
            if e.code in ("not_found", "supplier_not_found"):
                return None
            raise
        return SupplierInfo(s["id"], s["name"], s["active"])

    def find_purchase_orders(self, supplier_id: int, number: str | None) -> list[PurchaseOrderInfo]:
        params: dict[str, Any] = {"supplier_id": supplier_id}
        if number is not None:
            params["number"] = number
        rows = self._request("GET", "/purchase-orders", headers=self._agent, params=params)
        return [
            PurchaseOrderInfo(
                p["id"],
                p["supplier_id"],
                p["number"],
                Decimal(p["total"]),
                p["currency"],
                p["status"],
            )
            for p in rows
        ]

    def find_bills(self, supplier_id: int, invoice_number: str) -> list[BillInfo]:
        rows = self._request(
            "GET",
            "/bills",
            headers=self._agent,
            params={"supplier_id": supplier_id, "invoice_number": invoice_number},
        )
        return [_bill(b) for b in rows]

    def check_bank_account(
        self, supplier_id: int, account_number: str, bank_code: str | None
    ) -> str:
        body: dict[str, Any] = {"account_number": account_number}
        if bank_code is not None:
            body["bank_code"] = bank_code
        out = self._request(
            "POST", f"/suppliers/{supplier_id}/bank-check", headers=self._agent, json=body
        )
        result = out.get("result") if isinstance(out, dict) else None
        if result not in ("match", "mismatch", "unverified"):
            raise BackendUnavailable("unexpected bank-check answer")
        return str(result)

    def get_bill(self, bill_id: int) -> BillInfo | None:
        try:
            return _bill(self._request("GET", f"/bills/{bill_id}", headers=self._agent))
        except BackendError as e:
            if e.code in ("not_found", "bill_not_found"):
                return None
            raise

    def create_draft_bill(self, draft: DraftBill, idempotency_key: str) -> BillInfo:
        body = {
            "supplier_id": draft.supplier_id,
            "po_id": draft.po_id,
            "invoice_number": draft.invoice_number,
            "invoice_date": draft.invoice_date.isoformat(),
            "due_date": draft.due_date.isoformat(),
            "currency": draft.currency,
            "subtotal": str(draft.subtotal),
            "tax": str(draft.tax),
            "total": str(draft.total),
            "source_sha256": draft.source_sha256,
            "lines": [
                {
                    "description": ln.description,
                    "quantity": str(ln.quantity),
                    "unit_price": str(ln.unit_price),
                    "amount": str(ln.amount),
                }
                for ln in draft.lines
            ],
        }
        headers = {**self._agent, "Idempotency-Key": idempotency_key}
        return _bill(self._request("POST", "/bills", headers=headers, json=body))

    def add_flag(self, bill_id: int, code: str, note: str | None) -> FlagInfo:
        f = self._request(
            "POST",
            f"/bills/{bill_id}/flags",
            headers=self._agent,
            json={"code": code, "note": note},
        )
        return FlagInfo(f["id"], f["bill_id"], f["code"], f["note"])

    def post_bill(self, bill_id: int) -> BillInfo:
        if self._approver is None:
            raise BackendUnavailable("this gateway holds no approver credential")
        return _bill(self._request("POST", f"/bills/{bill_id}/post", headers=self._approver))


def _code(r: _Response, default: str) -> str:
    try:
        detail = r.json().get("detail")
        if isinstance(detail, dict) and isinstance(detail.get("code"), str):
            return str(detail["code"])
    except ValueError:
        pass
    return default
