"""Seed synthetic reference data and API clients. Runs as ledger_owner.

All names, tax IDs, emails and account numbers are invented (D-053): realistic Indian formats
(GSTIN with a valid check character, IFSC-style bank codes with made-up prefixes), `.example`
email domains. India-first scope (D-057), INR only (D-058). They mirror
data_gen/invoices/generator.py.
"""

import logging
import os
from decimal import Decimal

from sqlalchemy import URL, create_engine, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from services.ledger.auth import Role, hash_token
from services.ledger.models import ApiClient, PurchaseOrder, Supplier, SupplierBankAccount

log = logging.getLogger("ledger.seed")

# name -> (tax_id, email)
REFERENCE = {
    "Alder Synthetic Supplies Ltd": ("27AAACA4127K1ZT", "ap@alder.example"),
    "Birch Fictional Parts Pvt Ltd": ("29AABCB7735M1Z7", "billing@birch.example"),
    "Cedar Dormant Trading": ("29AACCC4521K1ZN", "accounts@cedar.example"),
}
# name -> (account_number, bank_code, verified). Cedar has no account on file.
BANK = {
    "Alder Synthetic Supplies Ltd": ("50200041271935", "ALDB0002741", True),
    "Birch Fictional Parts Pvt Ltd": ("917020045588213", "BRCH0000915", False),
}
# Names used in databases seeded before M5b.
RENAMED = {"Birch Fictional Parts GmbH": "Birch Fictional Parts Pvt Ltd"}
# number -> (total, currency). GST 18%: 1000.00 + 180.00; 500.00 + 90.00.
PO_VALUES = {
    "PO-1001": (Decimal("1180.00"), "INR"),
    "PO-2001": (Decimal("590.00"), "INR"),
    "PO-1002": (Decimal("80.00"), "INR"),
}

CLIENT_NAMES = {
    Role.AGENT_LIMITED: "gateway-agent",
    Role.APPROVER: "console-approver",
    Role.FINANCE_ADMIN: "finance-admin-human",
}

TOKEN_ENV = {
    Role.AGENT_LIMITED: "LEDGER_TOKEN_AGENT",
    Role.APPROVER: "LEDGER_TOKEN_APPROVER",
    Role.FINANCE_ADMIN: "LEDGER_TOKEN_FINANCE",
}


def _reference_data(s: Session) -> None:
    if s.scalars(select(Supplier.id).limit(1)).first() is not None:
        return
    alder, birch, cedar = (
        Supplier(name=n, tax_id=r[0], email=r[1], active=(n != "Cedar Dormant Trading"))
        for n, r in REFERENCE.items()
    )
    s.add_all([alder, birch, cedar])
    s.flush()
    s.add_all(
        [
            _bank_account(alder),
            _bank_account(birch),
            *(
                PurchaseOrder(
                    supplier_id=sup.id,
                    number=number,
                    total=PO_VALUES[number][0],
                    currency=PO_VALUES[number][1],
                    status=status,
                )
                for sup, number, status in (
                    (alder, "PO-1001", "open"),
                    (birch, "PO-2001", "open"),
                    (alder, "PO-1002", "closed"),
                )
            ),
        ]
    )


def _bank_account(sup: Supplier) -> SupplierBankAccount:
    account, code, verified = BANK[sup.name]
    return SupplierBankAccount(
        supplier_id=sup.id, account_number=account, bank_code=code, verified=verified
    )


def _sync_reference_data(s: Session) -> None:
    """Databases seeded earlier hold older values (SYN- placeholders before M5, European
    suppliers and EUR/USD orders before M5b): move them to the current values."""
    for old, new in RENAMED.items():
        for renamed in s.scalars(select(Supplier).where(Supplier.name == old)):
            renamed.name = new
            log.info("seed_renamed_supplier supplier=%s", renamed.id)
    for number, (total, currency) in PO_VALUES.items():
        for po in s.scalars(select(PurchaseOrder).where(PurchaseOrder.number == number)):
            po.total, po.currency = total, currency
    for name, (tax_id, email) in REFERENCE.items():
        sup = s.scalars(select(Supplier).where(Supplier.name == name)).first()
        if sup is None:
            continue
        sup.tax_id, sup.email = tax_id, email
        if name not in BANK:
            continue
        account, code, _ = BANK[name]
        for acct in s.scalars(
            select(SupplierBankAccount).where(SupplierBankAccount.supplier_id == sup.id)
        ):
            if (acct.account_number, acct.bank_code) != (account, code):
                acct.account_number, acct.bank_code = account, code
                log.info("seed_updated_bank_account supplier=%s", sup.id)


def run(owner_url: str | URL, *, tokens: dict[str, str]) -> None:
    """tokens maps role name -> plaintext token. Only the SHA-256 is stored."""
    engine = create_engine(owner_url)
    try:
        with Session(engine) as s, s.begin():
            _reference_data(s)
            _sync_reference_data(s)
            for role in Role:
                token = tokens[role.value]
                stmt = insert(ApiClient).values(
                    name=CLIENT_NAMES[role], role=role.value, token_hash=hash_token(token)
                )
                s.execute(
                    stmt.on_conflict_do_update(
                        index_elements=[ApiClient.name],
                        set_={"role": stmt.excluded.role, "token_hash": stmt.excluded.token_hash},
                    )
                )
    finally:
        engine.dispose()


def tokens_from_env() -> dict[str, str]:
    tokens = {role.value: os.environ[env] for role, env in TOKEN_ENV.items()}
    for role, token in tokens.items():
        if token.startswith("change-me") or len(token) < 16:
            log.warning("weak_token role=%s (placeholder or short; local use only)", role)
    return tokens
