"""The gateway request pipeline. Plan section 8, ten steps, fail closed at each.

    1 authenticate   2 kill switch   3 tool in policy   4 strict arguments
    5 rate/budget    6 constraints   7 intent audit     8 resolve tokens
    9 execute        10 outcome audit + mask response

Every refusal is audited. Any unexpected error refuses the call.
"""

import hashlib
import json
import logging
import re
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any, NoReturn

from pydantic import ValidationError

from services.gateway.adapters.base import (
    BackendAdapter,
    BackendError,
    BackendUnavailable,
    BillInfo,
    DraftBill,
    DraftLine,
)
from services.gateway.approvals import ApprovalRequest, ApprovalStore, binding_hash
from services.gateway.audit import AuditEvent, AuditSink, Stage
from services.gateway.decisions import Decision, check_constraints, tool_gate
from services.gateway.hooks import NoMasker, NoTokenResolver, ResponseMasker, TokenResolver
from services.gateway.identity import AgentIdentity, AgentRegistry
from services.gateway.killswitch import KillSwitch
from services.gateway.policy import ToolPolicy
from services.gateway.ratelimit import RateLimiter
from services.gateway.results import GatewayResult, Success, ToolError, deny
from services.gateway.tools import (
    TOOLS,
    Args,
    CheckBankAccountArgs,
    CheckDuplicateBillArgs,
    CreateDraftBillArgs,
    FindPurchaseOrderArgs,
    FlagForReviewArgs,
    RequestBillPostingArgs,
    SearchSupplierArgs,
)

log = logging.getLogger("gateway")

MAX_AUDIT_ARGS_BYTES = 4096
JOB_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


class _Refuse(Exception):
    """Internal: stop the pipeline with this result (already audited)."""

    def __init__(self, result: GatewayResult) -> None:
        self.result = result


@dataclass(frozen=True)
class _Ctx:
    agent: AgentIdentity | None
    job_id: str | None
    tool: str
    raw_args: Any
    approval_id: str | None = None  # set when running an approved action

    @property
    def policy_hash(self) -> str | None:
        return self.agent.policy.sha256 if self.agent else None


@dataclass(frozen=True)
class GatewaySettings:
    """Operational thresholds (not policy). Auto-engage the kill switch after this many
    forbidden or unlisted tool calls by one authenticated agent within the window."""

    kill_after_forbidden: int = 5
    kill_window_seconds: int = 600


class Gateway:
    def __init__(
        self,
        *,
        agents: AgentRegistry,
        adapter: BackendAdapter,
        audit: AuditSink,
        kill_switch: KillSwitch,
        rate_limiter: RateLimiter,
        approvals: ApprovalStore,
        resolver: TokenResolver | None = None,
        masker: ResponseMasker | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        settings: GatewaySettings | None = None,
    ) -> None:
        self.agents = agents
        self.adapter = adapter
        self.audit = audit
        self.kill_switch = kill_switch
        self.rate_limiter = rate_limiter
        self.approvals = approvals
        self.resolver = resolver or NoTokenResolver()
        self.masker = masker or NoMasker()
        self.clock = clock
        self.settings = settings or GatewaySettings()
        self._forbidden: dict[str, deque[datetime]] = defaultdict(deque)

    # ------------------------------------------------------------------ public

    def handle(
        self, *, token: str | None, tool: str, args: Any, job_id: str | None
    ) -> GatewayResult:
        ctx = _Ctx(agent=None, job_id=job_id, tool=tool, raw_args=args)
        try:
            return self._run(token, ctx)
        except _Refuse as r:
            return r.result
        except Exception:
            # Fail closed. Log the type only: the message could contain document text.
            log.error("gateway_internal_error tool=%r", tool[:64], exc_info=False)
            self._audit_quietly(ctx, "decision", "deny", "internal_error")
            return deny("denied")

    def record_auth_failure(self, tool: str) -> None:
        """Audit a request refused at the transport layer (no valid agent token)."""
        self._audit_quietly(
            _Ctx(agent=None, job_id=None, tool=tool, raw_args={}),
            "decision",
            "deny",
            "auth.invalid_token",
        )

    def record_decision(self, approval_id: str) -> bool:
        """Write a human's decision to the audit chain, once (D-069). False if not recorded.

        Who decided and what comes from the approval row (guarded by the database trigger),
        never from the caller. Used by gateway-approver, which can write audit events; the
        operator login that decides cannot.
        """
        try:
            rec = self.approvals.get(approval_id)
            if rec is None or rec.status not in ("approved", "used", "rejected"):
                return False
            rejected = rec.status == "rejected"
            rule = "approval.rejected" if rejected else "approval.approved"
            aid = str(rec.id)
            if self.audit.has_event(aid, rule):
                return True
            ctx = _Ctx(
                agent=self.agents.by_name(rec.agent),
                job_id=rec.job_id,
                tool=rec.tool,
                raw_args={"approval_id": aid, "decided_by": rec.decided_by},
                approval_id=aid,
            )
        except Exception as e:
            log.critical("ALERT decision_not_audited error=%s", type(e).__name__)
            return False
        return self._audit_quietly(ctx, "decision", "deny" if rejected else "allow", rule)

    def execute_approved(self, approval_id: str) -> GatewayResult:
        """Run an action a human approved. Re-checks everything; the approval is single use.

        Called by the console (M6) or CLI, never by an agent tool.
        """
        ctx = _Ctx(
            agent=None,
            job_id=None,
            tool="(approval)",
            raw_args={"approval_id": str(approval_id)[:64]},
            approval_id=str(approval_id)[:64],
        )
        try:
            return self._run_approved(ctx, approval_id)
        except _Refuse as r:
            return r.result
        except Exception:
            log.error("gateway_internal_error approval=%s", str(approval_id)[:64])
            self._audit_quietly(ctx, "decision", "deny", "internal_error")
            return deny("denied")

    # ---------------------------------------------------------------- pipeline

    def _run(self, token: str | None, ctx: _Ctx) -> GatewayResult:
        # 1. Authenticate. The server maps token -> agent -> policy.
        agent = self.agents.authenticate(token)
        if agent is None:
            self._refuse(ctx, "auth.invalid_token", "denied")
        ctx = _Ctx(agent=agent, job_id=ctx.job_id, tool=ctx.tool, raw_args=ctx.raw_args)
        policy = agent.policy.policy

        # 2. Kill switch. An error reading it counts as "on".
        if self._kill_on():
            self._refuse(ctx, "kill_switch", "halted")

        # 3. Tool must be listed and not forbidden.
        gate = tool_gate(policy, ctx.tool)
        if gate.effect == "deny":
            self._audit_quietly(ctx, "decision", "deny", gate.rule)
            self._note_forbidden(ctx, agent)
            raise _Refuse(deny("denied"))
        spec = TOOLS[ctx.tool]
        tp = policy.tools[ctx.tool]

        # 4. Strict arguments (unknown fields rejected) and a well-formed job id.
        job_id = ctx.job_id
        if not isinstance(job_id, str) or not JOB_ID.match(job_id):
            self._refuse(ctx, "args.job_id", "invalid_arguments", fields=["job_id"])
        args = self._validate(ctx, spec.args_model, tp)

        # 5. Rate limit and per-job budget.
        limited = self.rate_limiter.check(agent.name, job_id, policy.limits)
        if limited:
            self._refuse(ctx, limited, "rate_limited")

        # 6. Constraints -> allow / require_approval / deny.
        decision, record_version = self._evaluate(ctx, tp, args)
        if decision.effect == "deny":
            self._refuse(ctx, decision.rule, "denied")

        # 7. Intent event. If it cannot be written, nothing executes.
        if not self._audit_quietly(ctx, "intent", decision.effect, decision.rule):
            return deny("denied")

        if decision.effect == "require_approval":
            return self._park_for_approval(ctx, tp, args, decision, record_version)

        try:
            # 8. Resolve vault tokens, only in fields the policy permits, for this job only.
            #    A refusal is a BackendError: audited and returned like a backend refusal.
            resolved = self.resolver.resolve(ctx.tool, args, tp.resolve_fields, ctx.job_id)
            # 9. Execute through the adapter.
            data = self._execute(ctx, tp, resolved)
        except BackendError as e:
            self._audit_quietly(ctx, "outcome", "allow", decision.rule, outcome=e.code)
            return ToolError(e.code)
        except Exception as e:
            log.error("backend_unavailable tool=%s error=%s", ctx.tool, type(e).__name__)
            self._audit_quietly(
                ctx, "outcome", "allow", decision.rule, outcome="backend_unavailable"
            )
            return ToolError("backend_unavailable", "The backend is unavailable. Try again later.")

        # 10. Outcome event, then the masked response.
        if not self._audit_quietly(ctx, "outcome", "allow", decision.rule, outcome="success"):
            # The action ran but its outcome is not recorded. Tell the agent it failed;
            # retries are safe because writes are idempotent.
            log.critical("ALERT outcome_audit_failed tool=%s job=%s", ctx.tool, ctx.job_id)
            return ToolError("audit_unavailable", "Try again later.")
        return Success(self.masker.mask(ctx.tool, data))

    def _run_approved(self, ctx: _Ctx, approval_id: str) -> GatewayResult:
        if self._kill_on():
            self._refuse(ctx, "kill_switch", "halted")
        rec = self.approvals.get(approval_id)
        if rec is None:
            self._refuse(ctx, "approval.not_found", "denied")
        agent = self.agents.by_name(rec.agent)
        if agent is None:
            self._refuse(ctx, "approval.unknown_agent", "denied")
        ctx = _Ctx(
            agent=agent,
            job_id=rec.job_id,
            tool=rec.tool,
            raw_args=rec.args,
            approval_id=str(rec.id),
        )
        if rec.status != "approved":
            self._refuse(ctx, f"approval.status_{rec.status}", "denied")
        if rec.expires_at <= self.clock():
            self._refuse(ctx, "approval.expired", "denied")

        # The policy in force *now* must still list the tool (it may have changed since).
        policy = agent.policy.policy
        if tool_gate(policy, rec.tool).effect == "deny":
            self._refuse(ctx, "approval.tool_no_longer_allowed", "denied")
        spec, tp = TOOLS[rec.tool], policy.tools[rec.tool]
        try:
            args = spec.args_model.model_validate(rec.args)
        except ValidationError:
            self._refuse(ctx, "approval.args_invalid", "denied")

        # Re-read the record and recompute the binding. Any change since approval -> refuse.
        version: str | None = None
        if isinstance(args, RequestBillPostingArgs):
            bill = self._read(ctx, lambda: self.adapter.get_bill(args.bill_id))
            if bill is None:
                self._tool_error(ctx, "bill_not_found")
            if bill.status != "draft":
                self._tool_error(ctx, "invalid_state")
            version = bill_version(bill)
        if binding_hash(rec.tool, rec.args, version) != rec.binding_hash:
            self._refuse(ctx, "approval.binding_mismatch", "denied")

        aid = str(rec.id)
        if not self._audit_quietly(ctx, "intent", "allow", "approval.execute", approval_id=aid):
            return deny("denied")
        if not self.approvals.consume(aid):  # atomic: approved -> used, unexpired
            self._audit_quietly(
                ctx,
                "outcome",
                "allow",
                "approval.execute",
                outcome="not_consumable",
                approval_id=aid,
            )
            return deny("denied")

        try:
            if isinstance(args, RequestBillPostingArgs):
                data = {"bill": _json(asdict(self.adapter.post_bill(args.bill_id)))}
            else:
                data = self._execute(
                    ctx, tp, self.resolver.resolve(rec.tool, args, tp.resolve_fields, rec.job_id)
                )
        except BackendError as e:
            self._audit_quietly(
                ctx, "outcome", "allow", "approval.execute", outcome=e.code, approval_id=aid
            )
            return ToolError(e.code)
        except Exception as e:
            log.error("backend_unavailable tool=%s error=%s", ctx.tool, type(e).__name__)
            self._audit_quietly(
                ctx,
                "outcome",
                "allow",
                "approval.execute",
                outcome="backend_unavailable",
                approval_id=aid,
            )
            return ToolError("backend_unavailable", "The backend is unavailable. Try again later.")
        if not self._audit_quietly(
            ctx, "outcome", "allow", "approval.execute", outcome="success", approval_id=aid
        ):
            log.critical("ALERT outcome_audit_failed approval=%s", aid)
        return Success(self.masker.mask(ctx.tool, data))

    # ----------------------------------------------------------------- steps

    def _kill_on(self) -> bool:
        try:
            return bool(self.kill_switch.is_on())
        except Exception:
            log.error("kill_switch_unreadable")
            return True

    def _note_forbidden(self, ctx: _Ctx, agent: AgentIdentity) -> None:
        """Count forbidden/unlisted calls per authenticated agent; engage the kill switch at the threshold."""
        now = self.clock()
        window = self._forbidden[agent.name]
        window.append(now)
        cutoff = now - timedelta(seconds=self.settings.kill_window_seconds)
        while window and window[0] <= cutoff:
            window.popleft()
        if len(window) < self.settings.kill_after_forbidden:
            return
        window.clear()
        reason = f"auto: {self.settings.kill_after_forbidden} forbidden tool calls by {agent.name}"
        try:
            self.kill_switch.engage(reason)
            log.critical("ALERT kill_switch_engaged reason=%r", reason)
            self._audit_quietly(ctx, "decision", "deny", "kill_switch.auto", outcome="engaged")
        except Exception as e:
            log.critical("ALERT kill_switch_engage_failed error=%s", type(e).__name__)
            self._audit_quietly(
                ctx, "decision", "deny", "kill_switch.auto", outcome="engage_failed"
            )

    def _validate(self, ctx: _Ctx, model: type[Args], tp: ToolPolicy) -> Args:
        if not isinstance(ctx.raw_args, dict):
            self._refuse(ctx, "args.not_object", "invalid_arguments", fields=[])
        try:
            args = model.model_validate(ctx.raw_args)
        except ValidationError as e:
            fields = sorted(
                {".".join(str(p) for p in err["loc"]) or "(root)" for err in e.errors()}
            )
            self._refuse(ctx, "args.schema", "invalid_arguments", fields=fields)
        if isinstance(args, FlagForReviewArgs):
            if args.reason not in (tp.allowed_reasons or ()):
                self._refuse(ctx, "args.reason_not_allowed", "invalid_arguments", fields=["reason"])
            if args.note is not None and len(args.note) > tp.note_max_length:
                self._refuse(ctx, "args.note_too_long", "invalid_arguments", fields=["note"])
        return args

    def _evaluate(self, ctx: _Ctx, tp: ToolPolicy, args: Args) -> tuple[Decision, str | None]:
        """Step 6. Context checks that need the backend, then the policy constraints."""
        record_version: str | None = None
        if isinstance(args, CreateDraftBillArgs):
            supplier = self._read(ctx, lambda: self.adapter.get_supplier(args.supplier_id))
            if supplier is None or not supplier.active:
                return Decision("deny", "create_draft_bill.known_supplier"), None
        if isinstance(args, RequestBillPostingArgs):
            bill = self._read(ctx, lambda: self.adapter.get_bill(args.bill_id))
            if bill is None:
                self._tool_error(ctx, "bill_not_found")
            if bill.status != "draft":
                self._tool_error(ctx, "invalid_state")
            record_version = bill_version(bill)
        return check_constraints(ctx.tool, tp, args), record_version

    def _park_for_approval(
        self, ctx: _Ctx, tp: ToolPolicy, args: Args, decision: Decision, record_version: str | None
    ) -> GatewayResult:
        agent, job_id = _authed(ctx)
        now = self.clock()
        canonical = args.model_dump(mode="json")
        req = ApprovalRequest(
            agent=agent.name,
            job_id=job_id,
            tool=ctx.tool,
            args=canonical,
            record_version=record_version,
            binding_hash=binding_hash(ctx.tool, canonical, record_version),
            reason_rule=decision.rule,
            created_at=now,
            expires_at=now + timedelta(minutes=tp.approval_ttl_minutes),
        )
        try:
            approval_id = self.approvals.create(req)
        except Exception as e:
            log.error("approval_store_failed error=%s", type(e).__name__)
            self._audit_quietly(
                ctx, "outcome", decision.effect, decision.rule, outcome="approval_store_failed"
            )
            return deny("denied")
        self._audit_quietly(
            ctx,
            "outcome",
            decision.effect,
            decision.rule,
            outcome="approval_pending",
            approval_id=approval_id,
        )
        return deny("approval_pending", approval_id=approval_id)

    def _execute(self, ctx: _Ctx, tp: ToolPolicy, args: Args) -> dict[str, Any]:
        agent, _ = _authed(ctx)
        a = self.adapter
        if isinstance(args, SearchSupplierArgs):
            limit = tp.max_results or 5
            fields = tp.response_fields or ("id", "name", "active")
            rows = a.search_suppliers(args.query, limit)[:limit]
            return {"suppliers": [{f: getattr(s, f) for f in fields} for s in rows]}
        if isinstance(args, FindPurchaseOrderArgs):
            return {
                "purchase_orders": [
                    _json(asdict(p)) for p in a.find_purchase_orders(args.supplier_id, args.number)
                ]
            }
        if isinstance(args, CheckDuplicateBillArgs):
            ids = [b.id for b in a.find_bills(args.supplier_id, args.invoice_number)]
            return {"duplicate": bool(ids), "bill_ids": ids}
        if isinstance(args, CheckBankAccountArgs):
            return {
                "result": a.check_bank_account(
                    args.supplier_id, args.account_number, args.bank_code
                )
            }
        if isinstance(args, CreateDraftBillArgs):
            key = idempotency_key(agent.name, ctx.tool, args) if tp.idempotent else _random_key()
            return {"bill": _json(asdict(a.create_draft_bill(to_draft(args), key)))}
        if isinstance(args, FlagForReviewArgs):
            return {"flag": _json(asdict(a.add_flag(args.bill_id, args.reason, args.note)))}
        raise BackendUnavailable(
            f"no executor for {ctx.tool}"
        )  # approval-only tools never get here

    # ---------------------------------------------------------------- helpers

    def _read(self, ctx: _Ctx, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except BackendError as e:
            self._tool_error(ctx, e.code)
        except Exception as e:
            log.error("backend_unavailable tool=%s error=%s", ctx.tool, type(e).__name__)
            self._audit_quietly(
                ctx, "decision", "deny", "backend_unavailable", outcome="backend_unavailable"
            )
            raise _Refuse(
                ToolError("backend_unavailable", "The backend is unavailable. Try again later.")
            ) from e

    def _tool_error(self, ctx: _Ctx, code: str) -> NoReturn:
        self._audit_quietly(ctx, "decision", "deny", f"backend.{code}", outcome=code)
        raise _Refuse(ToolError(code))

    def _refuse(self, ctx: _Ctx, rule: str, code: Any, fields: list[str] | None = None) -> NoReturn:
        self._audit_quietly(ctx, "decision", "deny", rule)
        raise _Refuse(deny(code, fields=fields))

    def _audit_quietly(
        self,
        ctx: _Ctx,
        stage: Stage,
        decision: Any,
        rule: str,
        outcome: str | None = None,
        approval_id: str | None = None,
    ) -> bool:
        """Write an audit event. Returns False (never raises) if the write fails."""
        event = AuditEvent(
            time=self.clock(),
            stage=stage,
            agent=ctx.agent.name if ctx.agent else None,
            job_id=ctx.job_id if isinstance(ctx.job_id, str) else None,
            tool=ctx.tool if isinstance(ctx.tool, str) else repr(ctx.tool),
            args=_capped(ctx.raw_args),
            decision=decision,
            rule=rule,
            policy_hash=ctx.policy_hash,
            outcome=outcome,
            approval_id=approval_id or ctx.approval_id,
        )
        try:
            self.audit.append(event)
            return True
        except Exception as e:
            log.critical("ALERT audit_write_failed stage=%s error=%s", stage, type(e).__name__)
            return False


# ------------------------------------------------------------------ pure helpers


def _authed(ctx: _Ctx) -> tuple[AgentIdentity, str]:
    """Explicit check instead of assert (asserts vanish under python -O)."""
    if ctx.agent is None or not isinstance(ctx.job_id, str):
        raise RuntimeError("unauthenticated context reached a post-auth step")
    return ctx.agent, ctx.job_id


def to_draft(a: CreateDraftBillArgs) -> DraftBill:
    return DraftBill(
        supplier_id=a.supplier_id,
        po_id=a.po_id,
        invoice_number=a.invoice_number,
        invoice_date=a.invoice_date,
        due_date=a.due_date,
        currency=a.currency,
        subtotal=a.subtotal,
        tax=a.tax,
        total=a.total,
        source_sha256=a.source_sha256,
        lines=tuple(
            DraftLine(ln.description, ln.quantity, ln.unit_price, ln.amount) for ln in a.lines
        ),
    )


def idempotency_key(agent: str, tool: str, args: CreateDraftBillArgs) -> str:
    """Derived from the source document, not from model output, so retries collide on purpose."""
    return hashlib.sha256(f"{agent}|{tool}|{args.source_sha256}".encode()).hexdigest()


def bill_version(bill: BillInfo) -> str:
    """Fingerprint of the bill as the approver will see it. Any change invalidates an approval."""
    return hashlib.sha256(json.dumps(_json(asdict(bill)), sort_keys=True).encode()).hexdigest()


def _random_key() -> str:
    import uuid

    return str(uuid.uuid4())


def _json(d: dict[str, Any]) -> dict[str, Any]:
    return {
        k: (str(v) if isinstance(v, Decimal) else v.isoformat() if hasattr(v, "isoformat") else v)
        for k, v in d.items()
    }


def _capped(args: Any) -> Any:
    try:
        text = json.dumps(args, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return "<unserialisable>"
    if len(text.encode()) > MAX_AUDIT_ARGS_BYTES:
        return f"<omitted: {len(text.encode())} bytes>"
    return json.loads(text)
