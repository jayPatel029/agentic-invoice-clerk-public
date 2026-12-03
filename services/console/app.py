"""Approval console (M6). `uvicorn services.console.app:create_app --factory`.

Server-rendered pages, no JavaScript (D-065). Every page except /login needs a session.
Every POST needs the session's CSRF token, and is refused if the browser says it came
from another site. Every value from a document or an agent is auto-escaped by Jinja2.
The console decides approvals (gateway_operator) and asks gateway-approver to run them
(D-064); it never holds a ledger token or the vault key.
"""

import hmac
import logging
import os
import re
import secrets
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx
import jinja2
from sqlalchemy import create_engine
from starlette.applications import Starlette
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import MutableHeaders
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import PlainTextResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.templating import Jinja2Templates
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from services.console.auth import (
    DUMMY_HASH,
    Session,
    Sessions,
    Throttle,
    load_users,
    verify_password,
)
from services.console.store import ConsoleStore, NotDecidable, args_json
from shared.logs import setup_logging

log = logging.getLogger("console")

HERE = Path(__file__).parent
SESSION_COOKIE = "console_session"
LOGIN_COOKIE = "console_login"
DIGEST = re.compile(r"[0-9a-f]{64}")
JOB_STATES = (
    "received", "extracted", "masked", "processing", "done",
    "awaiting_approval", "needs_review", "failed", "quarantined",
)  # fmt: skip

# Fixed messages. A `?result=` value only selects one; it is never shown itself.
RESULTS = {
    "ok": "Approved and executed.",
    "rejected": "Rejected. Nothing was executed.",
    "rejected_unaudited": "Rejected. Nothing was executed. Warning: the decision could not be "
    "written to the audit log.",
    "audit_unavailable": "Approved, but the decision could not be written to the audit log. "
    "Nothing was executed; use 'Execute again'.",
    "denied": "Approved, but the gateway refused to execute it (expired, changed since "
    "approval, or already used). Nothing was posted.",
    "halted": "Approved, but the kill switch is on. Nothing was executed.",
    "backend_error": "Approved, but the ledger refused the action. Nothing was posted.",
    "unavailable": "Approved, but gateway-approver could not be reached. Nothing was executed "
    "yet; use 'Execute again'.",
    "not_decidable": "This approval can no longer be decided (expired or already decided).",
    "kill_on": "The kill switch is on. Approving is disabled until it is released. "
    "Nothing was recorded or executed.",
}

CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; "
    "frame-ancestors 'none'; base-uri 'none'"
)
SECURITY_HEADERS = {
    "content-security-policy": CSP,
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    # same-origin, not no-referrer: with no-referrer Chrome sends "Origin: null" on our own
    # form POSTs, and same_site() refuses them. Other sites still get no referrer.
    "referrer-policy": "same-origin",
    "cache-control": "no-store",
    "cross-origin-opener-policy": "same-origin",
}


class Approver(Protocol):
    def execute(self, approval_id: str) -> str: ...
    def record_decision(self, approval_id: str) -> bool: ...
    def context(self, approval_id: str) -> dict[str, Any] | None: ...
    def healthy(self) -> bool: ...


class SecurityHeaders:
    """Adds the headers to every response, errors included, unless a route set its own."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for k, v in SECURITY_HEADERS.items():
                    if k not in headers:
                        headers[k] = v
            await send(message)

        await self.app(scope, receive, with_headers)


Handler = Callable[[Request], Awaitable[Response]]


def build_console(
    store: ConsoleStore,
    approver: Approver,
    *,
    users: dict[str, str],
    inbox: Path,
    services: dict[str, Callable[[], bool]],
    allowed_hosts: list[str],
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> Starlette:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(HERE / "templates"),
        autoescape=True,  # every {{ value }} is HTML-escaped
        undefined=jinja2.StrictUndefined,
    )
    templates = Jinja2Templates(env=env)
    sessions = Sessions(clock=clock)
    throttle = Throttle(clock=clock)
    processed = (inbox / "processed").resolve()

    def page(
        request: Request, name: str, session: Session | None, status: int = 200, **ctx: Any
    ) -> Response:
        return templates.TemplateResponse(
            request,
            name,
            {"user": session.user if session else None, "csrf": session.csrf if session else "",
             "now": clock(), **ctx},
            status_code=status,
        )  # fmt: skip

    def same_site(request: Request) -> bool:
        if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
            return False
        origin = request.headers.get("origin")
        if origin is None:
            return True
        return (urlsplit(origin).hostname or "") in allowed_hosts

    async def csrf_ok(request: Request, expected: str) -> bool:
        form = await request.form()
        given = form.get("csrf")
        return (
            isinstance(given, str)
            and bool(expected)
            and hmac.compare_digest(given.encode(), expected.encode())
            and same_site(request)
        )

    def needs_login(fn: Callable[[Request, Session], Awaitable[Response]]) -> Handler:
        async def wrapper(request: Request) -> Response:
            session = sessions.get(request.cookies.get(SESSION_COOKIE))
            if session is None:
                return RedirectResponse("/login", status_code=303)
            if request.method == "POST" and not await csrf_ok(request, session.csrf):
                return PlainTextResponse("Forbidden", status_code=403)
            return await fn(request, session)

        return wrapper

    # ---------------------------------------------------------------- login
    async def login_form(request: Request) -> Response:
        token = secrets.token_urlsafe(32)
        resp = page(request, "login.html", None, login_csrf=token, error=None)
        resp.set_cookie(LOGIN_COOKIE, token, httponly=True, samesite="strict", path="/login")
        return resp

    async def login(request: Request) -> Response:
        cookie = request.cookies.get(LOGIN_COOKIE, "")
        if not await csrf_ok(request, cookie):
            return PlainTextResponse("Forbidden", status_code=403)
        form = await request.form()
        name = str(form.get("username", ""))[:64]
        password = str(form.get("password", ""))[:256]
        stored = users.get(name)
        ok = await run_in_threadpool(verify_password, password, stored or DUMMY_HASH)
        if stored is None or not ok or throttle.locked(name):
            throttle.failed(name)
            log.warning("console_login_failed")  # never the name or password
            token = secrets.token_urlsafe(32)
            resp = page(
                request, "login.html", None, 401, login_csrf=token,
                error="Wrong user name or password.",
            )  # fmt: skip
            resp.set_cookie(LOGIN_COOKIE, token, httponly=True, samesite="strict", path="/login")
            return resp
        throttle.reset(name)
        log.info("console_login user=%s", name)
        resp = RedirectResponse("/", status_code=303)
        resp.set_cookie(
            SESSION_COOKIE, sessions.create(name), httponly=True, samesite="strict", path="/"
        )
        resp.delete_cookie(LOGIN_COOKIE, path="/login")
        return resp

    @needs_login
    async def logout(request: Request, session: Session) -> Response:
        sessions.drop(request.cookies.get(SESSION_COOKIE))
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    # ---------------------------------------------------------------- approvals
    @needs_login
    async def approvals(request: Request, session: Session) -> Response:
        pending = await run_in_threadpool(store.pending_approvals)
        recent = await run_in_threadpool(store.recent_approvals)
        return page(request, "approvals.html", session, pending=pending, recent=recent)

    async def kill_on() -> bool:
        """Owner choice 2026-12-01: no approving while the kill switch is on. Unknown = on."""
        try:
            st = await run_in_threadpool(store.kill_status)
        except Exception as e:
            log.error("kill_status_unavailable error=%s", type(e).__name__)
            return True
        return bool(st and st.engaged)

    async def show_approval(
        request: Request, session: Session, aid: str, message: str | None, status: int = 200
    ) -> Response:
        a = await run_in_threadpool(store.approval, aid)
        if a is None:
            return page(request, "message.html", session, 404, title="Not found",
                        text="No such approval.")  # fmt: skip
        # The gateway's job id is "<job uuid>:<attempt>" (gateway_job_id in the agent).
        job = await run_in_threadpool(store.job, a.job_id.split(":", 1)[0])
        try:
            context = await run_in_threadpool(approver.context, aid)
        except Exception as e:
            log.warning("approval_context_unavailable error=%s", type(e).__name__)
            context = None
        expired = a.expires_at <= clock()
        killed = await kill_on()
        can_decide = a.status == "pending" and not expired
        return page(
            request, "approval.html", session, status, a=a, job=job, context=context,
            args=args_json(a.args), expired=expired, message=message, killed=killed,
            can_decide=can_decide, can_approve=can_decide and not killed,
            can_execute=a.status == "approved" and not expired and not killed,
        )  # fmt: skip

    @needs_login
    async def approval(request: Request, session: Session) -> Response:
        aid = str(request.path_params["aid"])[:64]
        message = RESULTS.get(request.query_params.get("result", ""))
        return await show_approval(request, session, aid, message)

    async def run(aid: str) -> str:
        try:
            return await run_in_threadpool(approver.execute, aid)
        except Exception as e:
            log.error("approver_unreachable approval=%s error=%s", aid, type(e).__name__)
            return "unavailable"

    async def record_rejection(aid: str) -> str:
        try:
            ok = await run_in_threadpool(approver.record_decision, aid)
        except Exception as e:
            log.warning("approver_unreachable error=%s", type(e).__name__)
            ok = False
        if not ok:
            log.error("ALERT decision_not_audited approval=%s", aid)
        return "rejected" if ok else "rejected_unaudited"

    def decide_route(approve: bool) -> Handler:
        @needs_login
        async def decide(request: Request, session: Session) -> Response:
            aid = str(request.path_params["aid"])[:64]
            if approve and await kill_on():
                return await show_approval(request, session, aid, RESULTS["kill_on"], status=409)
            try:
                await run_in_threadpool(lambda: store.decide(aid, approve=approve, by=session.user))
            except NotDecidable:
                return await show_approval(
                    request, session, aid, RESULTS["not_decidable"], status=409
                )
            log.info("approval_decided id=%s approve=%s by=%s", aid, approve, session.user)
            result = await run(aid) if approve else await record_rejection(aid)
            return RedirectResponse(f"/approvals/{aid}?result={result}", status_code=303)

        return decide

    @needs_login
    async def execute_again(request: Request, session: Session) -> Response:
        aid = str(request.path_params["aid"])[:64]
        if await kill_on():
            return await show_approval(request, session, aid, RESULTS["kill_on"], status=409)
        result = await run(aid)
        log.info("approval_execute id=%s result=%s by=%s", aid, result, session.user)
        return RedirectResponse(f"/approvals/{aid}?result={result}", status_code=303)

    # ---------------------------------------------------------------- jobs, flags
    @needs_login
    async def jobs(request: Request, session: Session) -> Response:
        state = request.query_params.get("state")
        state = state if state in JOB_STATES else None
        rows = await run_in_threadpool(lambda: store.jobs(state))
        return page(request, "jobs.html", session, jobs=rows, state=state, states=JOB_STATES)

    @needs_login
    async def job(request: Request, session: Session) -> Response:
        j = await run_in_threadpool(store.job, str(request.path_params["job_id"])[:64])
        if j is None:
            return page(request, "message.html", session, 404, title="Not found",
                        text="No such job.")  # fmt: skip
        a = await run_in_threadpool(store.approval, j.approval_id) if j.approval_id else None
        return page(request, "job.html", session, j=j, approval=a,
                    has_pdf=bool(DIGEST.fullmatch(j.source_sha256)))  # fmt: skip

    @needs_login
    async def original(request: Request, session: Session) -> Response:
        j = await run_in_threadpool(store.job, str(request.path_params["job_id"])[:64])
        if j is None or not DIGEST.fullmatch(j.source_sha256):
            return PlainTextResponse("Not found", status_code=404)
        path = processed / f"{j.source_sha256}.pdf"  # name from our own DB, never the request
        if path.parent != processed or not path.is_file():
            return PlainTextResponse("Not found", status_code=404)
        log.info("original_downloaded job=%s by=%s", j.id, session.user)
        return Response(
            await run_in_threadpool(path.read_bytes),
            media_type="application/pdf",
            headers={
                "content-disposition": f'attachment; filename="{j.source_sha256[:12]}.pdf"',
                "content-security-policy": "sandbox; default-src 'none'",
            },
        )

    @needs_login
    async def flags(request: Request, session: Session) -> Response:
        rows = await run_in_threadpool(store.problem_jobs)
        counts: dict[str, int] = {}
        for j in rows:
            for r in j.reasons or ["(no reason)"]:
                counts[r] = counts.get(r, 0) + 1
        return page(request, "flags.html", session, jobs=rows,
                    counts=sorted(counts.items(), key=lambda kv: -kv[1]))  # fmt: skip

    # ---------------------------------------------------------------- audit, system
    @needs_login
    async def audit(request: Request, session: Session) -> Response:
        raw = request.query_params.get("before", "")
        before = int(raw) if raw.isdigit() and len(raw) < 19 else None
        rows = await run_in_threadpool(lambda: store.audit(before))
        chain = await run_in_threadpool(store.chain_status)
        return page(request, "audit.html", session, rows=rows, chain=chain,
                    older=rows[-1].seq if rows else None)  # fmt: skip

    def health() -> dict[str, bool]:
        out: dict[str, bool] = {}
        for name, check in {**services, "gateway-approver": approver.healthy}.items():
            try:
                out[name] = bool(check())
            except Exception:
                out[name] = False
        return out

    @needs_login
    async def system(request: Request, session: Session) -> Response:
        usage = await run_in_threadpool(store.usage)
        kill = await run_in_threadpool(store.kill_status)
        checks = await run_in_threadpool(health)
        return page(request, "system.html", session, usage=usage, kill=kill, health=checks,
                    error=None)  # fmt: skip

    @needs_login
    async def kill(request: Request, session: Session) -> Response:
        form = await request.form()
        action = form.get("action")
        reason = str(form.get("reason", "")).strip()
        if action not in ("on", "off") or not 1 <= len(reason) <= 200:
            return page(request, "message.html", session, 400, title="Kill switch",
                        text="Choose on or off and give a reason (1-200 characters).")  # fmt: skip
        await run_in_threadpool(store.set_kill, action == "on", f"console {session.user}: {reason}")
        log.warning("console_kill_switch action=%s by=%s", action, session.user)
        return RedirectResponse("/system", status_code=303)

    async def healthz(_: Request) -> Response:
        return PlainTextResponse("ok")

    async def readyz(_: Request) -> Response:
        """Ready = the gateway database answers and gateway-approver is healthy. Says no more."""
        try:
            await run_in_threadpool(store.kill_status)
            ok = await run_in_threadpool(approver.healthy)
        except Exception:
            ok = False
        return PlainTextResponse("ok" if ok else "not ready", status_code=200 if ok else 503)

    async def not_found(request: Request, _: Exception) -> Response:
        return PlainTextResponse("Not found", status_code=404)

    return Starlette(
        routes=[
            Route("/login", login_form, methods=["GET"]),
            Route("/login", login, methods=["POST"]),
            Route("/logout", logout, methods=["POST"]),
            Route("/healthz", healthz),
            Route("/readyz", readyz),
            Route("/", approvals),
            Route("/approvals/{aid}", approval),
            Route("/approvals/{aid}/approve", decide_route(True), methods=["POST"]),
            Route("/approvals/{aid}/reject", decide_route(False), methods=["POST"]),
            Route("/approvals/{aid}/execute", execute_again, methods=["POST"]),
            Route("/jobs", jobs),
            Route("/jobs/{job_id}", job),
            Route("/jobs/{job_id}/original", original),
            Route("/flags", flags),
            Route("/audit", audit),
            Route("/system", system),
            Route("/kill", kill, methods=["POST"]),
            Mount("/static", StaticFiles(directory=HERE / "static"), name="static"),
        ],
        middleware=[
            Middleware(SecurityHeaders),
            Middleware(TrustedHostMiddleware, allowed_hosts=allowed_hosts),
        ],
        exception_handlers={404: not_found},
    )


# ---------------------------------------------------------------- production wiring


class HttpApprover:
    """Client for gateway-approver (D-064)."""

    def __init__(self, client: httpx.Client, token: str) -> None:
        self._c = client
        self._auth = {"Authorization": f"Bearer {token}"}

    def execute(self, approval_id: str) -> str:
        r = self._c.post(f"/approvals/{approval_id}/execute", headers=self._auth)
        r.raise_for_status()
        return str(r.json().get("result", "unavailable"))

    def record_decision(self, approval_id: str) -> bool:
        r = self._c.post(f"/approvals/{approval_id}/decision", headers=self._auth)
        r.raise_for_status()
        return r.json().get("recorded") is True

    def context(self, approval_id: str) -> dict[str, Any] | None:
        r = self._c.get(f"/approvals/{approval_id}/context", headers=self._auth)
        if r.status_code != 200:
            return None
        body = r.json()
        return body if isinstance(body, dict) else None

    def healthy(self) -> bool:
        return self._c.get("/health").status_code == 200


def _http_check(url: str) -> Callable[[], bool]:
    def check() -> bool:
        try:
            return httpx.get(url, timeout=2.0).status_code == 200
        except httpx.HTTPError:
            return False

    return check


def create_app() -> Starlette:
    from services.console.store import PgConsoleStore
    from services.gateway.config import operator_url
    from services.jobs.config import console_url

    setup_logging("console")
    env = os.environ
    for forbidden in ("LEDGER_TOKEN_AGENT", "LEDGER_TOKEN_APPROVER", "LEDGER_TOKEN_FINANCE"):
        if forbidden in env:
            raise RuntimeError(f"the console must never hold {forbidden}")
    users = load_users(Path(env.get("CONSOLE_USERS_FILE", "/run/secrets/console_users")))
    if not users:
        log.warning("no console users: add one with `make console-user NAME=...`")
    store = PgConsoleStore(
        create_engine(operator_url(), pool_pre_ping=True),
        create_engine(console_url(), pool_pre_ping=True),
    )
    approver = HttpApprover(
        httpx.Client(
            base_url=env.get("APPROVER_URL", "http://gateway-approver:8000"), timeout=15.0
        ),
        env["APPROVER_API_TOKEN"],
    )
    hosts = [h.strip() for h in env.get("CONSOLE_ALLOWED_HOSTS", "localhost,127.0.0.1").split(",")]
    return build_console(
        store,
        approver,
        users=users,
        inbox=Path(env.get("INBOX_DIR", "/inbox")),
        services={
            "ledger": _http_check(env.get("LEDGER_HEALTH_URL", "http://ledger:8000/health")),
            "gateway": _http_check(env.get("GATEWAY_HEALTH_URL", "http://gateway:8000/health")),
        },
        allowed_hosts=hosts,
    )
