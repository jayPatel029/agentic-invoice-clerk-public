"""Approval console security and behaviour (D-063, D-065)."""

import pytest
from starlette.routing import Route

from tests.unit.console.conftest import (
    AID,
    EXPIRED_AID,
    HOSTILE,
    JOB_ID,
    SHA,
    Rig,
    make_approval,
    make_job,
)

PUBLIC = {"/login", "/healthz", "/readyz", "/static"}
GET_PAGES = [
    "/",
    f"/approvals/{AID}",
    "/jobs",
    f"/jobs/{JOB_ID}",
    f"/jobs/{JOB_ID}/original",
    "/flags",
    "/audit",
    "/system",
]


def routes(rig: Rig, method: str) -> list[str]:
    out = []
    for r in rig.client.app.routes:  # type: ignore[attr-defined]
        listed = isinstance(r, Route) and method in (r.methods or set())
        if listed and not any(r.path.startswith(p) for p in PUBLIC):
            out.append(r.path)
    return out


# ---------------------------------------------------------------- login


def test_every_page_route_is_covered_by_these_tests(rig: Rig) -> None:
    templated = {p.replace(AID, "{aid}").replace(JOB_ID, "{job_id}") for p in GET_PAGES}
    assert set(routes(rig, "GET")) == templated


@pytest.mark.parametrize("path", GET_PAGES)
def test_every_page_needs_login(rig: Rig, path: str) -> None:
    r = rig.client.get(path, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert HOSTILE not in r.text and "Alder" not in r.text


def test_wrong_password_and_unknown_user_get_the_same_answer(rig: Rig) -> None:
    a = rig.login(password="wrong-password")
    b = rig.login(user="nobody")
    assert a.status_code == b.status_code == 401
    assert a.text == b.text.replace("nobody", "asha") or "Wrong user name or password" in b.text
    assert rig.client.get("/", follow_redirects=False).status_code == 303


def test_login_sets_a_strict_http_only_cookie(rig: Rig) -> None:
    r = rig.login()
    assert r.status_code == 303 and r.headers["location"] == "/"
    cookie = next(c for c in r.headers.get_list("set-cookie") if c.startswith("console_session="))
    low = cookie.lower()
    assert "httponly" in low and "samesite=strict" in low and "path=/" in low
    assert rig.client.get("/").status_code == 200


def test_login_without_its_csrf_token_is_refused(rig: Rig) -> None:
    rig.client.get("/login")
    r = rig.client.post("/login", data={"username": "asha", "password": "asha-strong-password-1"})
    assert r.status_code == 403


def test_lockout_after_five_failures_even_with_the_right_password(rig: Rig) -> None:
    for _ in range(5):
        rig.login(password="wrong-password")
    assert rig.login().status_code == 401


def test_logout_ends_the_session(rig: Rig) -> None:
    rig.login()
    rig.client.post("/logout", data={"csrf": rig.csrf()})
    assert rig.client.get("/", follow_redirects=False).status_code == 303


# ---------------------------------------------------------------- CSRF, host, headers


@pytest.mark.parametrize("token", [None, "", "wrong-token"])
def test_every_post_needs_the_session_csrf_token(rig: Rig, token: str | None) -> None:
    rig.login()
    for path in routes(rig, "POST"):
        url = path.replace("{aid}", AID)
        data = {"reason": "x", "action": "on"} | ({} if token is None else {"csrf": token})
        assert rig.client.post(url, data=data).status_code == 403, url
    assert rig.store.decisions == [] and rig.store.kills == [] and rig.approver.executed == []


def test_a_post_from_another_origin_is_refused(rig: Rig) -> None:
    rig.login()
    token = rig.csrf()
    r = rig.client.post(
        f"/approvals/{AID}/approve",
        data={"csrf": token},
        headers={"origin": "https://evil.example"},
    )
    assert r.status_code == 403 and rig.store.decisions == []


def test_unknown_host_header_is_refused(rig: Rig) -> None:
    r = rig.client.get("/login", headers={"host": "evil.example"})
    assert r.status_code == 400


@pytest.mark.parametrize("path", ["/login", "/", "/jobs", "/nope"])
def test_security_headers_on_every_response(rig: Rig, path: str) -> None:
    rig.login()
    h = rig.client.get(path).headers
    csp = h["content-security-policy"]
    assert "default-src 'none'" in csp and "script-src" not in csp
    assert "frame-ancestors 'none'" in csp and "form-action 'self'" in csp
    assert h["x-frame-options"] == "DENY"
    assert h["x-content-type-options"] == "nosniff"
    assert h["referrer-policy"] == "same-origin"
    assert "no-store" in h["cache-control"]


# ---------------------------------------------------------------- hostile text


@pytest.mark.parametrize("path", [*GET_PAGES[:-4], "/flags", "/audit", "/system"])
def test_hostile_document_text_is_escaped(rig: Rig, path: str) -> None:
    rig.login()
    if path.endswith("/original"):
        return
    body = rig.client.get(path).text
    assert "<script>" not in body and "<img" not in body
    assert "<script" not in body.lower().replace("&lt;script", "")


def test_job_page_shows_the_masked_text_escaped(rig: Rig) -> None:
    rig.login()
    body = rig.client.get(f"/jobs/{JOB_ID}").text
    assert "&lt;script&gt;" in body and "⟨BANK_ACCT_1⟩" in body


# ---------------------------------------------------------------- approvals


def test_pending_list_shows_the_approval(rig: Rig) -> None:
    rig.login()
    body = rig.client.get("/").text
    assert AID in body and "create_draft_bill" in body


def test_approve_records_the_user_then_executes(rig: Rig) -> None:
    rig.login()
    r = rig.client.post(
        f"/approvals/{AID}/approve", data={"csrf": rig.csrf()}, follow_redirects=False
    )
    assert r.status_code == 303
    assert rig.store.decisions == [(AID, True, "asha")]
    assert rig.approver.executed == [AID]
    assert "Approved and executed" in rig.client.get(r.headers["location"]).text


def test_reject_never_executes(rig: Rig) -> None:
    rig.login()
    rig.client.post(f"/approvals/{AID}/reject", data={"csrf": rig.csrf()})
    assert rig.store.decisions == [(AID, False, "asha")] and rig.approver.executed == []


def test_expired_approval_has_no_buttons_and_cannot_be_approved(rig: Rig) -> None:
    rig.login()
    page = rig.client.get(f"/approvals/{EXPIRED_AID}").text
    assert "expired" in page.lower() and f"/approvals/{EXPIRED_AID}/approve" not in page
    r = rig.client.post(f"/approvals/{EXPIRED_AID}/approve", data={"csrf": rig.csrf()})
    assert "can no longer be decided" in r.text
    assert rig.store.decisions == [] and rig.approver.executed == []


def test_gateway_refusal_after_approval_is_shown_honestly(rig: Rig) -> None:
    rig.login()
    rig.approver.result = "denied"
    r = rig.client.post(f"/approvals/{AID}/approve", data={"csrf": rig.csrf()})
    assert "Nothing was posted" in r.text


def test_approved_but_not_executed_can_be_executed_again(rig: Rig) -> None:
    rig.login()
    rig.approver.result = "unavailable"
    rig.client.post(f"/approvals/{AID}/approve", data={"csrf": rig.csrf()})
    page = rig.client.get(f"/approvals/{AID}").text
    assert f"/approvals/{AID}/execute" in page
    rig.approver.result = "ok"
    rig.client.post(f"/approvals/{AID}/execute", data={"csrf": rig.csrf()})
    assert rig.approver.executed == [AID, AID]


def test_result_message_comes_from_a_fixed_list(rig: Rig) -> None:
    rig.login()
    body = rig.client.get(f"/approvals/{AID}?result=ZZMARK<b>bold</b>").text
    assert "ZZMARK" not in body and "<b>bold" not in body
    assert "<script>" not in body


def test_unknown_approval_is_404(rig: Rig) -> None:
    rig.login()
    assert rig.client.get("/approvals/00000000-0000-0000-0000-000000000000").status_code == 404


# ---------------------------------------------------------------- original PDF


def test_original_pdf_is_a_sandboxed_download(rig: Rig) -> None:
    rig.login()
    r = rig.client.get(f"/jobs/{JOB_ID}/original")
    assert r.status_code == 200 and r.content.startswith(b"%PDF")
    assert r.headers["content-type"] == "application/pdf"
    assert r.headers["content-disposition"] == f'attachment; filename="{SHA[:12]}.pdf"'
    assert "sandbox" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_original_pdf_is_found_only_by_a_valid_digest(rig: Rig) -> None:
    rig.login()
    r = rig.client.get("/jobs/44444444-4444-4444-4444-444444444444/original")
    assert r.status_code == 404
    assert rig.client.get("/jobs/..%2F..%2Fetc%2Fpasswd/original").status_code == 404


# ---------------------------------------------------------------- kill switch, system


def test_kill_switch_needs_a_reason_and_records_the_user(rig: Rig) -> None:
    rig.login()
    token = rig.csrf("/system")
    r = rig.client.post("/kill", data={"csrf": token, "action": "on", "reason": ""})
    assert r.status_code == 400 and rig.store.kills == []
    rig.client.post("/kill", data={"csrf": token, "action": "on", "reason": "drill"})
    assert rig.store.kills == [(True, "console asha: drill")]


def test_system_page_shows_health_and_usage(rig: Rig) -> None:
    rig.login()
    body = rig.client.get("/system").text
    assert "1234" in body and "ledger" in body and "gateway" in body


# What Chrome really sends on a same-origin form POST (the 2026-12-01 live bug: with
# Referrer-Policy no-referrer, Chrome sent Origin: null and the console refused its own login).
BROWSER = {"origin": "http://localhost:8080", "sec-fetch-site": "same-origin"}


def test_login_with_real_browser_headers_works(rig: Rig) -> None:
    token = rig.csrf("/login")
    r = rig.client.post(
        "/login",
        data={"username": "asha", "password": "asha-strong-password-1", "csrf": token},
        headers=BROWSER,
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"] == "/"


def test_referrer_policy_lets_the_console_send_its_own_origin(rig: Rig) -> None:
    assert rig.client.get("/login").headers["referrer-policy"] == "same-origin"


@pytest.mark.parametrize(
    "headers",
    [{"origin": "null"}, {"sec-fetch-site": "cross-site"}, {"sec-fetch-site": "same-site"}],
)
def test_null_or_cross_site_posts_are_still_refused(rig: Rig, headers: dict[str, str]) -> None:
    rig.login()
    r = rig.client.post(f"/approvals/{AID}/approve", data={"csrf": rig.csrf()}, headers=headers)
    assert r.status_code == 403 and rig.store.decisions == []


# ---------------------------------------------------------------- kill switch blocks approving
# Owner choice 2026-12-01: while the kill switch is on, Approve is disabled (page and server);
# Reject stays available.


def test_kill_switch_on_hides_approve_and_shows_why(rig: Rig) -> None:
    rig.store.kill_on = True
    rig.login()
    page = rig.client.get(f"/approvals/{AID}").text
    assert f"/approvals/{AID}/approve" not in page
    assert f"/approvals/{AID}/reject" in page
    assert "Kill switch is ON" in page


def test_kill_switch_on_refuses_approve_on_the_server(rig: Rig) -> None:
    rig.store.kill_on = True
    rig.login()
    r = rig.client.post(f"/approvals/{AID}/approve", data={"csrf": rig.csrf()})
    assert r.status_code == 409 and "kill switch is on" in r.text.lower()
    assert rig.store.decisions == [] and rig.approver.executed == []


def test_kill_switch_on_still_allows_reject(rig: Rig) -> None:
    rig.store.kill_on = True
    rig.login()
    rig.client.post(f"/approvals/{AID}/reject", data={"csrf": rig.csrf()})
    assert rig.store.decisions == [(AID, False, "asha")]


def test_kill_switch_on_refuses_execute_again(rig: Rig) -> None:
    rig.login()
    rig.approver.result = "unavailable"
    rig.client.post(f"/approvals/{AID}/approve", data={"csrf": rig.csrf()})
    rig.store.kill_on = True
    page = rig.client.get(f"/approvals/{AID}").text
    assert f"/approvals/{AID}/execute" not in page
    r = rig.client.post(f"/approvals/{AID}/execute", data={"csrf": rig.csrf()})
    assert r.status_code == 409 and rig.approver.executed == [AID]  # only the first try


def test_kill_switch_unknown_counts_as_on(rig: Rig) -> None:
    def broken() -> None:
        raise RuntimeError("db down")

    rig.store.kill_status = broken  # type: ignore[method-assign]
    rig.login()
    r = rig.client.post(f"/approvals/{AID}/approve", data={"csrf": rig.csrf()})
    assert r.status_code == 409 and rig.store.decisions == []


# ---------------------------------------------------------------- D-069: decisions are audited


def test_reject_is_sent_to_the_audit_chain(rig: Rig) -> None:
    rig.login()
    r = rig.client.post(f"/approvals/{AID}/reject", data={"csrf": rig.csrf()})
    assert rig.approver.recorded == [AID] and "Rejected. Nothing was executed" in r.text


def test_reject_that_could_not_be_audited_says_so(rig: Rig) -> None:
    rig.login()
    rig.approver.record_ok = False
    r = rig.client.post(f"/approvals/{AID}/reject", data={"csrf": rig.csrf()})
    assert "could not be written to the audit log" in r.text


def test_approval_that_could_not_be_audited_says_nothing_ran(rig: Rig) -> None:
    rig.login()
    rig.approver.result = "audit_unavailable"
    r = rig.client.post(f"/approvals/{AID}/approve", data={"csrf": rig.csrf()})
    assert "audit log" in r.text and "Nothing was executed" in r.text


def test_readiness_follows_the_approver_and_says_nothing_else(rig: Rig) -> None:
    r = rig.client.get("/readyz")
    assert r.status_code == 200 and r.text == "ok"
    rig.approver.healthy = lambda: False  # type: ignore[method-assign]
    r = rig.client.get("/readyz")
    assert r.status_code == 503 and r.text == "not ready"


# ------------------------------------------------ duplicate warning on the approval page


@pytest.mark.parametrize(
    ("reason", "words"),
    [
        ("duplicate_suspected", "Possible duplicate"),
        ("duplicate_not_checked", "could not be checked for duplicates"),
    ],
)
def test_approval_page_warns_before_the_approve_button(rig: Rig, reason: str, words: str) -> None:
    rig.login()
    rig.store.jobs_by_id[JOB_ID] = make_job(reasons=[reason])
    html = rig.client.get(f"/approvals/{AID}").text
    assert words in html and html.index(words) < html.index("Approve and execute")


def test_approval_page_has_no_duplicate_warning_without_the_reason(rig: Rig) -> None:
    rig.login()
    html = rig.client.get(f"/approvals/{AID}").text
    assert "Possible duplicate" not in html and "checked for duplicates" not in html


def test_approval_page_finds_the_job_behind_an_attempt_suffix(rig: Rig) -> None:
    """The gateway's job id is '<job uuid>:<attempt>' (gateway_job_id in the agent)."""
    rig.login()
    rig.store.approvals[AID] = make_approval(job_id=f"{JOB_ID}:2")
    html = rig.client.get(f"/approvals/{AID}").text
    assert "No job found" not in html and f"/jobs/{JOB_ID}" in html
