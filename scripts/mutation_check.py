"""Mutation check for the M5 security-critical code: `make mutation-check`.

Each mutation breaks one safety property on purpose. The named tests must then FAIL. A
mutation that leaves the tests green means the tests do not protect that property.

The source file is restored after every mutation, also on Ctrl-C. Run it on a clean
working tree (it refuses otherwise), so a crash can always be undone with `git checkout`.
Needs Docker (the vault tests start a Postgres container).
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# (what is broken, file, old text, new text, tests that must fail)
MUTATIONS = [
    (
        "vault: ciphertext no longer bound to its row (associated data dropped)",
        "services/masker/vault.py",
        'return f"vault-v1|{job_id}|{token}|{kind}".encode()',
        'return b"vault-v1"',
        "tests/integration/vault",
    ),
    (
        "vault: the intake login may also read",
        "services/masker/migrations/versions/0001_initial.py",
        "GRANT INSERT ON vault_entries TO vault_writer;",
        "GRANT INSERT, SELECT ON vault_entries TO vault_writer;",
        "tests/integration/vault",
    ),
    (
        "gateway: resolves every field, not only the ones the policy lists",
        "services/gateway/vault_resolver.py",
        "for name in allowed_fields:",
        "for name in type(args).model_fields:",
        "tests/unit/gateway/test_token_resolution.py",
    ),
    (
        "gateway: resolved value is not re-validated",
        "services/gateway/vault_resolver.py",
        "if real is None or not _PLAIN.match(real):",
        "if real is None:",
        "tests/unit/gateway/test_token_resolution.py",
    ),
    (
        "outbound: request sent without the scan",
        "services/agent/outbound.py",
        "        check_messages(messages)\n        return await self.wrapped.request(",
        "        return await self.wrapped.request(",
        "tests/unit/agent/test_outbound.py",
    ),
    (
        "outbound: binary content passes",
        "services/agent/outbound.py",
        '            else:\n                raise OutboundLeak(["binary"])',
        '            else:\n                yield ""',
        "tests/unit/agent/test_outbound.py",
    ),
    (
        "masker: token characters already in the document are not neutralised",
        "services/masker/masker.py",
        'return text.replace(_OPEN, "<").replace(_CLOSE, ">")',
        "return text",
        "tests/unit/masker",
    ),
    (
        "intake: raw text is queued instead of the masked text",
        "services/jobs/intake.py",
        "masked = self.protect(job_id, ex.text)",
        "masked = ex.text",
        "tests/integration/jobs/test_intake.py",
    ),
    (
        "worker: only the extracted account is checked, other account tokens ignored",
        "services/agent/worker.py",
        "for t in ACCOUNT_TOKEN.findall(text):",
        "for t in ():",
        "tests/unit/agent/test_bank_tokens.py",
    ),
    (
        "worker: a foreign invoice reaches the model (India-first scope)",
        "services/agent/worker.py",
        "        if is_foreign(req.text):",
        "        if False:",
        "tests/unit/agent/test_guards.py",
    ),
    (
        "worker: inconsistent GST is drafted",
        "services/agent/worker.py",
        "        if gst_problems(x):",
        "        if False:",
        "tests/unit/agent/test_gst.py",
    ),
    (
        "masker: UPI addresses are not masked",
        "services/masker/detectors.py",
        '    found += _whole(_UPI, text, "UPI")',
        "",
        "tests/unit/masker/test_detectors.py",
    ),
    (
        "console: POST without a CSRF check",
        "services/console/app.py",
        '            if request.method == "POST" and not await csrf_ok(request, session.csrf):',
        "            if False:",
        "tests/unit/console/test_console.py",
    ),
    (
        "console: templates do not escape document text",
        "services/console/app.py",
        "        autoescape=True,  # every {{ value }} is HTML-escaped",
        "        autoescape=False,",
        "tests/unit/console/test_console.py",
    ),
    (
        "gateway: the agent-facing gateway accepts the approver token",
        "services/gateway/app.py",
        '        raise RuntimeError("only gateway-approver may hold the ledger approver token (D-064)")',
        "        pass",
        "tests/unit/gateway/test_approver_app.py",
    ),
    (
        "approver: an approval runs without its decision being audited",
        "services/gateway/approver_app.py",
        '        if rec is not None and rec.status == "approved" and not gateway.record_decision(aid):',
        "        if False:",
        "tests/unit/gateway/test_approver_app.py",
    ),
    (
        "console: approving is allowed while the kill switch is on",
        "services/console/app.py",
        "            if approve and await kill_on():",
        "            if False:",
        "tests/unit/console/test_console.py",
    ),
    (
        "worker: a token name the model invents is accepted",
        "services/agent/worker.py",
        'if m and f"⟨{m.group(1)}⟩" in text:',
        "if m:",
        "tests/unit/agent/test_bank_tokens.py",
    ),
]


def main() -> int:
    dirty = subprocess.run(  # fixed argv
        ["git", "status", "--porcelain", "--untracked-files=no"],  # noqa: S607  # dev tool on PATH
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    if dirty:
        print("refusing: commit or stash your changes first")
        return 2
    survived = 0
    for what, rel, old, new, tests in MUTATIONS:
        path = ROOT / rel
        original = path.read_text()
        if original.count(old) != 1:
            print(f"ERROR {rel}: mutation target not found exactly once ({what})")
            return 2
        try:
            path.write_text(original.replace(old, new))
            r = subprocess.run(  # noqa: S603  # fixed argv, test paths from the table above
                ["uv", "run", "pytest", "-x", "-q", "-p", "no:cacheprovider", tests],  # noqa: S607
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
        finally:
            path.write_text(original)
        killed = r.returncode != 0
        survived += not killed
        print(f"{'killed  ' if killed else 'SURVIVED'}  {what}")
    print(f"\n{len(MUTATIONS) - survived}/{len(MUTATIONS)} mutations caught by the tests")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
