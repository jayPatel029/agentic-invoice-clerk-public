"""Policy file loading: strict schema; anything wrong means the gateway must not start."""

from pathlib import Path

import pytest

from services.gateway.policy import PolicyError, load_policy

ROOT = Path(__file__).resolve().parents[3]
REAL = ROOT / "policies" / "invoice-clerk.yaml"

VALID = """
version: 1
agent: invoice-clerk
default: deny
limits: {tool_calls_per_job: 15, tool_calls_per_minute: 30, llm_tokens_per_day: 150000}
tools:
  search_supplier: {effect: allow, max_results: 5, response_fields: [id, name, active]}
  make_payment: {effect: forbid}
"""


def write(tmp_path: Path, text: str) -> Path:
    p = tmp_path / "policy.yaml"
    p.write_text(text)
    return p


def test_real_policy_loads() -> None:
    loaded = load_policy(REAL)
    assert loaded.policy.agent == "invoice-clerk"
    assert loaded.policy.tools["make_payment"].effect == "forbid"
    assert len(loaded.sha256) == 64


def test_minimal_valid_policy_loads(tmp_path: Path) -> None:
    assert load_policy(write(tmp_path, VALID)).policy.limits.tool_calls_per_job == 15


def test_missing_file_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(PolicyError, match="cannot read"):
        load_policy(tmp_path / "nope.yaml")


@pytest.mark.parametrize(
    ("mutation", "why"),
    [
        (VALID.replace("default: deny", "default: allow"), "default must be deny"),
        (VALID.replace("version: 1", "version: 2"), "unknown version"),
        (VALID + "extra_key: 1\n", "unknown top-level key"),
        (
            VALID.replace("effect: allow, max_results", "effect: allow, typo_key: 1, max_results"),
            "unknown tool key",
        ),
        (VALID.replace("effect: forbid", "effect: maybe"), "unknown effect"),
        (
            VALID.replace("tool_calls_per_job: 15", "tool_calls_per_job: 0"),
            "limit must be positive",
        ),
        (VALID.replace("tool_calls_per_job: 15, ", ""), "missing limit"),
        (
            VALID + "  launch_rockets: {effect: allow}\n",
            "allow for a tool the code does not implement",
        ),
        (
            VALID.replace("[id, name, active]", "[id, name, bank_account]"),
            "response field not available",
        ),
        (VALID.replace("max_results: 5", "max_results: 500"), "max_results too large"),
        ("[]", "not a mapping"),
        ("", "empty file"),
        ("version: 1\nversion: 1\n", "duplicate key"),
        (VALID.replace("search_supplier:", "make_payment:"), "duplicate tool key"),
        ("{{{{", "not YAML"),
    ],
)
def test_invalid_policies_are_rejected(tmp_path: Path, mutation: str, why: str) -> None:
    with pytest.raises(PolicyError):
        load_policy(write(tmp_path, mutation))


CONSTRAINED = """
version: 1
agent: invoice-clerk
default: deny
limits: {tool_calls_per_job: 15, tool_calls_per_minute: 30, llm_tokens_per_day: 150000}
tools:
  create_draft_bill:
    effect: allow
    constraints: CONSTRAINTS
    on_constraint_fail: require_approval
"""


@pytest.mark.parametrize(
    "constraints",
    [
        "{nonexistent_field: {lte: 5}}",  # field not in the tool's arguments
        "{currency: {lte: 5}}",  # numeric bound on a text field
        "{total: {in: [1, 2]}}",  # set membership on a money field
        "{total: {}}",  # empty constraint
        "{total: {lte: 5, between: 3}}",  # unknown operator
    ],
)
def test_bad_constraints_are_rejected(tmp_path: Path, constraints: str) -> None:
    with pytest.raises(PolicyError):
        load_policy(write(tmp_path, CONSTRAINED.replace("CONSTRAINTS", constraints)))


def test_flag_reasons_must_be_safe_codes(tmp_path: Path) -> None:
    text = VALID + "  flag_for_review: {effect: allow, allowed_reasons: ['Bad Reason!']}\n"
    with pytest.raises(PolicyError):
        load_policy(write(tmp_path, text))


def test_hash_ignores_comments_and_layout(tmp_path: Path) -> None:
    a = load_policy(write(tmp_path, VALID)).sha256
    b = load_policy(write(tmp_path, "# comment\n" + VALID.replace("\n", "\n\n"))).sha256
    assert a == b


def test_hash_changes_when_content_changes(tmp_path: Path) -> None:
    a = load_policy(write(tmp_path, VALID)).sha256
    b = load_policy(write(tmp_path, VALID.replace("max_results: 5", "max_results: 4"))).sha256
    assert a != b
