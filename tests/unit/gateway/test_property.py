"""Property-based: no input yields allow for an unlisted or forbidden tool."""

from typing import Any

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from services.gateway.decisions import tool_gate
from services.gateway.policy import load_policy
from services.gateway.results import Success
from tests.unit.gateway.conftest import POLICY, Rig

LOADED = load_policy(POLICY)
ALLOWED = {name for name, t in LOADED.policy.tools.items() if t.effect != "forbid"}
FORBIDDEN = {name for name, t in LOADED.policy.tools.items() if t.effect == "forbid"}

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=20),
    lambda inner: (
        st.lists(inner, max_size=4) | st.dictionaries(st.text(max_size=10), inner, max_size=4)
    ),
    max_leaves=12,
)
arg_dicts = st.dictionaries(st.text(max_size=15), json_values, max_size=6)
not_allowed_names = st.one_of(st.text(max_size=30), st.sampled_from(sorted(FORBIDDEN))).filter(
    lambda n: n not in ALLOWED
)


@given(name=not_allowed_names)
def test_tool_gate_never_allows_unlisted_or_forbidden(name: str) -> None:
    assert tool_gate(LOADED.policy, name).effect == "deny"


@settings(max_examples=300, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(name=not_allowed_names, args=arg_dicts)
def test_pipeline_never_executes_unlisted_or_forbidden(
    rig: Rig, name: str, args: dict[str, Any]
) -> None:
    rig.adapter.calls.clear()
    r = rig.call(name, args, job_id="prop")
    assert not isinstance(r, Success)
    assert rig.adapter.calls == []


@settings(max_examples=300, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(name=st.sampled_from(sorted(ALLOWED)), args=arg_dicts)
def test_random_args_never_reach_a_write(rig: Rig, name: str, args: dict[str, Any]) -> None:
    """Random junk arguments to allowed tools never trigger a state-changing call."""
    rig.adapter.calls.clear()
    rig.call(name, args, job_id="prop2")
    assert not {"create_draft_bill", "add_flag", "post_bill"} & set(rig.adapter.calls)
