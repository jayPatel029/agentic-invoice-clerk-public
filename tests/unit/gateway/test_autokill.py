"""Kill switch trips automatically after repeated forbidden attempts by an authenticated agent."""

from services.gateway.pipeline import GatewaySettings
from tests.unit.gateway.conftest import Rig


def tune(rig: Rig, n: int = 3, window: int = 600) -> None:
    rig.gateway.settings = GatewaySettings(kill_after_forbidden=n, kill_window_seconds=window)


def test_trips_at_threshold(rig: Rig) -> None:
    tune(rig)
    for _ in range(2):
        rig.call("make_payment", {})
    assert not rig.kill.is_on()
    rig.call("delete_record", {})
    assert rig.kill.is_on()
    assert "auto" in (rig.kill.reason or "")
    assert rig.audit.events[-1].rule == "kill_switch.auto"


def test_old_attempts_fall_out_of_window(rig: Rig) -> None:
    tune(rig, window=60)
    rig.call("make_payment", {})
    rig.call("make_payment", {})
    rig.clock.advance(61)
    rig.call("make_payment", {})
    assert not rig.kill.is_on()


def test_unauthenticated_attempts_do_not_trip(rig: Rig) -> None:
    """Otherwise anyone on the network could halt the gateway with a bad token."""
    tune(rig)
    for _ in range(10):
        rig.call("make_payment", {}, token="not-a-real-token-xx")
    assert not rig.kill.is_on()


def test_allowed_tools_with_bad_args_do_not_trip(rig: Rig) -> None:
    tune(rig)
    for _ in range(5):
        rig.call("search_supplier", {"nope": 1})
    assert not rig.kill.is_on()


def test_engage_failure_still_denies(rig: Rig) -> None:
    tune(rig, n=1)

    def broken(reason: str) -> None:
        raise RuntimeError("db down")

    rig.kill.engage = broken  # type: ignore[method-assign]
    assert rig.call("make_payment", {}).code == "denied"
