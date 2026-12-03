"""Kill switch in the gateway database. The gateway can engage it; only an operator can release it."""

import pytest
from sqlalchemy import Engine
from sqlalchemy.exc import DBAPIError

from services.gateway import cli
from services.gateway.store_pg import PgKillSwitch
from tests.integration.gateway.conftest import GwUrls

pytestmark = pytest.mark.integration


def test_default_is_off(gw_app: Engine) -> None:
    assert PgKillSwitch(gw_app).is_on() is False


def test_gateway_can_engage(gw_app: Engine) -> None:
    ks = PgKillSwitch(gw_app)
    ks.engage("auto: test")
    assert ks.is_on() is True


def test_gateway_cannot_release(gw_app: Engine) -> None:
    ks = PgKillSwitch(gw_app)
    ks.engage("auto: test")
    with pytest.raises(DBAPIError, match="only an operator"):
        ks.release("agent tries to undo")
    assert ks.is_on() is True


def test_operator_can_release(gw_app: Engine, gw_operator: Engine) -> None:
    PgKillSwitch(gw_app).engage("auto: test")
    PgKillSwitch(gw_operator).release("checked, false alarm")
    assert PgKillSwitch(gw_app).is_on() is False


def test_cli_on_off_status(
    gw_urls: GwUrls, gw_app: Engine, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["kill", "on", "--reason", "drill"], operator_url=gw_urls.operator) == 0
    assert PgKillSwitch(gw_app).is_on()
    assert cli.main(["kill", "status"], operator_url=gw_urls.operator) == 0
    assert "ON" in capsys.readouterr().out
    assert cli.main(["kill", "off", "--reason", "drill over"], operator_url=gw_urls.operator) == 0
    assert not PgKillSwitch(gw_app).is_on()


def test_cli_off_needs_a_reason(gw_urls: GwUrls) -> None:
    with pytest.raises(SystemExit):
        cli.main(["kill", "off"], operator_url=gw_urls.operator)
