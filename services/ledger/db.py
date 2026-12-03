"""Database access with a Postgres role per session.

The service logs in as `ledger_app`, which can only read `api_clients`.
Business work runs in a session whose every transaction starts with
`SET LOCAL ROLE <role>`, so Postgres grants decide what is allowed.
SET LOCAL ends with the transaction, so a pooled connection never keeps a role.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import URL, Connection, create_engine, event
from sqlalchemy.orm import Session, SessionTransaction, sessionmaker

from services.ledger.auth import Role

_ROLE_SQL = {r: f"SET LOCAL ROLE {r.value}" for r in Role}


class Database:
    def __init__(self, url: str | URL) -> None:
        self.engine = create_engine(url, pool_pre_ping=True)
        self._factory = sessionmaker(self.engine, expire_on_commit=False)
        event.listen(self._factory, "after_begin", _set_role)

    @contextmanager
    def session(self, role: Role | None) -> Iterator[Session]:
        """Session as `role`. Commits on success, rolls back on error.

        role=None runs as the login role (only api_clients is readable).
        """
        with self._factory(info={"db_role": role}) as s:
            try:
                yield s
                s.commit()
            except BaseException:
                s.rollback()
                raise

    def dispose(self) -> None:
        self.engine.dispose()


def _set_role(session: Session, _tx: SessionTransaction, conn: Connection, *_: Any) -> None:
    role = session.info.get("db_role")
    if role is None:
        return
    # Only fixed strings from the Role enum reach SQL: no user input.
    conn.exec_driver_sql(_ROLE_SQL[Role(role)])
