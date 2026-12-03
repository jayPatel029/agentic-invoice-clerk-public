"""One-shot database setup for the whole stack (ledger, gateway, jobs, vault). Used by `db-init`."""

from services.gateway import init as gateway_init
from services.jobs import init as jobs_init
from services.ledger import init as ledger_init
from services.masker import init as vault_init
from shared.logs import setup_logging

if __name__ == "__main__":
    setup_logging("db-init")
    ledger_init.main()
    gateway_init.main()
    jobs_init.main()
    vault_init.main()
