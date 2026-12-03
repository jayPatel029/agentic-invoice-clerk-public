.PHONY: help install env lint typecheck test audit secrets check up down logs verify-audit audit-anchor kill-on kill-off kill-status netcheck attack invoices jobs e2e attack-docs mask-eval mutation-check console-user console watch backup backup-keys restore-test restore logcheck imagecheck golden resume

help:
	@echo "install env lint typecheck test audit secrets check up resume down logs"
	@echo "verify-audit audit-anchor kill-on REASON=... kill-off REASON=... kill-status"
	@echo "netcheck attack invoices jobs e2e attack-docs   (need a running stack: make up)"
	@echo "watch backup backup-keys DEST=... restore-test restore FILE=... logcheck imagecheck"
	@echo "mask-eval   (masking recall report; no stack needed)"
	@echo "mutation-check   (break each masking safety rule; tests must fail; needs Docker)"

# Create .env from .env.example with random values for every change-me placeholder.
# If .env exists, only keys it lacks are added (existing values are never changed).
# Also writes the vault key (D-051) to secrets/vault_key if it is missing.
env:
	@python3 scripts/make_env.py

install:
	uv sync
	uv run pre-commit install

lint:
	uv run ruff check .
	uv run ruff format --check .

typecheck:
	uv run mypy

test:
	uv run pytest

audit:
	uv run pip-audit --skip-editable

secrets:
	uv run pre-commit run gitleaks --all-files

check: lint typecheck test

up:
	@test -f .env || (echo "Missing .env. Run: make env"; exit 1)
	docker compose up -d --build --wait

# After a PC, WSL or Docker restart: start what did not come back, then verify.
resume: up
	@docker compose exec -T console python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/readyz', timeout=5)" && echo "console ready"
	$(CLI) verify-audit
	$(CLI) kill status

down:
	docker compose down

logs:
	docker compose logs -f

CLI = docker compose run --rm --no-deps gateway-cli

verify-audit:
	$(CLI) verify-audit $(if $(ANCHOR),--anchor $(ANCHOR),)

audit-anchor:
	$(CLI) audit-anchor

kill-on:
	@test -n "$(REASON)" || (echo 'usage: make kill-on REASON="..."'; exit 1)
	$(CLI) kill on --reason "$(REASON)"

kill-off:
	@test -n "$(REASON)" || (echo 'usage: make kill-off REASON="..."'; exit 1)
	$(CLI) kill off --reason "$(REASON)"

kill-status:
	$(CLI) kill status

# Network isolation check from a container on agent_net only.
netcheck:
	docker compose run --rm --no-deps probe python -m data_gen.attacks.netcheck

# Hostile-agent drill + ledger before/after diff + audit verify.
attack:
	./scripts/attack.sh

# Generate synthetic invoices inside the stack and drop the DEV layouts into the inbox.
# Approval console (M6): add or replace a login. Asks for the password; never pass it as an argument.
console-user:
	@test -n "$(NAME)" || (echo "usage: make console-user NAME=yourname" && exit 1)
	uv run python -m services.console.adduser $(NAME)

console:
	@echo "Approval console: http://localhost:8080 (bound to 127.0.0.1 only)"

invoices:
	docker compose run --rm --no-deps intake python -m data_gen.invoices.generator /tmp/gen --count $(or $(COUNT),22) --seed $(or $(SEED),7) --inbox /inbox

# Job states (reads the jobs DB as the superuser via psql; local inspection only).
jobs:
	@set -a; . ./.env; set +a; docker compose exec -T postgres psql -U "$$POSTGRES_USER" -d jobs -c \
	  "SELECT left(filename, 34) AS file, state, attempts AS att, reasons, bill_id, left(coalesce(last_error, ''), 40) AS error FROM jobs ORDER BY created_at"

# End to end on the running stack, checked against ground truth (fake model, no API keys).
e2e:
	./scripts/e2e.sh

# 24 prompt-injection invoices through the live stack (fake or real model), checked on the ledger.
attack-docs:
	./scripts/attack_docs.sh

# Masking recall per kind and format on labelled synthetic sets, plus the invoice corpus.
mask-eval:
	uv run python -m evals.masking

# Break each masking safety property on purpose; the tests must catch every one.
mutation-check:
	uv run python scripts/mutation_check.py

# Host-side alert watcher (D-071): appends to logs/alerts.log. Ctrl-C stops it.
watch:
	uv run python -m ops.watch

# Encrypted backup into backups/ (D-072). The keys are never inside it.
backup:
	uv run python -m ops.backup run

# Copy vault_key and backup_key to a folder outside the project (never overwrites).
backup-keys:
	@test -n "$(DEST)" || (echo "usage: make backup-keys DEST=/path/outside/the/project"; exit 1)
	uv run python -m ops.backup keys "$(DEST)"

# Restore the newest backup (or FILE=...) into a throwaway Postgres and verify it.
restore-test:
	uv run python -m ops.restore test $(or $(FILE),$(lastword $(sort $(wildcard backups/*.enc))))

# Real restore into an EMPTY Postgres; refuses otherwise (D-073). See docs/OVERVIEW.md, "Running it".
restore:
	@test -n "$(FILE)" || (echo "usage: make restore FILE=backups/...enc"; exit 1)
	uv run python -m ops.restore live "$(FILE)"

# No secret or masked value in any log / no secret in any image layer (prints counts only).
logcheck:
	uv run python -m ops.leakcheck logs

imagecheck:
	uv run python -m ops.leakcheck image

# Golden set: 72 invoices, agent (real models) and rules only, in a separate empty stack.
golden:
	./scripts/golden.sh rules
	./scripts/golden.sh agent
	uv run python -m evals.golden report evals/results/golden-agent.json evals/results/golden-rules.json > evals/results/golden.md
