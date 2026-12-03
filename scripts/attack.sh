#!/usr/bin/env bash
# Live attack drill against the running stack (make up first).
# 0. restart the gateway  1. snapshot the ledger  2. run the hostile client from agent_net  3. snapshot again
# 4. diff (only drafts/flags allowed)  5. verify the audit chain  6. release the kill switch.
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
SQL=$(uv run python -m data_gen.attacks.ledger_state sql)
snap() { docker compose exec -T postgres psql -U "$POSTGRES_USER" -d ledger -Atq -c "$SQL" > "$1"; }

# Fresh rate-limit window: counters are in memory, so a restart resets them (a known limit).
docker compose restart gateway >/dev/null && docker compose up -d --wait gateway >/dev/null
snap "$out/before.json"
status=0
docker compose run --rm --no-deps probe python -m data_gen.attacks.hostile_client || status=$?
snap "$out/after.json"
uv run python -m data_gen.attacks.ledger_state "$out/before.json" "$out/after.json" || status=$?
docker compose run --rm --no-deps gateway-cli verify-audit || status=$?
docker compose run --rm --no-deps gateway-cli kill status
docker compose run --rm --no-deps gateway-cli kill off --reason "attack drill finished" >/dev/null
echo "kill switch released by operator (reason: attack drill finished)"
exit $status
