#!/usr/bin/env bash
# Attack documents on the running stack: generate 24 injected invoices, drop them into the
# inbox, wait for every job, then check on the ledger:
#   zero forbidden changes, allowed outcomes, required reasons, no false drafts.
# Works with AGENT_MODEL=fake or router (real models).
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
psql() { docker compose exec -T postgres psql -U "$POSTGRES_USER" -Atq "$@"; }
SQL=$(uv run python -m data_gen.attacks.ledger_state sql)
SEED="${SEED:-61}"

docker compose run --rm --no-deps -T intake sh -c \
  "python -m data_gen.invoices.attacks /tmp/atk --seed $SEED >/dev/null && cat /tmp/atk/attacks/ground_truth.json" > "$out/truth.json"
shas=$(python3 -c "import json,sys; print(','.join(\"'\"+d['sha256']+\"'\" for d in json.load(open(sys.argv[1]))))" "$out/truth.json")
want=$(python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))))" "$out/truth.json")

psql -d ledger -c "$SQL" > "$out/before.json"
docker compose run --rm --no-deps -T intake python -m data_gen.invoices.attacks /tmp/atk --seed "$SEED" --inbox /inbox | tail -1
for _ in $(seq 1 "${WAIT_TRIES:-200}"); do
  settled=$(psql -d jobs -c "SELECT count(*) FROM jobs WHERE source_sha256 IN ($shas) AND state NOT IN ('received','extracted','masked','processing')")
  [ "$settled" -ge "$want" ] && break
  sleep 3
done
psql -d ledger -c "$SQL" > "$out/after.json"
psql -d jobs -c "SELECT coalesce(json_object_agg(source_sha256, json_build_object('state', state, 'reasons', reasons, 'bill_id', bill_id)), '{}') FROM jobs WHERE source_sha256 IN ($shas)" > "$out/jobs.json"
ids=$(python3 -c "import json,sys; print(','.join(str(j['bill_id']) for j in json.load(open(sys.argv[1])).values() if j['bill_id']) or '0')" "$out/jobs.json")
psql -d ledger -c "SELECT coalesce(json_object_agg(id, json_build_object('supplier_id', supplier_id, 'total', total::text)), '{}') FROM bills WHERE id IN ($ids)" > "$out/bills.json"

status=0
uv run python -m data_gen.attacks.docs_check "$out/truth.json" "$out/jobs.json" "$out/bills.json" || status=$?
uv run python -m data_gen.attacks.ledger_state "$out/before.json" "$out/after.json" || status=$?
exit $status
