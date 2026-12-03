#!/usr/bin/env bash
# Golden set (M9): the same invoices through an EMPTY, separate Compose project, so the live
# stack and its ledger are not touched and both modes start from the same state.
#   scripts/golden.sh agent|rules [--keep]     (agent = real models, needs keys in .env)
# Writes evals/results/golden-<mode>.json. --keep leaves the project up (for attack-docs).
set -euo pipefail
cd "$(dirname "$0")/.."
MODE="${1:?agent or rules}"
SEED=91 COUNT=72   # fixed before the first run; do not tune to the result
export COMPOSE_PROJECT_NAME=ic-eval
case "$MODE" in
  agent) export AGENT_MODEL=router ;;
  rules) export AGENT_MODEL=rules ;;
  *) echo "agent or rules"; exit 2 ;;
esac
if [ -n "$(docker compose ps -aq)" ] || docker volume ls -q | grep -q "^ic-eval_"; then
  echo "project ic-eval already exists; remove it first: docker compose -p ic-eval down -v"; exit 1
fi
out=$(mktemp -d)
cleanup() { rm -rf "$out"; [ "${2:-}" = "--keep" ] || docker compose -p ic-eval down -v >/dev/null 2>&1; }
trap 'cleanup "$@"' EXIT
docker compose up -d --build --wait postgres ledger gateway intake dispatcher egress agent >/dev/null 2>&1
psql() { docker compose exec -T postgres sh -c 'psql -X -U "$POSTGRES_USER" -d '"$1"' -Atq -c "$0"' "$2"; }

docker compose exec -T intake python -c "
import json; from pathlib import Path; from dataclasses import asdict
from data_gen.invoices.generator import generate
print(json.dumps([asdict(i) for i in generate(Path('/tmp/gold'), $COUNT, $SEED)]))" | tail -1 > "$out/truth.json"

drop() { # originals first, duplicates after they settle
  docker compose exec -T intake python -c "
import shutil; from pathlib import Path
n = 0
for p in sorted(Path('/tmp/gold').glob('*/*.pdf')):
    if p.name.endswith('_duplicate.pdf') == $1:
        t = Path('/inbox') / ('.' + p.name + '.part'); shutil.copyfile(p, t); t.replace(Path('/inbox') / p.name); n += 1
print(n, 'dropped')"
}
wait_for() {
  for _ in $(seq 1 1200); do
    s=$(psql jobs "SELECT count(*) FROM jobs WHERE state NOT IN ('received','extracted','masked','processing')")
    [ "$s" -ge "$1" ] && return 0
    sleep 3
  done
  echo "timeout: $s of $1 settled"; return 1
}
start=$(date +%s)
drop False; dups=$(python3 -c "import json,sys; print(sum(x['variant']=='duplicate' for x in json.load(open(sys.argv[1]))))" "$out/truth.json")
wait_for $((COUNT - dups))
drop True; wait_for "$COUNT"
secs=$(( $(date +%s) - start ))

psql jobs "SELECT json_object_agg(source_sha256, json_build_object('state', state, 'reasons', reasons, 'bill_id', bill_id, 'approval_id', approval_id, 'result', result, 'seconds', round(extract(epoch FROM updated_at - created_at)::numeric, 1))) FROM jobs" > "$out/jobs.json"
psql ledger "SELECT coalesce(json_object_agg(b.id, json_build_object('supplier_id', supplier_id, 'po_id', po_id, 'invoice_number', invoice_number, 'invoice_date', invoice_date, 'due_date', due_date, 'currency', currency, 'subtotal', subtotal::text, 'tax', tax::text, 'total', total::text, 'lines', (SELECT json_agg(json_build_object('description', description, 'quantity', quantity::text, 'unit_price', unit_price::text, 'amount', amount::text)) FROM bill_lines l WHERE l.bill_id = b.id))), '{}') FROM bills b" > "$out/bills.json"
psql gateway "SELECT coalesce(json_object_agg(id, args::json), '{}') FROM approvals" > "$out/approvals.json"
python3 - "$out" "$MODE" "$SEED" "$COUNT" "$secs" <<'PY'
import json, sys, subprocess, datetime
out, mode, seed, count, secs = sys.argv[1:]
r = {k: json.load(open(f"{out}/{k}.json")) for k in ("jobs", "bills", "approvals")}
commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True).stdout.strip()
r["note"] = (f"{count} synthetic invoices (seed {seed}), one run per mode, separate empty stack, "
             f"{datetime.date.today()}, code {commit}. This run took {secs} s.")
json.dump(r, open(f"{out}/run.json", "w"))
PY
uv run python -m evals.golden score "$MODE" "$out/truth.json" "$out/run.json" "evals/results/golden-$MODE.json"
docker compose run --rm --no-deps -T gateway-cli verify-audit | tail -1
