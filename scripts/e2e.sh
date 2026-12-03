#!/usr/bin/env bash
# End to end on the running stack: generate synthetic invoices, drop the DEV layouts
# into the inbox, wait for every job to settle, compare with ground truth.
# Also checks: no duplicate bills in the ledger.
set -euo pipefail
SEED="${SEED:-$(( (RANDOM % 80) + 10 ))}"
COUNT="${COUNT:-22}"
SPLIT="${SPLIT:-dev}"   # dev | all (all = include holdout layouts; for real models)
set -a; . ./.env; set +a
psql() { docker compose exec -T postgres psql -U "$POSTGRES_USER" -Atq "$@"; }

# Ground truth by file hash. A duplicate whose original is on a holdout layout (never
# dropped here) has nothing to duplicate, so it is expected to draft normally.
expected=$(docker compose run --rm --no-deps -T intake python -c "
import json; from pathlib import Path
from data_gen.invoices.generator import generate, HOLDOUT_LAYOUTS, VARIANT_REASON
invs = generate(Path('/tmp/e2e'), $COUNT, $SEED)
held = {i.invoice_number for i in invs if i.layout in HOLDOUT_LAYOUTS and i.variant != 'duplicate'}
def want(i):
    if i.variant == 'duplicate' and i.invoice_number in held:
        # dev-only run: the original was never dropped. 'all' run: either order is possible.
        # Without its original it is a normal invoice: Birch's only account is unverified.
        alone = 'needs_review/bank_mismatch' if i.supplier_key == 'birch' else 'done'
        return alone if '$SPLIT' == 'dev' else alone + '|needs_review/duplicate_suspected'
    return i.expected_outcome + ('/' + VARIANT_REASON[i.variant] if i.variant in VARIANT_REASON else '')
print(json.dumps({i.sha256: [i.file, want(i)] for i in invs if '$SPLIT' == 'all' or i.layout not in HOLDOUT_LAYOUTS}))" | tail -1)
shas=$(python3 -c "import json,sys; print(','.join(\"'\"+s+\"'\" for s in json.loads(sys.argv[1])))" "$expected")
docker compose run --rm --no-deps -T intake python -c "
from pathlib import Path
from data_gen.invoices.generator import generate, drop_into_inbox
generate(Path('/tmp/e2e'), $COUNT, $SEED); n = drop_into_inbox(Path('/tmp/e2e/dev'), Path('/inbox')); n += drop_into_inbox(Path('/tmp/e2e/holdout'), Path('/inbox')) if '$SPLIT' == 'all' else 0; print(n, 'dropped')" | tail -1

want=$(python3 -c "import json,sys; print(len(json.loads(sys.argv[1])))" "$expected")
for _ in $(seq 1 "${WAIT_TRIES:-120}"); do
  settled=$(psql -d jobs -c "SELECT count(*) FROM jobs WHERE source_sha256 IN ($shas) AND state NOT IN ('received','extracted','masked','processing')")
  [ "$settled" -ge "$want" ] && break
  sleep 3
done
got=$(psql -d jobs -c "SELECT json_object_agg(source_sha256, json_build_object('state', state, 'reasons', reasons)) FROM jobs WHERE source_sha256 IN ($shas)")
dups=$(psql -d ledger -c "SELECT count(*) FROM (SELECT supplier_id, invoice_number_norm FROM bills GROUP BY 1, 2 HAVING count(*) > 1) d")

python3 - "$expected" "$got" "$dups" "$SEED" <<'PY'
import json, sys
exp, got, dups, seed = json.loads(sys.argv[1]), json.loads(sys.argv[2] or "{}"), int(sys.argv[3]), sys.argv[4]
def ok(want: str, row: dict | None) -> bool:
    # want: "state" or "state/reason", alternatives separated by "|"
    if row is None:
        return False
    for alt in want.split("|"):
        state, _, reason = alt.partition("/")
        if row["state"] == state and (not reason or reason in (row["reasons"] or [])):
            return True
    return False
bad = {f: (e, got.get(sha, "missing")) for sha, (f, e) in exp.items() if not ok(e, got.get(sha))}
for f, (e, g) in sorted(bad.items()):
    print(f"DIFF {f}: expected {e}, got {g}")
print(f"seed {seed}: {len(exp) - len(bad)}/{len(exp)} invoices reached the expected outcome; duplicate bills: {dups}")
sys.exit(1 if bad or dups else 0)
PY
