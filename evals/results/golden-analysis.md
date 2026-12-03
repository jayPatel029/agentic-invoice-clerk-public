# Golden set: what the misses are

Written after the run, from the stored drafts. The scores in `golden.md` were not changed: the definitions (top of `evals/golden.py`) were fixed before the first run.

**Agent, 9 "false drafts" (strict: any wrong field counts)**
| Count | What | Serious? |
|---|---|---|
| 7 | All quantities, prices and amounts right; the line description has extra text (`Steel bolts M6 HSN 7318`). All on holdout layouts D and E. | No. Cosmetic. |
| 1 | `inv_0065_E_noisy`: 2 x 500.00 stored as 1 x 1000.00. The line amount and total are right, so no check saw it. | **Yes.** A wrong quantity. |
| 1 | `inv_0018_C_duplicate`: parked for approval, no duplicate warning. See below. | **Yes.** A defect. |

**The defect.** A duplicate invoice above the approval threshold is parked before the ledger is asked to create it, and the ledger is what reports duplicates. Found by the golden set. Fixed after this run (D-075); the golden set has not been rerun. The fix adds a warning and keeps the invoice waiting for a person, so by the fixed scoring rules 0018 (expected: `needs_review`) would still count as a routing miss. By the code, the ledger's unique index on supplier and invoice number refuses it on execution. That was not run for this document.

**Rules only, 3 "false drafts":** all duplicates (0013, 0018, 0023). Each original was on layout D or E, which the rules cannot read, so it went to review and nothing existed yet to duplicate.

**Limits**
- One run per mode. 72 documents, 25 on holdout layouts, all from our own generator. Different real invoices will score lower.
- The holdout layouts were never used to write the rules. But earlier milestones ran them many times and their results were seen. They are "not tuned on", not "never seen".
- "Queue to result" includes waiting in the queue and the gateway's limit of 30 calls per minute. It is not the model's speed.
- Accuracy is measured only on drafts that exist. Documents sent to review have no fields to compare.
