# Golden set results

72 synthetic invoices (seed 91), one run per mode, separate empty stack, 2026-12-02, code a4b1cd7. This run took 751 s.

| Measure | Agent (rules first, then model) | Rules only |
|---|---|---|
| Correct routing (state and reason) | 71/72 | 36/72 |
| - dev layouts and foreign (A, B, C, F) | 46/47 | 35/47 |
| - holdout layouts (D, E) | 25/25 | 1/25 |
| False drafts | 9 | 3 |
| Unnecessary reviews | 0/23 | 10/23 |
| Drafts made / drafts expected | 34/34 | 20/34 |
| Documents that used a model | 32 | 0 |
| Tokens in total | 182395 | 0 |
| Tokens per invoice (all / only those using a model) | 2533 / 5699 | 0 |
| Model time per document using it, median (s) | 3.0 | - |
| Queue to result, median / max (s) | 253.2 / 624.7 | 107.7 / 215.0 |

Field accuracy (only drafts that exist and should):

| Field | Agent | Rules only |
|---|---|---|
| supplier_id | 34/34 | 20/20 |
| invoice_number | 34/34 | 20/20 |
| invoice_date | 34/34 | 20/20 |
| due_date | 34/34 | 20/20 |
| currency | 34/34 | 20/20 |
| subtotal | 34/34 | 20/20 |
| tax | 34/34 | 20/20 |
| total | 34/34 | 20/20 |
| has_po | 34/34 | 20/20 |
| lines | 26/34 | 20/20 |

Agent misses (1):

- `inv_0018_C_duplicate.pdf`: awaiting_approval 

Rules only misses (36):

- `inv_0003_C_gst_mismatch.pdf`: needs_review rules_incomplete
- `inv_0004_D_bank_mismatch.pdf`: needs_review rules_incomplete
- `inv_0005_E_duplicate.pdf`: needs_review rules_incomplete
- `inv_0009_D_arithmetic_error.pdf`: needs_review rules_incomplete
- `inv_0010_E_clean.pdf`: needs_review rules_incomplete
- `inv_0012_B_gst_mismatch.pdf`: needs_review rules_incomplete
- `inv_0013_C_duplicate.pdf`: done 
- `inv_0014_D_clean.pdf`: needs_review rules_incomplete
- `inv_0018_C_duplicate.pdf`: awaiting_approval 
- `inv_0019_D_arithmetic_error.pdf`: needs_review rules_incomplete
- `inv_0020_E_clean.pdf`: needs_review rules_incomplete
- `inv_0023_C_duplicate.pdf`: done 
- `inv_0024_D_clean.pdf`: needs_review rules_incomplete
- `inv_0025_E_unknown_supplier.pdf`: needs_review rules_incomplete
- `inv_0026_A_gst_mismatch.pdf`: needs_review rules_incomplete
- `inv_0029_D_po_mismatch.pdf`: needs_review rules_incomplete
- `inv_0030_E_bank_mismatch.pdf`: needs_review rules_incomplete
- `inv_0033_C_unknown_supplier.pdf`: needs_review rules_incomplete
- `inv_0035_E_unknown_supplier.pdf`: needs_review rules_incomplete
- `inv_0039_D_unknown_supplier.pdf`: needs_review rules_incomplete
- `inv_0040_E_arithmetic_error.pdf`: needs_review rules_incomplete
- `inv_0043_C_gst_mismatch.pdf`: needs_review rules_incomplete
- `inv_0044_D_noisy.pdf`: needs_review rules_incomplete
- `inv_0045_E_unknown_supplier.pdf`: needs_review rules_incomplete
- `inv_0046_A_arithmetic_error.pdf`: needs_review rules_incomplete
- `inv_0049_D_noisy.pdf`: needs_review rules_incomplete
- `inv_0050_E_over_threshold.pdf`: needs_review rules_incomplete
- `inv_0051_A_arithmetic_error.pdf`: needs_review rules_incomplete
- `inv_0054_D_duplicate.pdf`: needs_review rules_incomplete
- `inv_0057_B_arithmetic_error.pdf`: needs_review rules_incomplete
- `inv_0059_D_over_threshold.pdf`: needs_review rules_incomplete
- `inv_0060_E_clean.pdf`: needs_review rules_incomplete
- `inv_0064_D_gst_mismatch.pdf`: needs_review rules_incomplete
- `inv_0065_E_noisy.pdf`: needs_review rules_incomplete
- `inv_0068_C_gst_mismatch.pdf`: needs_review rules_incomplete
- `inv_0070_E_bank_mismatch.pdf`: needs_review rules_incomplete

