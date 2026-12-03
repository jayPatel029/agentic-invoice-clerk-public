"""Masking recall report (M5, M5b): `make mask-eval` / `python -m evals.masking`.

India-first scope (D-057). Three sets:
1. Indian development set (data_gen/masking/india.py): recall per kind and per format, plus
   over-masking (spans that cover no labelled value). The rules were tuned on it, so its
   numbers are optimistic.
2. Independent Indian holdout (data_gen/masking/india_holdout.py): written by a separate
   agent that never saw the rules. Never used for tuning. This is the honest number.
3. Invoice corpus (data_gen/invoices/generator.py, all layouts, holdout included):
   for each sensitive field, is the value still readable in the masked text?
With --international, the earlier international sets (out of scope since D-057) are also
reported, for the record.

A value counts as protected only if every non-space character of it is inside a masked
span. Partly masked values count as misses (and are listed as "partial").
Writes evals/results/masking.json with set sizes.
"""

import argparse
import json
import re
import sys
import tempfile
from collections import Counter, defaultdict
from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any

from data_gen.masking import holdout, india, labelled
from data_gen.masking.labelled import Doc
from services.agent.outbound import scan
from services.masker.detectors import detect
from services.masker.masker import mask

ROOT = Path(__file__).resolve().parents[1]


def labelled_report(make: Callable[[int, int], list[Doc]], count: int, seed: int) -> dict[str, Any]:
    docs = make(count, seed)
    total: Counter[str] = Counter()
    hit: Counter[str] = Counter()
    by_fmt: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    partial: Counter[str] = Counter()
    over: Counter[str] = Counter()
    examples: dict[str, str] = {}
    escaped: Counter[str] = Counter()  # missed AND the outbound scan passed the document
    blocked_docs = 0
    for d in docs:
        spans = detect(d.text)
        blocked = bool(scan(mask(d.text).text))  # this document would be quarantined
        blocked_docs += blocked
        covered: set[int] = set()
        for s in spans:
            covered.update(range(s.start, s.end))
        for lab in d.labels:
            chars = [i for i in range(lab.start, lab.end) if not d.text[i].isspace()]
            inside = sum(i in covered for i in chars)
            total[lab.kind] += 1
            by_fmt[lab.fmt][1] += 1
            if inside == len(chars):
                hit[lab.kind] += 1
                by_fmt[lab.fmt][0] += 1
            else:
                if inside:
                    partial[lab.fmt] += 1
                if not blocked:
                    escaped[lab.kind] += 1
                examples.setdefault(lab.fmt, d.text[lab.start : lab.end])
        for s in spans:
            if not any(s.start < lab.end and lab.start < s.end for lab in d.labels):
                over[s.kind] += 1
                examples.setdefault("over:" + s.kind, d.text[s.start : s.end])
    return {
        "documents": len(docs),
        "values": sum(total.values()),
        "recall": {k: [hit[k], total[k]] for k in sorted(total)},
        "by_format": {f: v for f, v in sorted(by_fmt.items())},
        "partial": dict(partial),
        "over_masked_spans": dict(over),
        "documents_blocked_by_outbound_scan": blocked_docs,
        "missed_and_not_blocked": {k: escaped[k] for k in sorted(total)},
        "miss_examples": {k: v for k, v in sorted(examples.items())},
    }


def norm(s: str) -> str:
    return re.sub(r"\s", "", s).casefold()


FIELDS = ("bank_account", "bank_code", "contact", "email", "phone", "address", "tax_id")


def corpus_report(count: int, seed: int) -> dict[str, Any]:
    from data_gen.invoices.generator import generate
    from services.jobs.extract import extract

    total: Counter[str] = Counter()
    leaked: Counter[str] = Counter()
    with tempfile.TemporaryDirectory() as tmp:
        invs = generate(Path(tmp), count, seed)
        n = 0
        for inv in invs:
            if inv.variant == "scanned":  # no text layer: never reaches the masker or a model
                continue
            n += 1
            masked = norm(mask(extract(next(Path(tmp).rglob(inv.file))).text).text)
            for f in FIELDS:
                key = f"{inv.layout}/{f}"
                total[key] += 1
                if norm(getattr(inv, f)) in masked:
                    leaked[key] += 1
    return {
        "invoices": n,
        "values": sum(total.values()),
        "leaked": {k: [leaked[k], total[k]] for k in sorted(total) if leaked[k]},
        "protected": [sum(total.values()) - sum(leaked.values()), sum(total.values())],
    }


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:5.1f}%" if b else "  n/a"


def print_labelled(title: str, lab: dict[str, Any], seed: int) -> None:
    print(f"{title}: {lab['documents']} documents, {lab['values']} labelled values (seed {seed})")
    print(f"{'kind':10} {'found':>11}  recall   missed and not blocked by the outbound scan")
    for k, (h, t) in lab["recall"].items():
        print(f"{k:10} {h:5}/{t:<5}  {pct(h, t)}   {lab['missed_and_not_blocked'][k]}")
    print("By format (misses only):")
    for f, (h, t) in lab["by_format"].items():
        if h < t:
            ex = lab["miss_examples"].get(f, "")
            print(
                f"  {f:34} {h:4}/{t:<4} {pct(h, t)}  partial={lab['partial'].get(f, 0)}  e.g. {ex!r}"
            )
    print(f"Over-masked spans (cover no labelled value): {lab['over_masked_spans'] or 'none'}")
    print(
        f"Documents the outbound scan would quarantine: "
        f"{lab['documents_blocked_by_outbound_scan']}/{lab['documents']}\n"
    )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--docs", type=int, default=300)
    ap.add_argument("--seed", type=int, default=21)
    ap.add_argument("--holdout-docs", type=int, default=200)
    ap.add_argument("--holdout-seed", type=int, default=31)
    ap.add_argument("--invoices", type=int, default=99)
    ap.add_argument("--international", action="store_true", help="also the out-of-scope sets")
    a = ap.parse_args()
    results: dict[str, Any] = {"date": date.today().isoformat()}

    dev = labelled_report(india.generate, a.docs, a.seed)
    print_labelled("Indian development set (rules were tuned on it: optimistic)", dev, a.seed)
    results["india_dev"] = {"seed": a.seed, **dev}
    from data_gen.masking import india_holdout  # written later by a separate agent

    hold = labelled_report(india_holdout.generate, a.holdout_docs, a.holdout_seed)
    print_labelled(
        "Independent Indian holdout (written without seeing the rules; never tuned on)",
        hold,
        a.holdout_seed,
    )
    results["india_holdout"] = {"seed": a.holdout_seed, **hold}

    inv = corpus_report(a.invoices, a.seed)
    p, t = inv["protected"]
    print(f"Invoice corpus: {inv['invoices']} text invoices (all layouts), {inv['values']} values")
    print(
        f"protected {p}/{t} ({pct(p, t).strip()}); leaked (layout/field): {inv['leaked'] or 'none'}"
    )
    results["corpus"] = inv

    if a.international:
        print("\n--- out of scope since D-057 (international), for the record ---\n")
        for key, make, n, seed in (
            ("intl_labelled", labelled.generate, 300, 5),
            ("intl_holdout", holdout.generate, 200, 11),
        ):
            r = labelled_report(make, n, seed)
            print_labelled(key, r, seed)
            results[key] = {"seed": seed, **r}

    out = ROOT / "evals" / "results" / "masking.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nwrote {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
