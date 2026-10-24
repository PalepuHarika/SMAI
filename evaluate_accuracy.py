
import asyncio
import json
from pathlib import Path
from collections import Counter

from backend.pipeline import SecurityPipeline

# ---------------------------------------------------------------------------
# Category policy
# ---------------------------------------------------------------------------
# "Informational" findings are compiler/tooling warnings that indicate a
# best-practice deviation but are NOT exploitable security vulnerabilities
# on their own.  A safe contract that only triggers informational findings is
# still safe; it should NOT count as a False Positive in security-category
# metrics.
#
# Policy:
#   - Raw metrics   : every detected category (including informational) counts.
#   - Security-only : informational categories are excluded from FP scoring
#                     on safe contracts, and excluded from expected-category
#                     matching on vulnerable contracts.
# ---------------------------------------------------------------------------
INFORMATIONAL_CATEGORIES = frozenset({"floating-pragma"})


def _split_categories(detected: set) -> tuple:
    """Return (security_findings, informational_findings)."""
    info = detected & INFORMATIONAL_CATEGORIES
    sec  = detected - INFORMATIONAL_CATEGORIES
    return sec, info


async def main():
    folder = Path("datasets/held_out")
    labels = json.loads(
        (folder / "ground_truth.json").read_text(encoding="utf-8")
    )

    pipeline = SecurityPipeline()

    # Raw counters (every category, including informational)
    raw_tp = raw_tn = raw_fp = raw_fn = 0
    # Security-category counters (informational excluded from FP/TN logic)
    sec_tp = sec_tn = sec_fp = sec_fn = 0

    missing_labels: list = []
    category_misses       = Counter()   # expected but not detected (security)
    category_detected_all = Counter()   # all detected categories
    fp_categories         = Counter()   # unexpected security cats on safe contracts
    fp_info_categories    = Counter()   # unexpected informational cats on safe contracts

    # Per-category TP / FP / FN for detailed reporting
    per_cat_tp: Counter = Counter()
    per_cat_fp: Counter = Counter()
    per_cat_fn: Counter = Counter()

    # Filenames with errors
    raw_details: list = []
    sec_details: list = []

    contracts = sorted(folder.glob("*.sol"))

    for path in contracts:
        label = labels.get(path.name)

        if not isinstance(label, dict) or "is_vulnerable" not in label:
            missing_labels.append(path.name)
            continue

        source = path.read_text(encoding="utf-8")
        report = await pipeline.scan(source, path.name, mode="A")

        all_detected = {
            str(f.vulnerability).strip().lower()
            for f in report.findings
            if getattr(f, "vulnerability", None)
        }
        for cat in all_detected:
            category_detected_all[cat] += 1

        sec_detected, info_detected = _split_categories(all_detected)

        expected_raw = {
            str(v).strip().lower()
            for v in label.get("expected_vulnerabilities", [])
        }
        expected_sec = expected_raw - INFORMATIONAL_CATEGORIES

        is_vulnerable = bool(label["is_vulnerable"])

        # ---- Raw metrics (all categories) ----
        if is_vulnerable:
            missed_raw = expected_raw - all_detected
            category_misses.update(missed_raw - INFORMATIONAL_CATEGORIES)
            if not missed_raw:
                raw_tp += 1
                for cat in all_detected:
                    per_cat_tp[cat] += 1
            else:
                raw_fn += 1
                raw_details.append(
                    (path.name, "MISSED(raw)", sorted(missed_raw), sorted(all_detected))
                )
                for cat in missed_raw:
                    per_cat_fn[cat] += 1
        else:
            unexpected_raw = all_detected - expected_raw
            if all_detected:
                raw_fp += 1
                fp_categories.update(unexpected_raw - INFORMATIONAL_CATEGORIES)
                fp_info_categories.update(unexpected_raw & INFORMATIONAL_CATEGORIES)
                raw_details.append(
                    (path.name, "FALSE-POSITIVE(raw)", sorted(unexpected_raw), sorted(all_detected))
                )
                for cat in unexpected_raw - INFORMATIONAL_CATEGORIES:
                    per_cat_fp[cat] += 1
            else:
                raw_tn += 1

        # ---- Security-category metrics (informational excluded from FP logic) ----
        if is_vulnerable:
            missed_sec = expected_sec - sec_detected
            if not missed_sec:
                sec_tp += 1
            else:
                sec_fn += 1
                sec_details.append(
                    (path.name, "MISSED(sec)", sorted(missed_sec), sorted(sec_detected))
                )
        else:
            # Only security-category findings create a false positive
            if sec_detected:
                sec_fp += 1
                sec_details.append(
                    (path.name, "FALSE-POSITIVE(sec)", sorted(sec_detected), sorted(all_detected))
                )
            else:
                sec_tn += 1

    # ---- Compute metrics ----
    def _metrics(tp, tn, fp, fn):
        total     = tp + tn + fp + fn
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall    = tp / (tp + fn) if (tp + fn) else 0.0
        accuracy  = (tp + tn) / total if total else 0.0
        f1        = (2 * precision * recall / (precision + recall)
                     if (precision + recall) else 0.0)
        return total, precision, recall, accuracy, f1

    raw_total, raw_prec, raw_rec, raw_acc, raw_f1 = _metrics(
        raw_tp, raw_tn, raw_fp, raw_fn)
    sec_total, sec_prec, sec_rec, sec_acc, sec_f1 = _metrics(
        sec_tp, sec_tn, sec_fp, sec_fn)

    # ---- Print ----
    print("\n" + "=" * 64)
    print("  SMAI Contract-Level Evaluation")
    print("=" * 64)
    print(f"Contracts found   : {len(contracts)}")
    print(f"Contracts labeled : {raw_total}")
    print(f"Missing labels    : {len(missing_labels)}")

    print("\n--- RAW Metrics (all categories, including informational) ---")
    print(f"TP={raw_tp}, TN={raw_tn}, FP={raw_fp}, FN={raw_fn}  (total={raw_total})")
    print(f"Accuracy  : {raw_acc  * 100:.2f}%")
    print(f"Precision : {raw_prec * 100:.2f}%")
    print(f"Recall    : {raw_rec  * 100:.2f}%")
    print(f"F1-score  : {raw_f1   * 100:.2f}%")

    print("\n--- SECURITY-CATEGORY Metrics (informational categories excluded) ---")
    print(f"  Informational categories excluded: {sorted(INFORMATIONAL_CATEGORIES)}")
    print(f"  Policy: a safe contract that only triggers informational findings")
    print(f"          is counted as TN in security-category metrics.")
    print(f"TP={sec_tp}, TN={sec_tn}, FP={sec_fp}, FN={sec_fn}  (total={sec_total})")
    print(f"Accuracy  : {sec_acc  * 100:.2f}%")
    print(f"Precision : {sec_prec * 100:.2f}%")
    print(f"Recall    : {sec_rec  * 100:.2f}%")
    print(f"F1-score  : {sec_f1   * 100:.2f}%")

    print("\n--- Detected Category Counts (raw, all) ---")
    for cat, cnt in sorted(category_detected_all.items()):
        print(f"  {cat}: {cnt}")

    print("\n--- Per-Category TP / FP / FN (security categories only) ---")
    all_cats = set(per_cat_tp) | set(per_cat_fp) | set(per_cat_fn)
    for cat in sorted(all_cats):
        print(f"  {cat}: TP={per_cat_tp[cat]}, FP={per_cat_fp[cat]}, FN={per_cat_fn[cat]}")

    if fp_categories:
        print("\n--- Unexpected SECURITY categories on safe contracts ---")
        for cat, cnt in sorted(fp_categories.items()):
            print(f"  {cat}: {cnt}")

    if fp_info_categories:
        print("\n--- Informational categories on safe contracts (not counted as FP) ---")
        for cat, cnt in sorted(fp_info_categories.items()):
            print(f"  {cat}: {cnt}")

    if category_misses:
        print("\n--- Missed expected categories (security) ---")
        for cat, cnt in sorted(category_misses.items()):
            print(f"  {cat}: {cnt}")

    print("\n--- RAW Contract-Level Errors (all categories) ---")
    for item in raw_details[:50]:
        print(" ", item)

    if sec_details:
        print("\n--- SECURITY-CATEGORY Contract-Level Errors ---")
        for item in sec_details[:50]:
            print(" ", item)

    if missing_labels:
        print("\nMissing-label examples:", missing_labels[:10])


if __name__ == "__main__":
    asyncio.run(main())
