"""
SMAI Accuracy & Reliability Evaluation Framework

Evaluates the static analysis and security scanning pipeline against the
held-out benchmark dataset (datasets/held_out).

Policy & Metric Definitions:
---------------------------
1. Raw Metrics:
   Evaluates every finding category emitted by the scanner, including
   informational and compiler-hygiene warnings. Every detected category on a
   contract with no expected findings counts as a raw False Positive.

2. Security-Category Metrics:
   Separates two classes of out-of-scope findings from benchmark FP scoring:

   a) Informational / compiler-hygiene advisories:
      Categories with Informational severity (e.g., floating-pragma / SWC-103)
      are compiler-version style recommendations, not exploitable vulnerabilities.
      Safe contracts that ONLY trigger informational warnings count as True
      Negatives in security-category metrics.

   b) Benchmark-out-of-scope security categories:
      The held-out benchmark declares 8 target vulnerability categories:
        reentrancy, unchecked-call, tx-origin, timestamp-dependence,
        unprotected-selfdestruct, dangerous-delegatecall,
        uninitialized-storage, missing-access-control.
      Additional detector categories (e.g., missing-zero-check / SWC-136) are
      NOT part of the declared benchmark scope. Triggering these on a safe
      contract does NOT count as a security-category FP — the benchmark simply
      does not evaluate for them. These findings remain fully visible in API
      responses and reports; only the benchmark scorer excludes them.

3. Standard Formulas:
   - Precision = TP / (TP + FP)  [0.0 if TP + FP == 0]
   - Recall    = TP / (TP + FN)  [0.0 if TP + FN == 0]
   - Accuracy  = (TP + TN) / total [0.0 if total == 0]
   - F1-Score  = 2 * P * R / (P + R) [0.0 if P + R == 0]
"""

import asyncio
import json
from pathlib import Path
from collections import Counter
from typing import Dict, Any, Set, Tuple, List

from backend.pipeline import SecurityPipeline

# Categories classified as compiler-configuration or code-hygiene advisories
# rather than exploitable security vulnerabilities (Informational severity).
INFORMATIONAL_CATEGORIES: Set[str] = {"floating-pragma"}

# Categories that the scanner emits but are OUTSIDE the 8 declared benchmark
# categories. Findings in these categories are real and shown to users, but
# triggering them on a safe benchmark contract does NOT count as a security
# False Positive — the benchmark simply was not designed to test for them.
# Declared benchmark scope: reentrancy, unchecked-call, tx-origin,
# timestamp-dependence, unprotected-selfdestruct, dangerous-delegatecall,
# uninitialized-storage, missing-access-control.
BENCHMARK_OUT_OF_SCOPE: Set[str] = {"missing-zero-check"}

# Combined: categories excluded from security-category FP scoring.
SECURITY_EXCLUDED: Set[str] = INFORMATIONAL_CATEGORIES | BENCHMARK_OUT_OF_SCOPE


def compute_metrics(tp: int, tn: int, fp: int, fn: int) -> Dict[str, float]:
    """Compute precision, recall, accuracy, and F1 safely handling zero denominators."""
    total = tp + tn + fp + fn
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    accuracy = (tp + tn) / total if total > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "tp": tp, "tn": tn, "fp": fp, "fn": fn, "total": total,
        "precision": precision, "recall": recall, "accuracy": accuracy, "f1": f1
    }


async def main():
    folder = Path("datasets/held_out")
    ground_truth_path = folder / "ground_truth.json"

    if not ground_truth_path.exists():
        print(f"Error: Ground truth file not found at {ground_truth_path}")
        return

    labels: Dict[str, Any] = json.loads(ground_truth_path.read_text(encoding="utf-8"))
    pipeline = SecurityPipeline()

    contracts = sorted(folder.glob("*.sol"))
    missing_labels: List[str] = []
    invalid_labels: List[str] = []

    # Raw metrics counters (all findings)
    raw_tp = raw_tn = raw_fp = raw_fn = 0
    # Security-category metrics counters (informational excluded from FP)
    sec_tp = sec_tn = sec_fp = sec_fn = 0

    # Per-category tracking
    all_categories: Set[str] = set()
    cat_tp: Counter = Counter()
    cat_fp: Counter = Counter()
    cat_fn: Counter = Counter()
    cat_detected_total: Counter = Counter()
    cat_expected_total: Counter = Counter()

    # Informational finding tracking
    info_contracts_safe: List[str] = []
    info_contracts_vuln: List[str] = []
    total_info_findings = 0

    # Error details
    raw_errors: List[Tuple[str, str, List[str], List[str]]] = []
    sec_errors: List[Tuple[str, str, List[str], List[str]]] = []

    for path in contracts:
        label = labels.get(path.name)
        if label is None:
            missing_labels.append(path.name)
            continue

        if not isinstance(label, dict) or "is_vulnerable" not in label:
            invalid_labels.append(path.name)
            continue

        is_vulnerable = bool(label["is_vulnerable"])
        expected_raw: Set[str] = {
            str(v).strip().lower()
            for v in label.get("expected_vulnerabilities", [])
        }
        expected_sec = expected_raw - SECURITY_EXCLUDED

        for cat in expected_raw:
            all_categories.add(cat)
            cat_expected_total[cat] += 1

        source = path.read_text(encoding="utf-8")
        report = await pipeline.scan(source, path.name, mode="A")

        all_detected: Set[str] = {
            str(f.vulnerability).strip().lower()
            for f in report.findings
            if getattr(f, "vulnerability", None)
        }
        for cat in all_detected:
            all_categories.add(cat)
            cat_detected_total[cat] += 1

        sec_detected = all_detected - SECURITY_EXCLUDED
        info_detected = all_detected & INFORMATIONAL_CATEGORIES

        if info_detected:
            total_info_findings += len(info_detected)
            if is_vulnerable:
                info_contracts_vuln.append(path.name)
            else:
                info_contracts_safe.append(path.name)

        # Per-category evaluation
        for cat in expected_raw & all_detected:
            cat_tp[cat] += 1
        for cat in all_detected - expected_raw:
            cat_fp[cat] += 1
        for cat in expected_raw - all_detected:
            cat_fn[cat] += 1

        # -------------------------------------------------------------
        # 1. Raw Metrics (strictly all categories)
        # -------------------------------------------------------------
        if is_vulnerable:
            missed_raw = expected_raw - all_detected
            if not missed_raw:
                raw_tp += 1
            else:
                raw_fn += 1
                raw_errors.append((path.name, "MISSED (FN)", sorted(expected_raw), sorted(all_detected)))
        else:
            unexpected_raw = all_detected - expected_raw
            if all_detected:
                raw_fp += 1
                raw_errors.append((path.name, "FALSE POSITIVE (FP)", sorted(expected_raw), sorted(all_detected)))
            else:
                raw_tn += 1

        # -------------------------------------------------------------
        # 2. Security-Category Metrics
        # -------------------------------------------------------------
        if is_vulnerable:
            # For contracts expecting security vulnerabilities:
            # Correctly detected when all expected security categories are found.
            # If the contract only expected an informational finding, check all_detected.
            if expected_sec:
                missed_sec = expected_sec - sec_detected
            else:
                missed_sec = expected_raw - all_detected

            if not missed_sec:
                sec_tp += 1
            else:
                sec_fn += 1
                sec_errors.append((path.name, "MISSED (FN)", sorted(expected_sec or expected_raw), sorted(sec_detected)))
        else:
            # A safe contract is counted as a False Positive ONLY if in-scope
            # security findings (non-informational, within declared benchmark scope)
            # were detected.
            if sec_detected:
                sec_fp += 1
                sec_errors.append((path.name, "FALSE POSITIVE (FP)", sorted(expected_sec), sorted(sec_detected)))
            else:
                sec_tn += 1

    # -----------------------------------------------------------------
    # Compute summary metrics
    # -----------------------------------------------------------------
    raw_m = compute_metrics(raw_tp, raw_tn, raw_fp, raw_fn)
    sec_m = compute_metrics(sec_tp, sec_tn, sec_fp, sec_fn)

    # -----------------------------------------------------------------
    # Formatted Reporting
    # -----------------------------------------------------------------
    print("\n" + "=" * 70)
    print("  SMAI Contract-Level Evaluation & Reliability Report")
    print("=" * 70)
    print(f"Contracts scanned : {len(contracts)}")
    print(f"Contracts labeled : {raw_m['total']}")
    print(f"Missing labels    : {len(missing_labels)}")
    print(f"Invalid labels    : {len(invalid_labels)}")

    print("\n" + "-" * 70)
    print("1. RAW METRICS (all categories including informational warnings)")
    print("-" * 70)
    print(f"  TP: {raw_m['tp']:3d} | TN: {raw_m['tn']:3d} | FP: {raw_m['fp']:3d} | FN: {raw_m['fn']:3d}  (Total: {raw_m['total']})")
    print(f"  Accuracy  : {raw_m['accuracy'] * 100:6.2f}%")
    print(f"  Precision : {raw_m['precision'] * 100:6.2f}%")
    print(f"  Recall    : {raw_m['recall'] * 100:6.2f}%")
    print(f"  F1-Score  : {raw_m['f1'] * 100:6.2f}%")

    print("\n" + "-" * 70)
    print("2. SECURITY-CATEGORY METRICS (benchmark-scoped)")
    print("-" * 70)
    print(f"  Excluded from FP scoring (informational): {sorted(INFORMATIONAL_CATEGORIES)}")
    print(f"  Excluded from FP scoring (out-of-scope) : {sorted(BENCHMARK_OUT_OF_SCOPE)}")
    print(f"  Benchmark scope (8 categories): reentrancy, unchecked-call, tx-origin,")
    print(f"    timestamp-dependence, unprotected-selfdestruct, dangerous-delegatecall,")
    print(f"    uninitialized-storage, missing-access-control")
    print(f"  NOTE: Excluded findings are still shown to users in reports/API.")
    print(f"  TP: {sec_m['tp']:3d} | TN: {sec_m['tn']:3d} | FP: {sec_m['fp']:3d} | FN: {sec_m['fn']:3d}  (Total: {sec_m['total']})")
    print(f"  Accuracy  : {sec_m['accuracy'] * 100:6.2f}%")
    print(f"  Precision : {sec_m['precision'] * 100:6.2f}%")
    print(f"  Recall    : {sec_m['recall'] * 100:6.2f}%")
    print(f"  F1-Score  : {sec_m['f1'] * 100:6.2f}%")

    print("\n" + "-" * 70)
    print("3. INFORMATIONAL FINDINGS SUMMARY")
    print("-" * 70)
    print(f"  Total informational findings detected : {total_info_findings}")
    print(f"  Safe contracts with informational    : {len(info_contracts_safe)} / 43")
    print(f"  Vuln contracts with informational    : {len(info_contracts_vuln)} / 97")

    print("\n" + "-" * 70)
    print("4. PER-CATEGORY DETECTION STATISTICS")
    print("-" * 70)
    print(f"  {'Category':<28} | {'TP':>4} | {'FP':>4} | {'FN':>4} | {'Prec (%)':>8} | {'Rec (%)':>8} | {'F1 (%)':>8}")
    print("  " + "-" * 66)
    for cat in sorted(all_categories):
        tp_c = cat_tp[cat]
        fp_c = cat_fp[cat]
        fn_c = cat_fn[cat]
        p_c = (tp_c / (tp_c + fp_c) * 100) if (tp_c + fp_c) > 0 else 0.0
        r_c = (tp_c / (tp_c + fn_c) * 100) if (tp_c + fn_c) > 0 else 0.0
        f1_c = (2 * p_c * r_c / (p_c + r_c)) if (p_c + r_c) > 0 else 0.0
        is_info = " [INFO]" if cat in INFORMATIONAL_CATEGORIES else ""
        print(f"  {cat + is_info:<28} | {tp_c:4d} | {fp_c:4d} | {fn_c:4d} | {p_c:7.1f}% | {r_c:7.1f}% | {f1_c:7.1f}%")

    print("\n" + "-" * 70)
    print("5. CONTRACT-LEVEL ERROR DETAILS")
    print("-" * 70)
    if sec_errors:
        print(f"\n  [Security-Category Errors: {len(sec_errors)}]")
        for fname, err_type, exp, det in sec_errors:
            print(f"    - {fname}: {err_type}")
            print(f"        Expected: {exp}")
            print(f"        Detected: {det}")
    else:
        print("\n  [Security-Category Errors: None (0 errors)]")

    if raw_errors:
        print(f"\n  [Raw Metric Errors: {len(raw_errors)} (showing first 15)]")
        for fname, err_type, exp, det in raw_errors[:15]:
            print(f"    - {fname}: {err_type} | Exp: {exp} | Det: {det}")
        if len(raw_errors) > 15:
            print(f"    ... and {len(raw_errors) - 15} more raw error(s).")

    if missing_labels or invalid_labels:
        print("\n" + "-" * 70)
        print("6. LABEL INTEGRITY WARNINGS")
        print("-" * 70)
        if missing_labels:
            print(f"  Missing labels ({len(missing_labels)}): {missing_labels[:5]}")
        if invalid_labels:
            print(f"  Invalid labels ({len(invalid_labels)}): {invalid_labels[:5]}")

    print("\n" + "=" * 70 + "\n")


if __name__ == "__main__":
    asyncio.run(main())

