
import asyncio
import json
from pathlib import Path
from collections import Counter

from backend.pipeline import SecurityPipeline


async def main():
    folder = Path("datasets/held_out")
    labels = json.loads(
        (folder / "ground_truth.json").read_text(encoding="utf-8")
    )

    pipeline = SecurityPipeline()

    tp = tn = fp = fn = 0
    missing_labels = []
    category_misses = Counter()
    category_detected = Counter()
    false_positive_categories = Counter()
    details = []

    contracts = sorted(folder.glob("*.sol"))

    for path in contracts:
        label = labels.get(path.name)

        if not isinstance(label, dict) or "is_vulnerable" not in label:
            missing_labels.append(path.name)
            continue

        source = path.read_text(encoding="utf-8")
        report = await pipeline.scan(source, path.name, mode="A")

        expected = {
            str(v).strip().lower()
            for v in label.get("expected_vulnerabilities", [])
        }

        detected = {
            str(f.vulnerability).strip().lower()
            for f in report.findings
            if getattr(f, "vulnerability", None)
        }

        for category in detected:
            category_detected[category] += 1

        is_vulnerable = bool(label["is_vulnerable"])

        if is_vulnerable:
            missed = expected - detected
            category_misses.update(missed)

            if not missed:
                tp += 1
            else:
                fn += 1
                details.append(
                    (path.name, "MISSED", sorted(missed), sorted(detected))
                )
        else:
            # Any finding is a category-level false positive.
            # Also report a stricter severe-finding metric separately.
            unexpected = detected - expected

            if detected:
                fp += 1
                false_positive_categories.update(unexpected)
                details.append(
                    (path.name, "FALSE POSITIVE", sorted(unexpected),
                     sorted(detected))
                )
            else:
                tn += 1

    total = tp + tn + fp + fn

    print("\n--- SMAI Contract-Level Evaluation ---")
    print("Contracts found:", len(contracts))
    print("Contracts evaluated:", total)
    print("Missing labels:", len(missing_labels))
    print(f"TP={tp}, TN={tn}, FP={fp}, FN={fn}")

    if total:
        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        accuracy = (tp + tn) / total
        f1 = (
            2 * precision * recall / (precision + recall)
            if precision + recall else 0
        )

        print(f"Accuracy:  {accuracy * 100:.2f}%")
        print(f"Precision: {precision * 100:.2f}%")
        print(f"Recall:    {recall * 100:.2f}%")
        print(f"F1-score:  {f1 * 100:.2f}%")

    print("\n--- Vulnerability Categories ---")
    print("Detected counts:", dict(category_detected))
    print("Missed expected categories:", dict(category_misses))
    print("Unexpected categories on safe contracts:",
          dict(false_positive_categories))

    print("\n--- Contract-Level Errors ---")
    for item in details[:30]:
        print(item)

    if missing_labels:
        print("\nMissing-label examples:", missing_labels[:10])


if __name__ == "__main__":
    asyncio.run(main())
