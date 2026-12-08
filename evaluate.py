"""Golden-set evaluation: diff agent verified findings vs ground-truth findings.json.

Computes precision, recall, F1, missed locations, and false positives by
matching on (file, line_start). Reads the agent's FinalReport JSON and
the repository's .sacuforge/findings.json.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

DEFAULT_GT = Path(r"D:\security-agent\sample-repo\.sacuforge\findings.json")
DEFAULT_REPORT = Path(r"D:\security-agent\security_reports\targeted_verification_report.json")


def load_ground_truth(path: Path) -> set[tuple[str, int]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    gt: set[tuple[str, int]] = set()
    for f in data.get("findings", []):
        rel = str(f["file"]).replace("\\", "/")
        gt.add((rel, int(f["line"])))
    return gt


def load_verified_findings(path: Path) -> set[tuple[str, int]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    detections: set[tuple[str, int]] = set()
    for f in data.get("verified_findings", []):
        rel = str(f.get("file", "")).replace("\\", "/")
        ls = f.get("line_start")
        if ls is not None:
            detections.add((rel, int(ls)))
    return detections


def evaluate(gt: set[tuple[str, int]], detections: set[tuple[str, int]]) -> dict[str, Any]:
    detected = detections & gt
    missed = gt - detections
    false_positives = detections - gt

    precision = len(detected) / len(detections) if detections else 0.0
    recall = len(detected) / len(gt) if gt else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )

    return {
        "ground_truth_count": len(gt),
        "detected_count": len(detected),
        "missed_count": len(missed),
        "false_positive_count": len(false_positives),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "missed_locations": sorted([f"{r}:{l}" for r, l in missed]),
        "false_positive_locations": sorted([f"{r}:{l}" for r, l in false_positives]),
    }


def main() -> None:
    gt_path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_GT
    report_path = Path(sys.argv[2]) if len(sys.argv) > 2 else DEFAULT_REPORT

    gt = load_ground_truth(gt_path)
    detections = load_verified_findings(report_path)
    result = evaluate(gt, detections)

    print("=== GOLDEN-SET EVALUATION ===")
    print(f"Ground-truth locations: {result['ground_truth_count']}")
    print(f"Detected:               {result['detected_count']}")
    print(f"Missed:                 {result['missed_count']}")
    print(f"False positives:        {result['false_positive_count']}")
    print(f"Precision:              {result['precision']}")
    print(f"Recall:                 {result['recall']}")
    print(f"F1:                     {result['f1']}")
    if result["missed_locations"]:
        print("\nMissed locations:")
        for loc in result["missed_locations"]:
            print(f"  {loc}")
    if result["false_positive_locations"]:
        print("\nFalse-positive locations:")
        for loc in result["false_positive_locations"]:
            print(f"  {loc}")

    # write machine-readable result
    out = report_path.parent / "evaluation_result.json"
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"\nEvaluation written to {out}")


if __name__ == "__main__":
    main()
