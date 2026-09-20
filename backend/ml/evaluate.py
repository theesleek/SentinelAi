import argparse
import json
import os
from typing import Any, Dict, List, Optional
import numpy as np
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, precision_score, recall_score
from backend.app.models import CanonicalEvent
from backend.ml.anomaly_detector import DEFAULT_ARTIFACT_PATH, IsolationForestAnomalyDetector
from backend.ml.base import BaseDetector
from backend.ml.train import load_synthetic_training_events


def evaluate_detector(
    detector: BaseDetector,
    events: List[CanonicalEvent],
    labels: Optional[List[int]] = None
) -> Dict[str, Any]:
    """
    Evaluates a detection model on a provided dataset.
    All metrics are computed directly from the evaluated data (no invented metrics).
    """
    if not events:
        return {"error": "Empty evaluation dataset"}

    results = detector.predict(events)
    anomaly_scores = [r.anomaly_score for r in results]
    anomalous_preds = [1 if r.classification in {"ANOMALOUS", "THREAT", "FRAUD"} else 0 for r in results]

    report: Dict[str, Any] = {
        "model_name": detector.name,
        "total_evaluated": len(results),
        "anomalies_detected": sum(anomalous_preds),
        "anomaly_rate_pct": round((sum(anomalous_preds) / len(results)) * 100.0, 2),
        "score_statistics": {
            "mean": round(float(np.mean(anomaly_scores)), 2),
            "std": round(float(np.std(anomaly_scores)), 2),
            "min": round(float(np.min(anomaly_scores)), 2),
            "median": round(float(np.median(anomaly_scores)), 2),
            "max": round(float(np.max(anomaly_scores)), 2)
        }
    }

    # If ground-truth labels are supplied, compute empirical supervised metrics
    if labels is not None and len(labels) == len(events):
        acc = accuracy_score(labels, anomalous_preds)
        prec = precision_score(labels, anomalous_preds, zero_division=0)
        rec = recall_score(labels, anomalous_preds, zero_division=0)
        f1 = f1_score(labels, anomalous_preds, zero_division=0)
        cm = confusion_matrix(labels, anomalous_preds).tolist()

        report["ground_truth_evaluation"] = {
            "accuracy": round(float(acc), 4),
            "precision": round(float(prec), 4),
            "recall": round(float(rec), 4),
            "f1_score": round(float(f1), 4),
            "confusion_matrix": cm,
            "classification_report": classification_report(labels, anomalous_preds, zero_division=0, output_dict=True)
        }

    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Evaluate SentinelAI X Detection Models")
    parser.add_argument(
        "--artifact",
        default=DEFAULT_ARTIFACT_PATH,
        help="Path to trained model artifact"
    )
    args = parser.parse_args()

    print(f"[*] Evaluating detector from artifact: {args.artifact}")
    if not os.path.exists(args.artifact):
        print(f"[!] Artifact not found at {args.artifact}. Training baseline first...")
        from backend.ml.train import train_baseline_anomaly_detector
        train_baseline_anomaly_detector(artifact_path=args.artifact)

    detector = IsolationForestAnomalyDetector().load(args.artifact)
    test_events = load_synthetic_training_events()

    metrics = evaluate_detector(detector, test_events)
    print("\n--- EMPIRICAL EVALUATION REPORT ---")
    print(json.dumps(metrics, indent=2))
