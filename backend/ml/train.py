import argparse
import os
from typing import List, Optional
from backend.app.database import get_all_events
from backend.app.ingestion import process_csv_content
from backend.app.models import CanonicalEvent
from backend.ml.anomaly_detector import DEFAULT_ARTIFACT_PATH, IsolationForestAnomalyDetector
from backend.ml.supervised_classifier import DEFAULT_SUPERVISED_ARTIFACT_PATH, SupervisedThreatClassifier


def load_synthetic_training_events() -> List[CanonicalEvent]:
    """Loads events from synthetic datasets for training/bootstrapping."""
    events: List[CanonicalEvent] = []
    base_dir = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))
    synthetic_files = [
        ("sample_auth_logs.csv", "auth_service"),
        ("sample_upi_transactions.csv", "upi_gateway")
    ]

    for fname, src in synthetic_files:
        path = os.path.join(base_dir, "data", "synthetic", fname)
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as f:
                content = f.read()
                file_events, _ = process_csv_content(content, default_source=src)
                events.extend(file_events)

    return events


def train_baseline_anomaly_detector(
    events: Optional[List[CanonicalEvent]] = None,
    artifact_path: Optional[str] = None,
    contamination: float = 0.15
) -> IsolationForestAnomalyDetector:
    """
    Trains the Isolation Forest anomaly detector on training events
    and persists the artifact to backend/ml/artifacts/.
    """
    training_data = events or load_synthetic_training_events()
    if not training_data:
        # Fallback to database events
        training_data = get_all_events(limit=500)

    if not training_data:
        raise ValueError("No training data found in synthetic files or SQLite database.")

    print(f"[*] Training Isolation Forest on {len(training_data)} events...")
    detector = IsolationForestAnomalyDetector(contamination=contamination)
    detector.fit(training_data)

    target_path = artifact_path or DEFAULT_ARTIFACT_PATH
    detector.save(target_path)
    print(f"[+] Baseline model successfully trained and saved to: {target_path}")
    return detector


def train_supervised_classifier(
    events: List[CanonicalEvent],
    labels: List[int],
    artifact_path: Optional[str] = None
) -> SupervisedThreatClassifier:
    """
    Trains the Supervised Random Forest classifier on labeled events.
    Adheres strictly to empirical data with zero invented metrics.
    """
    print(f"[*] Training Supervised Classifier on {len(events)} labeled samples...")
    classifier = SupervisedThreatClassifier()
    classifier.fit(events, labels)

    target_path = artifact_path or DEFAULT_SUPERVISED_ARTIFACT_PATH
    classifier.save(target_path)
    print(f"[+] Supervised classifier trained and saved to: {target_path}")
    return classifier


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SentinelAI X Model Training Pipeline")
    parser.add_argument(
        "--model",
        choices=["anomaly", "supervised"],
        default="anomaly",
        help="Model architecture to train"
    )
    parser.add_argument(
        "--contamination",
        type=float,
        default=0.15,
        help="Expected contamination rate for Isolation Forest"
    )
    args = parser.parse_args()

    if args.model == "anomaly":
        train_baseline_anomaly_detector(contamination=args.contamination)
    else:
        print("[!] Supervised training requires labeled dataset. Use API or pass labeled data.")
