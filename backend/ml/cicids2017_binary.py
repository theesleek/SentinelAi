"""Reproducible CIC-IDS2017 BENIGN-vs-DDoS baseline training."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import tempfile
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

import joblib
import numpy as np
import sklearn
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from backend.ml.cicids2017 import CICFlowRecord, CICIDS2017Adapter


MODEL_VERSION = "cicids2017-binary-v1"
RANDOM_SEED = 42
CLASS_MAPPING = {"BENIGN": 0, "DDoS": 1}
CLASS_NAMES = ("BENIGN", "DDoS")
DEFAULT_ARTIFACT_PATH = (
    Path(__file__).parent
    / "artifacts"
    / "cicids2017"
    / "binary"
    / "v1"
    / "model.joblib"
)


def map_binary_label(label: str) -> int:
    """Map only the two approved source labels; unknown attacks must be explicit."""
    normalized = label.strip().casefold()
    if normalized == "benign":
        return 0
    if normalized == "ddos":
        return 1
    raise ValueError(f"Unsupported CIC-IDS2017 binary label: {label!r}")


def stratified_split_indices(
    labels: np.ndarray,
    random_seed: int = RANDOM_SEED,
) -> dict[str, np.ndarray]:
    """Return deterministic 70/15/15 stratified row indices."""
    labels = np.asarray(labels)
    if labels.ndim != 1 or len(labels) < 4:
        raise ValueError("At least four labeled records are required for splitting.")
    if len(np.unique(labels)) != 2:
        raise ValueError("A binary split requires both classes.")
    if int(np.unique(labels, return_counts=True)[1].min()) < 4:
        raise ValueError("Each class needs at least four records for a 70/15/15 split.")

    indices = np.arange(len(labels), dtype=np.int64)
    train_indices, remainder_indices = train_test_split(
        indices,
        test_size=0.30,
        random_state=random_seed,
        stratify=labels,
    )
    validation_indices, test_indices = train_test_split(
        remainder_indices,
        test_size=0.50,
        random_state=random_seed + 1,
        stratify=labels[remainder_indices],
    )
    return {
        "train": train_indices,
        "validation": validation_indices,
        "test": test_indices,
    }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _numeric_value(value: Any, feature_name: str) -> float:
    if value is None:
        return math.nan
    try:
        numeric_value = float(value)
    except (TypeError, ValueError) as error:
        raise ValueError(
            f"Non-numeric value for CIC predictor {feature_name!r}: {value!r}"
        ) from error
    return numeric_value if math.isfinite(numeric_value) else math.nan


def _records_to_matrix(
    records: Sequence[CICFlowRecord],
    feature_names: Sequence[str],
) -> np.ndarray:
    matrix = np.empty((len(records), len(feature_names)), dtype=np.float32)
    for row_index, record in enumerate(records):
        for column_index, feature_name in enumerate(feature_names):
            matrix[row_index, column_index] = _numeric_value(
                record.predictors.get(feature_name), feature_name
            )
    return matrix


def _predictor_rows_to_matrix(
    rows: Sequence[Mapping[str, Any]],
    feature_names: Sequence[str],
) -> np.ndarray:
    matrix = np.empty((len(rows), len(feature_names)), dtype=np.float32)
    for row_index, row in enumerate(rows):
        for column_index, feature_name in enumerate(feature_names):
            matrix[row_index, column_index] = _numeric_value(
                row.get(feature_name), feature_name
            )
    return matrix


def _class_distribution(labels: np.ndarray) -> dict[str, int]:
    return {
        "BENIGN": int(np.count_nonzero(labels == 0)),
        "DDoS": int(np.count_nonzero(labels == 1)),
    }


def _pipeline(classifier: Any) -> Pipeline:
    return Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("classifier", classifier),
        ]
    )


def _evaluate(
    estimator: Pipeline,
    features: np.ndarray,
    labels: np.ndarray,
) -> dict[str, Any]:
    started = time.perf_counter()
    predictions = estimator.predict(features)
    probabilities = estimator.predict_proba(features)
    elapsed = time.perf_counter() - started

    classifier = estimator.named_steps["classifier"]
    positive_index = list(classifier.classes_).index(1)
    positive_scores = probabilities[:, positive_index]
    matrix = confusion_matrix(labels, predictions, labels=[0, 1])
    true_negatives, false_positives, false_negatives, true_positives = (
        int(value) for value in matrix.ravel()
    )
    false_positive_rate = (
        false_positives / (false_positives + true_negatives)
        if false_positives + true_negatives
        else 0.0
    )

    return {
        "accuracy": float(accuracy_score(labels, predictions)),
        "precision": float(
            precision_score(labels, predictions, pos_label=1, zero_division=0)
        ),
        "recall": float(
            recall_score(labels, predictions, pos_label=1, zero_division=0)
        ),
        "f1_score": float(f1_score(labels, predictions, pos_label=1, zero_division=0)),
        "roc_auc": float(roc_auc_score(labels, positive_scores)),
        "pr_auc": float(average_precision_score(labels, positive_scores)),
        "confusion_matrix": {
            "labels": ["BENIGN", "DDoS"],
            "rows_actual_columns_predicted": matrix.tolist(),
        },
        "classification_report": classification_report(
            labels,
            predictions,
            labels=[0, 1],
            target_names=list(CLASS_NAMES),
            zero_division=0,
            output_dict=True,
        ),
        "false_positive_rate": float(false_positive_rate),
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "inference_latency_seconds": float(elapsed),
        "inference_latency_ms_per_record": float(
            elapsed * 1000 / len(labels)
        ) if len(labels) else 0.0,
    }


@dataclass
class CICIDS2017BinaryModel:
    """Non-production CIC model bundle with synchronized preprocessing metadata."""

    estimator: Pipeline
    feature_names: list[str]
    metadata: dict[str, Any]

    def predict(self, predictor_rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        if not predictor_rows:
            return []
        features = _predictor_rows_to_matrix(predictor_rows, self.feature_names)
        classifier = self.estimator.named_steps["classifier"]
        predictions = self.estimator.predict(features)
        probabilities = self.estimator.predict_proba(features)
        positive_index = list(classifier.classes_).index(1)
        return [
            {
                "class_id": int(predicted),
                "class_label": CLASS_NAMES[int(predicted)],
                "class_probabilities": {
                    "BENIGN": float(probability[0]),
                    "DDoS": float(probability[positive_index]),
                },
            }
            for predicted, probability in zip(predictions, probabilities)
        ]

    def save(self, artifact_path: str | Path = DEFAULT_ARTIFACT_PATH) -> Path:
        path = Path(artifact_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            raise FileExistsError(f"Refusing to overwrite CIC model artifact: {path}")

        with tempfile.TemporaryDirectory(dir=path.parent) as temporary_directory:
            temporary_path = Path(temporary_directory) / path.name
            joblib.dump(self, temporary_path)
            os.link(temporary_path, path)
        return path


def load_cicids2017_binary_model(
    artifact_path: str | Path,
) -> CICIDS2017BinaryModel:
    model = joblib.load(artifact_path)
    if not isinstance(model, CICIDS2017BinaryModel):
        raise ValueError("Artifact is not a CIC-IDS2017 binary model bundle.")
    if model.metadata.get("model_version") != MODEL_VERSION:
        raise ValueError("Unsupported CIC-IDS2017 binary model version.")
    return model


@dataclass
class CICIDS2017BinaryTrainingResult:
    model: CICIDS2017BinaryModel
    evaluation: dict[str, Any]


def train_and_evaluate(
    csv_path: str | Path,
    chunk_size: int = 5_000,
    random_seed: int = RANDOM_SEED,
) -> CICIDS2017BinaryTrainingResult:
    """Train fixed baselines and evaluate on frozen validation and test partitions."""
    source = Path(csv_path)
    if not source.is_file():
        raise FileNotFoundError(f"CIC-IDS2017 CSV not found: {source}")

    adapter = CICIDS2017Adapter()
    feature_names: list[str] | None = None
    duplicate_header_features: list[str] = []
    feature_parts: list[np.ndarray] = []
    label_parts: list[np.ndarray] = []
    original_labels: Counter[str] = Counter()

    for chunk in adapter.iter_chunks(source, chunk_size=chunk_size):
        chunk_features = [
            name for name in chunk.predictor_columns if "__duplicate_" not in name
        ]
        if feature_names is None:
            feature_names = chunk_features
            duplicate_header_features = [
                name for name in chunk.predictor_columns if "__duplicate_" in name
            ]
        elif chunk_features != feature_names:
            raise ValueError("CIC adapter predictor schema changed between chunks.")

        feature_parts.append(_records_to_matrix(chunk.records, feature_names))
        label_parts.append(
            np.asarray(
                [map_binary_label(record.label_original) for record in chunk.records],
                dtype=np.uint8,
            )
        )
        original_labels.update(record.label_original for record in chunk.records)

    audit = adapter.last_audit
    if audit is None or feature_names is None or not feature_parts:
        raise ValueError("CIC-IDS2017 input produced no usable labeled records.")
    features = np.concatenate(feature_parts, axis=0)
    labels = np.concatenate(label_parts, axis=0)
    if len(features) != audit.accepted_records:
        raise RuntimeError(
            "CIC adapter accepted-record count does not match model input row count."
        )
    if len(np.unique(labels)) != 2:
        raise ValueError("CIC-IDS2017 pilot must contain both BENIGN and DDoS labels.")

    split_indices = stratified_split_indices(labels, random_seed=random_seed)
    train_indices = split_indices["train"]
    validation_indices = split_indices["validation"]
    test_indices = split_indices["test"]

    random_forest = _pipeline(
        RandomForestClassifier(
            n_estimators=100,
            random_state=random_seed,
            class_weight="balanced",
            n_jobs=1,
        )
    )
    dummy = _pipeline(DummyClassifier(strategy="most_frequent"))
    random_forest.fit(features[train_indices], labels[train_indices])
    dummy.fit(features[train_indices], labels[train_indices])

    evaluation = {
        "split_sizes": {
            "train": int(len(train_indices)),
            "validation": int(len(validation_indices)),
            "test": int(len(test_indices)),
        },
        "split_class_distribution": {
            name: _class_distribution(labels[indices])
            for name, indices in split_indices.items()
        },
        "models": {
            "random_forest": {
                "validation": _evaluate(
                    random_forest,
                    features[validation_indices],
                    labels[validation_indices],
                ),
                "test": _evaluate(
                    random_forest, features[test_indices], labels[test_indices]
                ),
            },
            "dummy_majority": {
                "validation": _evaluate(
                    dummy, features[validation_indices], labels[validation_indices]
                ),
                "test": _evaluate(dummy, features[test_indices], labels[test_indices]),
            },
        },
    }

    duplicate_header_original_names = [
        original
        for original, normalized in zip(audit.original_columns, audit.normalized_columns)
        if "__duplicate_" in normalized and normalized in duplicate_header_features
    ]
    metadata: dict[str, Any] = {
        "model_version": MODEL_VERSION,
        "dataset_filename": source.name,
        "dataset_sha256": _sha256_file(source),
        "source_size_bytes": audit.source_size_bytes,
        "dataset_audit": {
            "total_records_processed": audit.total_records_processed,
            "accepted_records": audit.accepted_records,
            "duplicate_count": audit.duplicate_count,
            "invalid_records": audit.invalid_records,
            "missing_values": audit.missing_values,
            "invalid_numeric_values": audit.invalid_numeric_values,
            "timestamp_column_present": audit.timestamp_column_present,
        },
        "original_label_distribution": dict(sorted(original_labels.items())),
        "class_mapping": CLASS_MAPPING,
        "feature_names": feature_names,
        "excluded_duplicate_header_features": [
            {"normalized_name": normalized, "original_name": original}
            for normalized, original in zip(
                duplicate_header_features, duplicate_header_original_names
            )
        ],
        "adapter_excluded_features": audit.feature_exclusion_reasons,
        "split_configuration": {
            "method": "two-stage stratified random split",
            "train_fraction": 0.70,
            "validation_fraction": 0.15,
            "test_fraction": 0.15,
            "random_seed": random_seed,
            "validation_test_seed": random_seed + 1,
            "chronological": False,
            "near_duplicate_grouping": False,
        },
        "preprocessing": {
            "input_dtype": "float32",
            "non_finite_and_missing_values": "median-imputed",
            "imputer_fit_partition": "train",
            "scaler": "not used; Random Forest is scale-insensitive",
            "encoder": "not used; verified model predictors are numeric",
            "duplicate_header_policy": "exclude suffixed duplicate from model; preserve in adapter",
            "class_imbalance": "RandomForest class_weight=balanced, computed on train; no resampling",
        },
        "training_configuration": {
            "random_forest": {
                "n_estimators": 100,
                "random_state": random_seed,
                "class_weight": "balanced",
                "n_jobs": 1,
            },
            "dummy_classifier": {"strategy": "most_frequent"},
            "training_only": True,
            "test_used_for_tuning_or_threshold_optimization": False,
        },
        "versions": {
            "scikit_learn": sklearn.__version__,
            "numpy": np.__version__,
        },
        "evaluation": evaluation,
        "limitations": [
            "One pilot CSV and one attack family do not establish generalization.",
            "The source has no timestamp; partitions are not chronological or capture-aware.",
            "Exact raw-row duplicates were removed by the adapter, but near-duplicate leakage may remain across random partitions.",
            "False positives can increase analyst workload; false negatives can leave DDoS activity undetected.",
            "This artifact is experimental and is not integrated into production inference.",
        ],
    }
    return CICIDS2017BinaryTrainingResult(
        model=CICIDS2017BinaryModel(
            estimator=random_forest,
            feature_names=feature_names,
            metadata=metadata,
        ),
        evaluation=evaluation,
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train and evaluate the CIC-IDS2017 BENIGN-vs-DDoS baseline."
    )
    parser.add_argument("csv_path", help="Path to the validated CIC-IDS2017 pilot CSV")
    parser.add_argument(
        "--artifact",
        default=str(DEFAULT_ARTIFACT_PATH),
        help="New versioned CIC artifact path; existing artifacts are never replaced",
    )
    parser.add_argument("--chunk-size", type=int, default=5_000)
    parser.add_argument("--random-seed", type=int, default=RANDOM_SEED)
    args = parser.parse_args()

    artifact_path = Path(args.artifact)
    if artifact_path.exists():
        raise FileExistsError(
            f"Refusing to train over existing CIC model artifact: {artifact_path}"
        )
    result = train_and_evaluate(
        args.csv_path,
        chunk_size=args.chunk_size,
        random_seed=args.random_seed,
    )
    result.model.save(artifact_path)
    print(json.dumps(result.model.metadata, indent=2, ensure_ascii=False))
    print(f"\nArtifact saved to: {artifact_path}")


if __name__ == "__main__":
    main()
