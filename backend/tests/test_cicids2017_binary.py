import csv

import numpy as np
import pytest

from backend.ml.cicids2017_binary import (
    CLASS_MAPPING,
    CICIDS2017BinaryModel,
    load_cicids2017_binary_model,
    map_binary_label,
    stratified_split_indices,
    train_and_evaluate,
)


def write_training_fixture(path, unknown_label=None):
    headers = [
        "Flow Duration",
        "Destination Port",
        "Fwd Header Length",
        "Fwd Header Length",
        "Is Attack",
        "Label",
    ]
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(headers)
        for index in range(80):
            is_ddos = index >= 40
            label = "DDoS" if is_ddos else "BENIGN"
            if unknown_label is not None and index == 0:
                label = unknown_label
            invalid_values = {
                2: "Infinity",
                3: "-Infinity",
                4: "NaN",
                5: "not-a-number",
            }
            flow_duration = invalid_values.get(index, str(index + 1))
            writer.writerow(
                [
                    flow_duration,
                    80 if is_ddos else 443,
                    index,
                    index,
                    int(is_ddos),
                    label,
                ]
            )
    return path


def test_binary_label_mapping_is_strict():
    assert CLASS_MAPPING == {"BENIGN": 0, "DDoS": 1}
    assert map_binary_label(" BENIGN ") == 0
    assert map_binary_label("ddos") == 1
    with pytest.raises(ValueError, match="Unsupported"):
        map_binary_label("FTP-Patator")


def test_stratified_splits_are_disjoint_complete_and_reproducible():
    labels = np.asarray([0] * 40 + [1] * 40)
    first = stratified_split_indices(labels, random_seed=42)
    second = stratified_split_indices(labels, random_seed=42)

    assert {key: value.tolist() for key, value in first.items()} == {
        key: value.tolist() for key, value in second.items()
    }
    assert [len(first[key]) for key in ("train", "validation", "test")] == [
        56,
        12,
        12,
    ]
    parts = [set(indices.tolist()) for indices in first.values()]
    assert not (parts[0] & parts[1] or parts[0] & parts[2] or parts[1] & parts[2])
    assert set.union(*parts) == set(range(len(labels)))


def test_training_rejects_unknown_labels(tmp_path):
    path = write_training_fixture(tmp_path / "unknown.csv", "FTP-Patator")
    with pytest.raises(ValueError, match="Unsupported CIC-IDS2017 binary label"):
        train_and_evaluate(path)


def test_training_excludes_leakage_and_duplicate_header_and_imputes_invalids(
    tmp_path,
):
    path = write_training_fixture(tmp_path / "pilot.csv")
    result = train_and_evaluate(path, chunk_size=13)

    assert result.model.feature_names == [
        "flow_duration",
        "destination_port",
        "fwd_header_length",
    ]
    assert "label" not in result.model.feature_names
    assert "is_attack" not in result.model.feature_names
    assert "fwd_header_length__duplicate_2" not in result.model.feature_names
    assert result.model.metadata["excluded_duplicate_header_features"] == [
        {
            "normalized_name": "fwd_header_length__duplicate_2",
            "original_name": "Fwd Header Length",
        }
    ]
    assert result.model.metadata["dataset_audit"]["invalid_numeric_values"] == {
        "Flow Duration": 4
    }
    imputer = result.model.estimator.named_steps["imputer"]
    assert np.isfinite(imputer.statistics_).all()


def test_training_is_reproducible_and_returns_binary_prediction_mapping(tmp_path):
    path = write_training_fixture(tmp_path / "pilot.csv")
    first = train_and_evaluate(path, chunk_size=17, random_seed=42)
    second = train_and_evaluate(path, chunk_size=17, random_seed=42)

    def without_latency(value):
        if isinstance(value, dict):
            return {
                key: without_latency(item)
                for key, item in value.items()
                if not key.startswith("inference_latency")
            }
        if isinstance(value, list):
            return [without_latency(item) for item in value]
        return value

    assert without_latency(first.evaluation) == without_latency(second.evaluation)
    assert first.model.metadata["dataset_sha256"] == second.model.metadata["dataset_sha256"]
    predictions = first.model.predict(
        [
            {
                "flow_duration": 10,
                "destination_port": 443,
                "fwd_header_length": 9,
            },
            {
                "flow_duration": 70,
                "destination_port": 80,
                "fwd_header_length": 69,
            },
        ]
    )
    assert len(predictions) == 2
    assert {item["class_id"] for item in predictions} <= {0, 1}
    assert {item["class_label"] for item in predictions} <= {"BENIGN", "DDoS"}
    assert all(
        set(item["class_probabilities"]) == {"BENIGN", "DDoS"}
        for item in predictions
    )


def test_artifact_save_load_preserves_predictions_and_refuses_overwrite(tmp_path):
    path = write_training_fixture(tmp_path / "pilot.csv")
    result = train_and_evaluate(path, chunk_size=19)
    artifact_path = tmp_path / "cicids2017" / "binary" / "v1" / "model.joblib"
    result.model.save(artifact_path)

    loaded = load_cicids2017_binary_model(artifact_path)
    rows = [{"flow_duration": 12, "destination_port": 443, "fwd_header_length": 11}]
    assert loaded.predict(rows) == result.model.predict(rows)
    with pytest.raises(FileExistsError, match="Refusing to overwrite"):
        result.model.save(artifact_path)
    assert isinstance(loaded, CICIDS2017BinaryModel)


def test_evaluation_contains_required_metrics_and_split_class_counts(tmp_path):
    path = write_training_fixture(tmp_path / "pilot.csv")
    result = train_and_evaluate(path, chunk_size=23)
    evaluation = result.evaluation
    rf_test = evaluation["models"]["random_forest"]["test"]
    dummy_test = evaluation["models"]["dummy_majority"]["test"]

    assert evaluation["split_sizes"] == {"train": 56, "validation": 12, "test": 12}
    assert evaluation["split_class_distribution"]["test"] == {
        "BENIGN": 6,
        "DDoS": 6,
    }
    for metrics in (rf_test, dummy_test):
        assert {
            "accuracy",
            "precision",
            "recall",
            "f1_score",
            "roc_auc",
            "pr_auc",
            "confusion_matrix",
            "classification_report",
            "false_positive_rate",
            "inference_latency_seconds",
        } <= set(metrics)
