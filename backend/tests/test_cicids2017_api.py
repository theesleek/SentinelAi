import hashlib
import json
import math
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.app import main as main_module
from backend.app.auth import get_current_user
from backend.app.main import app


class StubCICIDS2017Model:
    feature_names = [f"feature_{index}" for index in range(77)]
    metadata = {
        "class_mapping": {"BENIGN": 0, "DDoS": 1},
        "feature_names": feature_names,
        "model_version": "cicids2017-binary-v1",
    }

    def __init__(self):
        self.prediction_calls = 0

    def predict(self, rows):
        self.prediction_calls += 1
        return [
            {
                "class_id": 1,
                "class_label": "DDoS",
                "class_probabilities": {"BENIGN": 0.1, "DDoS": 0.9},
            }
            for _ in rows
        ]


@pytest.fixture
def configured_cicids_client(monkeypatch, tmp_path):
    from backend.ml import cicids2017_binary

    model = StubCICIDS2017Model()
    load_calls = []

    def load_model(path):
        load_calls.append(Path(path).name)
        return model

    artifact_path = tmp_path / "stub-model.joblib"
    artifact_path.write_bytes(b"test artifact")
    monkeypatch.setenv("CICIDS2017_MODEL_PATH", str(artifact_path))
    monkeypatch.setenv(
        "CICIDS2017_MODEL_SHA256",
        hashlib.sha256(artifact_path.read_bytes()).hexdigest(),
    )
    monkeypatch.setattr(cicids2017_binary, "load_cicids2017_binary_model", load_model)
    with TestClient(app) as client:
        yield client, model, load_calls


def valid_row():
    return {
        name: float(index)
        for index, name in enumerate(StubCICIDS2017Model.feature_names)
    }


def test_cicids_prediction_loads_model_once_and_maps_predictions(
    configured_cicids_client,
):
    client, model, load_calls = configured_cicids_client

    readiness = client.get("/cicids2017/ready")
    first = client.post("/cicids2017/predict", json={"rows": [valid_row()]})
    second = client.post("/cicids2017/predict", json={"rows": [valid_row(), valid_row()]})

    assert readiness.status_code == 200
    assert readiness.json() == {
        "status": "ready",
        "model_version": "cicids2017-binary-v1",
        "feature_count": 77,
    }
    assert first.status_code == 200
    assert first.json() == {
        "model_version": "cicids2017-binary-v1",
        "feature_count": 77,
        "predictions": [
            {
                "class_id": 1,
                "class_label": "DDoS",
                "class_probabilities": {"BENIGN": 0.1, "DDoS": 0.9},
            }
        ],
    }
    assert second.status_code == 200
    assert len(second.json()["predictions"]) == 2
    assert load_calls == ["stub-model.joblib"]
    assert model.prediction_calls == 2


@pytest.mark.parametrize(
    ("row", "missing", "extra"),
    [
        (
            {StubCICIDS2017Model.feature_names[0]: 1.0},
            sorted(StubCICIDS2017Model.feature_names[1:]),
            [],
        ),
        (
            {**valid_row(), "unexpected": 0},
            [],
            ["unexpected"],
        ),
    ],
)
def test_cicids_prediction_rejects_missing_or_extra_features(
    configured_cicids_client, row, missing, extra
):
    client, model, _ = configured_cicids_client

    response = client.post("/cicids2017/predict", json={"rows": [row]})

    assert response.status_code == 422
    assert response.json()["detail"]["missing_features"] == missing
    assert response.json()["detail"]["extra_features"] == extra
    assert model.prediction_calls == 0


@pytest.mark.parametrize(
    "row",
    [
        {**valid_row(), StubCICIDS2017Model.feature_names[0]: "invalid"},
        {**valid_row(), StubCICIDS2017Model.feature_names[0]: float("nan")},
        {**valid_row(), StubCICIDS2017Model.feature_names[0]: float("inf")},
        {**valid_row(), StubCICIDS2017Model.feature_names[0]: True},
    ],
)
def test_cicids_prediction_rejects_non_numeric_or_non_finite_features(
    configured_cicids_client, row
):
    client, model, _ = configured_cicids_client

    if any(
        isinstance(value, float) and not math.isfinite(value)
        for value in row.values()
    ):
        response = client.post(
            "/cicids2017/predict",
            content=json.dumps({"rows": [row]}, allow_nan=True),
            headers={"Content-Type": "application/json"},
        )
    else:
        response = client.post("/cicids2017/predict", json={"rows": [row]})

    assert response.status_code == 422
    assert model.prediction_calls == 0


def test_cicids_prediction_requires_access_token(monkeypatch, tmp_path):
    from backend.ml import cicids2017_binary

    model = StubCICIDS2017Model()
    artifact_path = tmp_path / "stub-model.joblib"
    artifact_path.write_bytes(b"test artifact")
    monkeypatch.setenv("CICIDS2017_MODEL_PATH", str(artifact_path))
    monkeypatch.setenv(
        "CICIDS2017_MODEL_SHA256",
        hashlib.sha256(artifact_path.read_bytes()).hexdigest(),
    )
    monkeypatch.setattr(
        cicids2017_binary, "load_cicids2017_binary_model", lambda _: model
    )
    app.dependency_overrides.pop(get_current_user, None)
    with TestClient(app) as client:
        response = client.post(
            "/cicids2017/predict",
            json={"rows": [valid_row()]},
        )

    assert response.status_code == 401
    assert model.prediction_calls == 0


def test_cicids_prediction_is_disabled_without_model_path(monkeypatch):
    monkeypatch.delenv("CICIDS2017_MODEL_PATH", raising=False)
    monkeypatch.delenv("CICIDS2017_MODEL_SHA256", raising=False)
    with TestClient(app) as client:
        response = client.post(
            "/cicids2017/predict",
            json={"rows": [valid_row()]},
        )
        readiness = client.get("/cicids2017/ready")

    assert response.status_code == 503
    assert readiness.status_code == 503


@pytest.mark.parametrize("configured_checksum", ["", "0" * 64])
def test_cicids_model_requires_matching_checksum_before_loading(
    monkeypatch, tmp_path, configured_checksum
):
    from backend.ml import cicids2017_binary

    artifact_path = tmp_path / "stub-model.joblib"
    artifact_path.write_bytes(b"test artifact")
    load_calls = []
    monkeypatch.setenv("CICIDS2017_MODEL_PATH", str(artifact_path))
    monkeypatch.setenv("CICIDS2017_MODEL_SHA256", configured_checksum)
    monkeypatch.setattr(
        cicids2017_binary,
        "load_cicids2017_binary_model",
        lambda path: load_calls.append(path),
    )

    expected_error = (
        "CICIDS2017_MODEL_SHA256 must be set"
        if not configured_checksum
        else "SHA-256 does not match"
    )
    with pytest.raises(RuntimeError, match=expected_error):
        with TestClient(app):
            pass

    assert load_calls == []


def test_private_model_download_failure_fails_closed(monkeypatch, tmp_path):
    import requests

    artifact_path = tmp_path / "models" / "model.joblib"
    monkeypatch.setenv("CICIDS2017_MODEL_PATH", str(artifact_path))
    monkeypatch.setenv("CICIDS2017_MODEL_URL", "https://private.invalid/model")
    monkeypatch.setenv("CICIDS2017_MODEL_ALLOWED_HOSTS", "private.invalid")
    monkeypatch.setenv("CICIDS2017_MODEL_SHA256", "0" * 64)
    monkeypatch.setattr(
        "backend.ml.cicids2017_artifact.requests.get",
        lambda *args, **kwargs: (_ for _ in ()).throw(requests.Timeout("private timeout")),
    )

    with pytest.raises(RuntimeError, match="download failed after bounded retries"):
        with TestClient(app):
            pass
    assert not artifact_path.exists()


def test_staging_hosted_use_gate_keeps_readiness_unavailable(monkeypatch, tmp_path):
    artifact_path = tmp_path / "models" / "model.joblib"
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("AUTH0_DOMAIN", "sentinelai-test.us.auth0.com")
    monkeypatch.setenv("AUTH0_AUDIENCE", "https://api.sentinelai.test")
    monkeypatch.setenv("ALLOWED_ORIGINS", "https://sentinelai-test.example")
    monkeypatch.setenv("SENTINEL_DATA_ISOLATION_MODE", "tenant")
    monkeypatch.setenv("CICIDS2017_MODEL_PATH", str(artifact_path))
    monkeypatch.setenv("CICIDS2017_MODEL_URL", "https://private.invalid/model")
    monkeypatch.setenv("CICIDS2017_MODEL_ALLOWED_HOSTS", "private.invalid")
    monkeypatch.setenv("CICIDS2017_MODEL_SHA256", "0" * 64)
    monkeypatch.delenv("CICIDS2017_MODEL_HOSTED_USE_APPROVED", raising=False)
    monkeypatch.setattr(
        "backend.ml.cicids2017_artifact.requests.get",
        lambda *args, **kwargs: pytest.fail("hosted download must be gated"),
    )

    with TestClient(app) as client:
        readiness = client.get("/cicids2017/ready")

    assert readiness.status_code == 503
    assert readiness.json() == {"detail": "CIC-IDS2017 model is unavailable."}


def test_cicids_readiness_fails_when_database_is_unavailable(
    configured_cicids_client, monkeypatch
):
    client, _, _ = configured_cicids_client
    monkeypatch.setattr(
        main_module,
        "check_db_health",
        lambda: {"connected": False, "error": "private path"},
    )

    response = client.get("/cicids2017/ready")

    assert response.status_code == 503
    assert response.json() == {"detail": "Database is unavailable."}
    assert "private path" not in response.text


def test_cicids_prediction_rejects_empty_or_oversized_batches(
    configured_cicids_client,
):
    client, model, _ = configured_cicids_client

    empty = client.post("/cicids2017/predict", json={"rows": []})
    oversized = client.post(
        "/cicids2017/predict",
        json={"rows": [valid_row()] * 1001},
    )

    assert empty.status_code == 422
    assert oversized.status_code == 422
    assert model.prediction_calls == 0
