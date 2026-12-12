# ML Detection Module (SentinelAI X)

This package houses the detection engine and machine learning pipelines for SentinelAI X.

## Architecture

- `base.py`: Defines `BaseDetector`, the abstract interface for all detection models.
- `feature_extractor.py`: Converts `CanonicalEvent` structures into normalized numeric and one-hot feature vectors using `DictVectorizer` and `StandardScaler`.
- `anomaly_detector.py`: Unsupervised baseline anomaly detector using `IsolationForest`. Normalizes anomaly scores into a `[0.0, 100.0]` scale and reports a heuristic distance-from-threshold indicator, not calibrated confidence.
- `supervised_classifier.py`: Supervised threat/fraud classifier interface using `RandomForestClassifier`. Evaluates empirical class probabilities without inventing metrics.
- `service.py`: `DetectionService` orchestrator managing model registration, lifecycle, batch event evaluation, and SQLite status updates.
- `train.py`: Dedicated training pipeline saving artifacts under `backend/ml/artifacts/`.
- `evaluate.py`: Empirical evaluation script computing detection rates, score distributions, and standard classification metrics.
- `artifacts/`: Serialized model artifacts (`.joblib`).

## Commands

### Train Anomaly Detector
```bash
python -m backend.ml.train --model anomaly --contamination 0.15
```

### Evaluate Detection Model
```bash
python -m backend.ml.evaluate --artifact backend/ml/artifacts/isolation_forest.joblib
```
