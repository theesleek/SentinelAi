# CIC-IDS2017 intake adapter

The CIC-IDS2017 adapter in `backend.ml.cicids2017` is a dataset-specific
streaming reader. It does not change generic `CanonicalEvent` ingestion, train
models, or modify its input CSV. Use a copy of a small representative CICFlowMeter
CSV when piloting.

## Schema and field roles

The reader normalizes headers to lowercase snake case while reporting both the
original and normalized names. It requires exactly one target header named
`Label`, `Attack`, `Class`, or `Target`. `Timestamp` is optional because the
CIC-IDS2017 MachineLearningCSV variant does not include it; when present, invalid
timestamps invalidate the row rather than being replaced. Duplicate headers are
preserved by position and disambiguated with `__duplicate_2` suffixes in
normalized field names and `[2]` suffixes in raw-value keys.

The representative CICFlowMeter schema includes:

| Original field(s) | Adapter role |
|---|---|
| `Flow ID` | Preserved raw; excluded from predictors as an identifier |
| `Source IP`, `Destination IP` | Preserved raw; excluded from predictors as endpoint context |
| `Timestamp` (when present) | Parsed to UTC and kept as split/context metadata, not a predictor; absent in some dataset CSV variants |
| `Source Port`, `Destination Port`, `Protocol` | Predictors |
| `Flow Duration`, packet/byte counts, packet lengths, flow/packet IATs, flags, rates, active/idle and subflow fields | Numeric predictors |
| `Label` | Separated target; retained as `label_original` and normalized as `label_normalized` |
| `Label.1`, `Attack Type`, `Is Attack`, `Target Class`, and similar label-derived fields | Preserved in raw values but excluded from predictors, with `target_derived_leakage` reasons in the audit |
| Unknown columns, including `SimillarHTTP` when present | Preserved as string predictors unless explicitly classified otherwise |

Original values are available in `CICFlowRecord.raw_values`. Repeated original
headers are reported as-is in the schema and receive a `[2]`, `[3]` suffix in
the raw-value dictionary so their values are not lost. Predictor values
are separate in `CICFlowRecord.predictors`; known CICFlowMeter numeric columns
are parsed as finite floats. Empty numeric values become `None` and are counted
as missing. Invalid/non-finite numeric values become `None` and are counted
separately. This adapter does not infer a trained model's preprocessing or fill
missing numeric values with a fabricated value.
Invalid numeric counts include structurally valid duplicate rows because they
describe source quality, not only rows retained after deduplication.

Labels are trimmed, case-folded, and converted to snake-case slugs for the
normalized target. For example, `BENIGN` becomes `benign`, `DDoS` becomes
`ddos`, and `Web Attack - Brute Force` becomes `web_attack_brute_force`.
The original CSV label is kept unchanged on each accepted record and in the
original-label distribution in the audit.

Rows with malformed field counts, missing labels, or present-but-unparseable
timestamps are excluded from yielded records and counted as invalid. If the
source file has no timestamp column, records are accepted with `timestamp=None`
and timestamp coverage is reported as unavailable. Invalid
timestamps are never replaced with the current time. Exact duplicate parsed
rows are identified using SHA-256 digests in a temporary SQLite database and
excluded after their first occurrence. Input data is read-only.

## Pilot usage

From the repository root, audit a small sample without training:

```powershell
python -m backend.ml.cicids2017 "D:\datasets\cicids2017\pilot.csv" --chunk-size 500 --output "D:\datasets\cicids2017\pilot-audit.json"
```

The command prints the audit and optionally writes the same report as JSON.
The report path is not overwritten unless `--overwrite-report` is supplied.
To consume predictor and target records in bounded batches from Python:

```python
from backend.ml.cicids2017 import CICIDS2017Adapter

adapter = CICIDS2017Adapter()
for chunk in adapter.iter_chunks(r"D:\datasets\cicids2017\pilot.csv", chunk_size=500):
    X_rows = [record.predictors for record in chunk.records]
    y = [record.label_normalized for record in chunk.records]
    # Inspect/transform the pilot only; this adapter does not train a model.

audit = adapter.last_audit
```

## Audit fields

The audit includes total and accepted records, input size, original and
normalized columns, predictor/target/excluded columns, per-feature exclusion
reasons (`ground_truth_target`, `identifier_or_context`, or
`target_derived_leakage`), original and normalized label distributions, missing
values by source column, invalid numeric values,
duplicate count, invalid record totals/reasons, UTC timestamp coverage, and
peak Python-traced memory, elapsed time, rows per second, and peak logical
duplicate-index database size. Memory excludes interpreter/native allocations
and is a diagnostic rather than a process-RSS measurement; database page size
is a logical index size, not guaranteed filesystem high-water usage.

## Real pilot validation

The supplied `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` was audited
without changing the source. It is the CICFlowMeter machine-learning CSV
variant: 79 columns (78 retained flow predictors plus `Label`), no timestamp,
Flow ID, source IP, source port, or protocol. It contains a repeated
`Fwd Header Length` column; both copies are retained as
`fwd_header_length` and `fwd_header_length__duplicate_2`. The complete original
and normalized column lists are in the generated audit JSON.

| Pilot observation | Measured result |
|---|---:|
| Input size | 77,123,859 bytes (about 73.6 MiB) |
| Rows scanned / unique accepted | 225,745 / 223,112 |
| Exact duplicate rows | 2,633 |
| Structurally invalid records | 0 |
| Missing fields | 0 |
| Labels (`original` → normalized) | `BENIGN` → `benign`: 95,096; `DDoS` → `ddos`: 128,016 |
| Excluded features | `label`: `ground_truth_target`; no other excluded fields |
| Timestamp coverage | unavailable; this file has no timestamp column |
| Invalid numeric values | 34 each in `Flow Bytes/s` and `Flow Packets/s`; non-finite `Infinity`/`NaN` values |
| Processing | 202.89 seconds; 1,112.67 rows/second |
| Peak Python-traced memory | 67.4 MiB at chunk size 5,000; not process RSS |
| Duplicate-index size | 8.82 MiB logical SQLite pages; not guaranteed disk high-water usage |

The first flow's `Flow Bytes/s` and `Flow Packets/s` values parsed as numeric
predictors. No label outside `BENIGN` and `DDoS` was observed in this
single-file pilot. These are dataset-quality observations, not model evaluation
metrics. Measured pilot throughput projects to roughly 15 minutes per million
rows or 44 minutes per decimal GB; actual performance will vary with storage,
data shape, chunk size, and duplicate rate. The logical duplicate index was
about 41 bytes per scanned row in this pilot. Total full-dataset time/storage
cannot be estimated without the selected files' sizes and row counts.

## Binary baseline pipeline

`backend.ml.cicids2017_binary` implements a dataset-specific, non-production
baseline. It consumes records from this adapter rather than duplicating CSV
parsing. Only `BENIGN` and `DDoS` labels are accepted (case-insensitive,
trimmed); they map to `0` and `1`, respectively. Any other label aborts the
run. The source labels remain in the adapter records and their distribution is
stored in the model metadata.

The adapter removes exact full-row duplicates. For model input, all adapter
excluded target/context fields remain excluded, and normalized columns with a
`__duplicate_N` suffix are omitted. The pilot's two `Fwd Header Length` columns
were identical for all 225,745 source rows; the original column remains
available from the adapter, while the duplicate is left out of the model.
Therefore the adapter preserves 78 flow predictors and this baseline uses 77.

The feature matrix is numeric `float32`; missing values and non-finite numeric
values are represented as missing and median-imputed by a scikit-learn
`Pipeline`. The imputer is fitted only on the training partition. No scaler or
encoder is used: the verified feature schema is numeric, and Random Forest is
not scale-sensitive. The Random Forest has 100 trees, fixed seed 42, one
worker, and `class_weight="balanced"` computed during training. A
`DummyClassifier(strategy="most_frequent")` is the majority-class baseline.
No resampling, tuning, threshold optimization, or test-guided feature selection
is performed.

The initial split is two-stage stratified random sampling: 70% train, then split
the remaining 30% evenly between validation and test. Seeds are 42 for the
first split and 43 for the validation/test split. Validation and test are
evaluation-only. The pilot lacks timestamps and capture IDs in the rows, so
these are not chronological or capture-aware partitions. The adapter removes
exact full-row duplicates, but near-duplicate leakage can remain across random
partitions.

Run the pilot baseline from the repository root:

```powershell
python -m backend.ml.cicids2017_binary "D:\projects\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
```

By default, the model bundle is written to
`backend/ml/artifacts/cicids2017/binary/v1/model.joblib`. Existing targets are
never overwritten. The bundle contains preprocessing, classifier, feature
names, checksum, split configuration, class mapping, and evaluation metadata;
the raw CSV is not included. The model is not part of the general `/detect`
pipeline. A separate staging-only `/cicids2017/predict` API can be enabled by
setting `CICIDS2017_MODEL_PATH`; it loads the configured model once per worker
at startup and fails startup if the artifact is invalid. With the variable
unset, inference and `/cicids2017/ready` return 503 and existing detection
remains unchanged. Point a staging service's model readiness probe at
`/cicids2017/ready`; the existing `/health` endpoint checks core/database
health and does not assert that this optional model is enabled.
Requests require exactly the model's 77 feature names, finite numeric values,
and 1–1000 rows. Calls require an Auth0 access token for the configured
audience with the `cicids2017:predict` permission. The model artifact does not
need to be packaged in public Git. In staging, configure the backend-only
`CICIDS2017_MODEL_URL` and optional `CICIDS2017_MODEL_TOKEN`; the service
downloads and verifies the artifact into the persistent `CICIDS2017_MODEL_PATH`
cache before loading it. Hosted use additionally requires the backend-only
`CICIDS2017_MODEL_HOSTED_USE_APPROVED=true` setting; it defaults to disabled
outside local development. Hosted-use approval does not establish public
redistribution rights, which remain unverified for this dataset-derived
artifact.

### Pilot baseline results

Dataset checksum (SHA-256):
`6ff1580f5f81c0ae28a26f7631721018577f5f7c5e0feac28b795fcfe7b411ee`.

| Partition | Total | BENIGN (0) | DDoS (1) |
|---|---:|---:|---:|
| Train | 156,178 | 66,567 | 89,611 |
| Validation | 33,467 | 14,264 | 19,203 |
| Test | 33,467 | 14,265 | 19,202 |

Test-set results (DDoS is the positive class):

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | FP | FN | Inference ms/row |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Random Forest | 0.999851 | 1.000000 | 0.999740 | 0.999870 | 0.9999997 | 0.9999998 | 0.000000 | 0 | 5 | 0.01675 |
| Majority Dummy | 0.573759 | 0.573759 | 1.000000 | 0.729158 | 0.500000 | 0.573759 | 1.000000 | 14,265 | 0 | 0.00139 |

Confusion matrices use actual rows and predicted columns in `[BENIGN, DDoS]`
order. Random Forest: `[[14265, 0], [5, 19197]]`. Dummy:
`[[0, 14265], [0, 19202]]`. Random Forest per-class test metrics: BENIGN
precision 0.999650, recall 1.000000, F1 0.999825; DDoS precision 1.000000,
recall 0.999740, F1 0.999870. The Dummy predicts every row as DDoS: it misses
no DDoS cases but flags all benign records, illustrating how false positives
can overwhelm analysts; the Random Forest had no false positives in this
random test partition but missed five DDoS flows. Inference timing is a single
measured test-batch run and is not a service-level latency guarantee.

These are empirical results from one pilot file with one attack family and a
random split, not evidence of production readiness or generalization. The
exceptionally strong random-split results may reflect flow similarity within
this capture; near-duplicate group isolation was not applied. The model must
be validated on distinct captures/days and representative attack families,
using provenance-aware partitions where available. Detection performance,
threshold behavior, operational false-positive burden, and deployment
integration remain unvalidated. CIC-IDS2017 must remain separate from
CSE-CIC-IDS2018 and BCCC-CSE-CIC-IDS2018 until schema, labels, and provenance
compatibility are demonstrated.

### Local staging API latency check

Reproduce the local-only benchmark from the repository root:

```powershell
python -m backend.ml.benchmark_cicids2017_inference --dataset "D:\projects\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv" --artifact "backend\ml\artifacts\cicids2017\binary\v1\model.joblib" --repetitions 200
```

The measured host was Windows 11, Python 3.14.2, NumPy 2.3.5,
scikit-learn 1.8.0, 8 logical CPUs, and about 7.7 GiB visible RAM. Inputs were
1,000 finite records parsed from the beginning of the Friday pilot; CSV parsing
and feature extraction were excluded from request timings. Each batch was
warmed 20 times. The ASGI `TestClient` measurements include request validation,
feature mapping, model inference, response serialization, and in-process HTTP
handling, but exclude sockets, TLS, a reverse proxy, and hosting overhead.

Preprocessing and estimator timing are measured independently, with 200
repetitions per batch. Estimator timing includes `predict` and `predict_proba`.

| Stage | Batch rows | p50 ms | p95 ms | p99 ms | Mean ms | Max ms |
|---|---:|---:|---:|---:|---:|---:|
| Preprocessing | 1 | 0.020 | 0.020 | 0.024 | 0.020 | 0.054 |
| Preprocessing | 10 | 0.337 | 0.453 | 0.580 | 0.315 | 0.939 |
| Preprocessing | 100 | 1.977 | 3.690 | 4.237 | 2.316 | 4.862 |
| Preprocessing | 1,000 | 22.351 | 29.636 | 33.951 | 23.187 | 40.198 |
| Estimator | 1 | 16.700 | 21.921 | 24.740 | 17.160 | 28.485 |
| Estimator | 10 | 16.233 | 23.529 | 26.265 | 17.086 | 28.535 |
| Estimator | 100 | 17.345 | 23.858 | 29.641 | 18.165 | 31.751 |
| Estimator | 1,000 | 25.635 | 33.040 | 39.307 | 26.116 | 46.746 |

| Batch rows | Repetitions | p50 ms | p95 ms | p99 ms | Mean ms | Max ms | Predictions/s |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 200 | 20.501 | 27.232 | 31.426 | 21.312 | 34.192 | 46.92 |
| 10 | 200 | 21.373 | 27.630 | 31.668 | 22.090 | 79.701 | 452.70 |
| 100 | 100 | 35.056 | 50.315 | 55.583 | 36.922 | 55.815 | 2,708.40 |
| 1,000 | 20 | 152.592 | 197.517 | 225.842 | 161.224 | 232.923 | 6,202.55 |

Model deserialization took 32.8 ms on its first measured load and 32.5 ms
median over six subsequent loads (imports excluded). Full fresh-process Python
startup, app imports, model loading, and lifespan initialization took 7.475 s
median across three runs (p95 7.743 s, p99 7.767 s). The in-process lifespan
itself took 174 ms.

The benchmark process working set was 248.4 MB before app lifespan startup,
251.0 MB after startup, and 293.5 MB after the request/concurrency tests. Peak
working set was 324.6 MB. These are benchmark-process readings, not isolated
production-worker measurements.

Twenty, 80, and 160 single-row requests were run with one, four, and eight
concurrent clients. Throughput was 46.90, 35.71, and 33.92 predictions/s;
eight-way p95 latency was 322.643 ms. The concurrent run emitted a
scikit-learn/joblib configuration-propagation warning, but all requests
succeeded. This local in-process run did not show
throughput scaling; hosting-specific load testing is required before use.

The artifact records scikit-learn 1.8.0 and NumPy 2.3.5; those versions are
pinned in `requirements.txt` to keep deployment loading aligned with the
tested artifact runtime. The current Render blueprint targets Python 3.11,
which was not available in this local benchmark environment; model loading
must still be verified in the actual staging image.

The Friday pilot's source provenance remains unverified against an official
CIC archive, and no independent-capture evaluation has been completed. This
endpoint is therefore an integration/staging surface only, not a basis for
production detection decisions.
