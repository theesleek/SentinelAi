"""Reproducible, local-only benchmark for the CIC-IDS2017 inference API."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import logging
import math
import os
import platform
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

import numpy as np
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

from backend.ml.cicids2017 import CICIDS2017Adapter
from backend.ml.cicids2017_binary import (
    DEFAULT_ARTIFACT_PATH,
    _predictor_rows_to_matrix,
    load_cicids2017_binary_model,
)


DEFAULT_DATASET_PATH = Path(
    r"D:\projects\Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)
SAMPLE_SIZE = 1_000
WARMUP_REQUESTS = 20
BENCHMARK_AUTH0_DOMAIN = "sentinelai-benchmark.invalid"
BENCHMARK_AUTH0_AUDIENCE = "https://api.sentinelai-benchmark.invalid"
BENCHMARK_PERMISSIONS = ["cicids2017:predict"]


class _StaticSigningKey:
    def __init__(self, key):
        self.key = key


class _StaticJwksClient:
    def __init__(self, public_key):
        self.public_key = public_key

    def get_signing_key_from_jwt(self, _token):
        return _StaticSigningKey(self.public_key)


class _ProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _process_memory() -> dict[str, float | None]:
    if os.name == "nt":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        psapi.GetProcessMemoryInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(_ProcessMemoryCounters),
            ctypes.c_ulong,
        ]
        psapi.GetProcessMemoryInfo.restype = ctypes.c_int
        counters = _ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(counters)
        if not psapi.GetProcessMemoryInfo(
            kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
        ):
            raise OSError(ctypes.get_last_error(), "Unable to read process memory.")
        return {
            "working_set_mb": counters.WorkingSetSize / 1_048_576,
            "peak_working_set_mb": counters.PeakWorkingSetSize / 1_048_576,
        }

    statm_path = Path("/proc/self/statm")
    if statm_path.exists():
        resident_pages = int(statm_path.read_text(encoding="ascii").split()[1])
        page_size = os.sysconf("SC_PAGE_SIZE")
        return {
            "working_set_mb": resident_pages * page_size / 1_048_576,
            "peak_working_set_mb": None,
        }

    return {"working_set_mb": None, "peak_working_set_mb": None}


def _latency_summary(samples: list[float]) -> dict[str, float]:
    milliseconds = np.asarray(samples, dtype=np.float64) * 1_000
    return {
        "p50_ms": float(np.percentile(milliseconds, 50)),
        "p95_ms": float(np.percentile(milliseconds, 95)),
        "p99_ms": float(np.percentile(milliseconds, 99)),
        "mean_ms": float(milliseconds.mean()),
        "max_ms": float(milliseconds.max()),
    }


def _measure(
    operation: Callable[[], Any],
    repetitions: int,
) -> tuple[dict[str, float], float]:
    samples = []
    for _ in range(repetitions):
        started = time.perf_counter()
        operation()
        samples.append(time.perf_counter() - started)
    return _latency_summary(samples), repetitions / sum(samples)


def _representative_rows(
    dataset_path: Path,
    feature_names: list[str],
) -> list[dict[str, float]]:
    adapter = CICIDS2017Adapter()
    chunks = adapter.iter_chunks(dataset_path, chunk_size=2_000)
    rows: list[dict[str, float]] = []
    try:
        for chunk in chunks:
            for record in chunk.records:
                row = {
                    name: record.predictors.get(name)
                    for name in feature_names
                }
                if all(
                    isinstance(value, (int, float))
                    and not isinstance(value, bool)
                    and math.isfinite(float(value))
                    for value in row.values()
                ):
                    rows.append(
                        {name: float(value) for name, value in row.items()}
                    )
                    if len(rows) == SAMPLE_SIZE:
                        return rows
    finally:
        chunks.close()
    raise ValueError(
        f"Only {len(rows)} finite CIC-IDS2017 records were available; "
        f"{SAMPLE_SIZE} are required."
    )


def _api_benchmark(
    dataset_path: Path,
    artifact_path: Path,
    repetitions: int,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="sentinelai-cic-benchmark-") as temp_dir:
        temporary_path = Path(temp_dir)
        os.environ["SENTINEL_ENV"] = "staging"
        os.environ["AUTH0_DOMAIN"] = BENCHMARK_AUTH0_DOMAIN
        os.environ["AUTH0_AUDIENCE"] = BENCHMARK_AUTH0_AUDIENCE
        os.environ["ALLOWED_ORIGINS"] = "https://sentinelai-benchmark.invalid"
        os.environ["SENTINEL_DB_PATH"] = str(temporary_path / "benchmark.db")
        os.environ["SENTINEL_DATA_ISOLATION_MODE"] = "tenant"
        os.environ["SENTINEL_TENANT_DB_DIR"] = str(temporary_path / "tenants")
        os.environ["SENTINEL_REPORTS_DIR"] = str(temporary_path / "reports")
        os.environ["CICIDS2017_MODEL_PATH"] = str(artifact_path.resolve())

        from fastapi.testclient import TestClient

        from backend.app import auth as auth_module
        from backend.app.main import app

        artifact_digest = hashlib.sha256()
        with artifact_path.open("rb") as artifact_file:
            for block in iter(lambda: artifact_file.read(1024 * 1024), b""):
                artifact_digest.update(block)
        os.environ["CICIDS2017_MODEL_SHA256"] = artifact_digest.hexdigest()

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        auth_module.get_jwks_client = lambda _issuer: _StaticJwksClient(
            private_key.public_key()
        )
        now = int(time.time())
        benchmark_token = jwt.encode(
            {
                "iss": f"https://{BENCHMARK_AUTH0_DOMAIN}/",
                "aud": BENCHMARK_AUTH0_AUDIENCE,
                "sub": "benchmark|local",
                "iat": now,
                "exp": now + 3600,
                "permissions": BENCHMARK_PERMISSIONS,
            },
            private_key,
            algorithm="RS256",
            headers={"kid": "local-benchmark"},
        )
        records = _representative_rows(
            dataset_path,
            load_cicids2017_binary_model(artifact_path).feature_names,
        )
        memory_before_startup = _process_memory()
        startup_started = time.perf_counter()
        with TestClient(
            app,
            headers={"Authorization": f"Bearer {benchmark_token}"},
        ) as client:
            startup_seconds = time.perf_counter() - startup_started
            model = app.state.cicids2017_model
            memory_after_lifespan = _process_memory()

            def post_prediction(batch: list[dict[str, float]]) -> None:
                response = client.post(
                    "/cicids2017/predict",
                    json={"rows": batch},
                )
                if response.status_code != 200:
                    raise RuntimeError(
                        f"Prediction API returned {response.status_code}: "
                        f"{response.text[:200]}"
                    )

            if client.get("/health").status_code != 200:
                raise RuntimeError("The local application health check failed.")
            if client.get("/cicids2017/ready").status_code != 200:
                raise RuntimeError("The CIC-IDS2017 model is not ready.")

            batch_results = {}
            for batch_size, batch_repetitions in (
                (1, repetitions),
                (10, repetitions),
                (100, max(20, repetitions // 2)),
                (1_000, max(10, repetitions // 10)),
            ):
                batch = records[:batch_size]
                for _ in range(WARMUP_REQUESTS):
                    post_prediction(batch)
                latency, requests_per_second = _measure(
                    lambda: post_prediction(batch),
                    batch_repetitions,
                )
                batch_results[str(batch_size)] = {
                    "repetitions": batch_repetitions,
                    "latency": latency,
                    "predictions_per_second": (
                        batch_size * requests_per_second
                    ),
                }

            concurrency_results = {}
            for worker_count in (1, 4, 8):
                request_count = worker_count * 20

                def post_one(_: int) -> float:
                    started = time.perf_counter()
                    post_prediction(records[:1])
                    return time.perf_counter() - started

                started = time.perf_counter()
                with ThreadPoolExecutor(max_workers=worker_count) as executor:
                    concurrent_samples = list(
                        executor.map(post_one, range(request_count))
                    )
                elapsed = time.perf_counter() - started
                concurrency_results[str(worker_count)] = {
                    "requests": request_count,
                    "elapsed_seconds": elapsed,
                    "request_latency": _latency_summary(concurrent_samples),
                    "throughput_predictions_per_second": (
                        request_count / elapsed
                    ),
                    "errors": 0,
                }

            memory_after_requests = _process_memory()
            startup_probe = """
import asyncio
from backend.app.main import app

async def start_and_stop():
    async with app.router.lifespan_context(app):
        pass

asyncio.run(start_and_stop())
"""
            cold_start_samples = []
            project_root = Path(__file__).resolve().parents[2]
            for index in range(3):
                child_env = os.environ.copy()
                child_env["SENTINEL_DB_PATH"] = str(
                    temporary_path / f"cold-start-{index}.db"
                )
                child_env["SENTINEL_REPORTS_DIR"] = str(
                    temporary_path / f"cold-reports-{index}"
                )
                started = time.perf_counter()
                subprocess.run(
                    [sys.executable, "-c", startup_probe],
                    cwd=project_root,
                    env=child_env,
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                cold_start_samples.append(time.perf_counter() - started)

            return {
                "cold_process_startup": {
                    "latency": _latency_summary(cold_start_samples),
                    "repetitions": len(cold_start_samples),
                    "includes_python_startup_imports_model_load_and_lifespan": True,
                },
                "startup": {
                    "lifespan_seconds_imports_excluded": startup_seconds,
                    "memory_before_lifespan": memory_before_startup,
                    "memory_after_lifespan": memory_after_lifespan,
                    "memory_after_requests": memory_after_requests,
                },
                "batch_api": batch_results,
                "concurrency": concurrency_results,
                "feature_count": len(model.feature_names),
                "sample_count": len(records),
            }


def run_benchmark(
    dataset_path: Path,
    artifact_path: Path,
    repetitions: int,
) -> dict[str, Any]:
    if not dataset_path.is_file():
        raise FileNotFoundError(f"CIC-IDS2017 CSV not found: {dataset_path}")
    if not artifact_path.is_file():
        raise FileNotFoundError(
            f"CIC-IDS2017 model artifact not found: {artifact_path}"
        )
    if repetitions < 20:
        raise ValueError("At least 20 repetitions are required.")

    memory_before_model = _process_memory()
    model_load_samples = []
    for _ in range(7):
        started = time.perf_counter()
        model = load_cicids2017_binary_model(artifact_path)
        model_load_samples.append(time.perf_counter() - started)
        del model

    model = load_cicids2017_binary_model(artifact_path)
    rows = _representative_rows(dataset_path, model.feature_names)
    direct_results = {}
    for batch_size in (1, 10, 100, 1_000):
        batch = rows[:batch_size]
        matrix = _predictor_rows_to_matrix(batch, model.feature_names)
        for _ in range(WARMUP_REQUESTS):
            _predictor_rows_to_matrix(batch, model.feature_names)
            model.estimator.predict(matrix)
            model.estimator.predict_proba(matrix)
            model.predict(batch)

        preprocessing, preprocessing_rows_per_second = _measure(
            lambda: _predictor_rows_to_matrix(batch, model.feature_names),
            repetitions,
        )
        estimator_inference, estimator_predictions_per_second = _measure(
            lambda: (
                model.estimator.predict(matrix),
                model.estimator.predict_proba(matrix),
            ),
            repetitions,
        )
        wrapper_prediction, wrapper_predictions_per_second = _measure(
            lambda: model.predict(batch),
            repetitions,
        )
        direct_results[str(batch_size)] = {
            "preprocessing_latency": preprocessing,
            "preprocessing_rows_per_second": (
                batch_size * preprocessing_rows_per_second
            ),
            "estimator_predict_plus_probability_latency": estimator_inference,
            "estimator_predictions_per_second": (
                batch_size * estimator_predictions_per_second
            ),
            "model_wrapper_latency": wrapper_prediction,
            "model_wrapper_predictions_per_second": (
                batch_size * wrapper_predictions_per_second
            ),
        }

    api_results = _api_benchmark(dataset_path, artifact_path, repetitions)
    return {
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "processor": platform.processor(),
            "logical_cpus": os.cpu_count(),
            "numpy": np.__version__,
            "scikit_learn": __import__("sklearn").__version__,
            "dataset": str(dataset_path.resolve()),
            "model_artifact": str(artifact_path.resolve()),
            "model_artifact_size_bytes": artifact_path.stat().st_size,
            "model_feature_count": len(model.feature_names),
            "warmup_per_batch": WARMUP_REQUESTS,
            "direct_repetitions_per_batch": repetitions,
            "benchmark_scope": (
                "Local API uses ASGI TestClient; no socket, TLS, proxy, "
                "feature extraction, or hosting overhead."
            ),
        },
        "model_loading": {
            "first_load_seconds_imports_excluded": model_load_samples[0],
            "subsequent_load_latency": _latency_summary(model_load_samples[1:]),
            "subsequent_load_repetitions": len(model_load_samples) - 1,
            "memory_before_model_load": memory_before_model,
            "memory_after_lifespan": api_results["startup"][
                "memory_after_lifespan"
            ],
            "memory_after_api_requests": api_results["startup"][
                "memory_after_requests"
            ],
        },
        "direct_model": direct_results,
        "api": api_results,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET_PATH)
    parser.add_argument("--artifact", type=Path, default=DEFAULT_ARTIFACT_PATH)
    parser.add_argument("--repetitions", type=int, default=200)
    args = parser.parse_args()

    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    print(
        json.dumps(
            run_benchmark(args.dataset, args.artifact, args.repetitions),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
