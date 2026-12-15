import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest

from backend.ml.lazy import LazyService


REPOSITORY_ROOT = Path(__file__).resolve().parents[2]


def _run_isolated_python(source: str) -> subprocess.CompletedProcess[str]:
    environment = os.environ.copy()
    environment["PYTHON_DOTENV_DISABLED"] = "true"
    environment["SENTINEL_ENV"] = "development"
    return subprocess.run(
        [sys.executable, "-c", source],
        cwd=REPOSITORY_ROOT,
        env=environment,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_main_import_does_not_initialize_heavy_services():
    result = _run_isolated_python(
        """
import sys
import backend.app.main

assert 'numpy' not in sys.modules
assert 'sklearn' not in sys.modules
assert 'shap' not in sys.modules
assert 'backend.ml.anomaly_detector' not in sys.modules
assert 'backend.ml.cicids2017_binary' not in sys.modules
assert not backend.app.main.default_detection_service.is_initialized
assert not backend.app.main.default_explain_service.is_initialized
"""
    )

    assert result.returncode == 0, result.stderr


def test_detection_service_initializes_on_first_use():
    result = _run_isolated_python(
        """
import sys
import backend.app.main

assert not backend.app.main.default_detection_service.is_initialized
models = backend.app.main.default_detection_service.list_models()
assert models
assert backend.app.main.default_detection_service.is_initialized
assert 'sklearn' in sys.modules
"""
    )

    assert result.returncode == 0, result.stderr


def test_explain_service_initializes_on_first_use_without_importing_shap():
    result = _run_isolated_python(
        """
import sys
import backend.app.main

assert not backend.app.main.default_explain_service.is_initialized
service = backend.app.main.default_explain_service.get()
assert service is not None
assert backend.app.main.default_explain_service.is_initialized
assert 'shap' not in sys.modules
"""
    )

    assert result.returncode == 0, result.stderr


def test_concurrent_lazy_initialization_creates_one_instance():
    calls = 0
    calls_lock = Barrier(8)

    def factory():
        nonlocal calls
        calls += 1
        return object()

    service = LazyService(factory, "concurrent test service")

    def initialize():
        calls_lock.wait()
        return service.get()

    with ThreadPoolExecutor(max_workers=8) as executor:
        instances = list(executor.map(lambda _: initialize(), range(8)))

    assert calls == 1
    assert len({id(instance) for instance in instances}) == 1


def test_lazy_initialization_failure_is_explicit_and_not_replaced():
    calls = 0

    def factory():
        nonlocal calls
        calls += 1
        raise ValueError("model initialization failed")

    service = LazyService(factory, "failing test service")

    with pytest.raises(ValueError, match="model initialization failed"):
        service.get()
    with pytest.raises(RuntimeError, match="failing test service initialization failed"):
        service.get()

    assert calls == 1
    assert not service.is_initialized
