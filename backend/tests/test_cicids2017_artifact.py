import hashlib
import logging
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import requests

from backend.ml import cicids2017_binary
from backend.ml.cicids2017_artifact import (
    ArtifactPreparationError,
    _validate_artifact_url,
    prepare_cicids2017_artifact,
)


class FakeResponse:
    def __init__(self, content=b"model", status_code=200, chunks=None):
        self.content = content
        self.status_code = status_code
        self.headers = {"Content-Length": str(len(content))}
        self.chunks = chunks if chunks is not None else [content]

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def iter_content(self, chunk_size):
        yield from self.chunks


class ValidModel:
    feature_names = [f"feature_{index}" for index in range(77)]
    metadata = {
        "feature_names": feature_names,
        "class_mapping": {"BENIGN": 0, "DDoS": 1},
        "model_version": "cicids2017-binary-v1",
    }


def configure(monkeypatch, tmp_path, content=b"model", url="https://private.invalid/model"):
    path = tmp_path / "models" / "model.joblib"
    monkeypatch.setenv("CICIDS2017_MODEL_PATH", str(path))
    monkeypatch.setenv("CICIDS2017_MODEL_SHA256", hashlib.sha256(content).hexdigest())
    monkeypatch.setenv("CICIDS2017_MODEL_URL", url)
    monkeypatch.setenv("CICIDS2017_MODEL_TOKEN", "test-token-not-for-logs")
    monkeypatch.setenv("CICIDS2017_MODEL_ALLOWED_HOSTS", "private.invalid")
    monkeypatch.setenv("CICIDS2017_MODEL_MAX_BYTES", "1024")
    return path


def test_valid_cache_is_reused_without_download(monkeypatch, tmp_path):
    content = b"cached-model"
    path = configure(monkeypatch, tmp_path, content)
    path.parent.mkdir()
    path.write_bytes(content)
    monkeypatch.setattr(cicids2017_binary, "load_cicids2017_binary_model", lambda _: ValidModel())
    download = monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", lambda *a, **k: pytest.fail("downloaded"))

    prepared_path, model = prepare_cicids2017_artifact()

    assert prepared_path == path
    assert isinstance(model, ValidModel)


def test_missing_cache_downloads_and_validates_atomically(monkeypatch, tmp_path):
    content = b"downloaded-model"
    path = configure(monkeypatch, tmp_path, content)
    monkeypatch.setattr(cicids2017_binary, "load_cicids2017_binary_model", lambda _: ValidModel())
    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", lambda *a, **k: FakeResponse(content))

    prepared_path, _ = prepare_cicids2017_artifact()

    assert prepared_path == path
    assert path.read_bytes() == content
    assert list(path.parent.glob("*.tmp")) == []


def test_bad_checksum_does_not_replace_existing_cache(monkeypatch, tmp_path):
    existing = b"known-good-existing"
    content = b"bad-download"
    path = configure(monkeypatch, tmp_path, b"expected-download")
    path.parent.mkdir()
    path.write_bytes(existing)
    monkeypatch.setattr(cicids2017_binary, "load_cicids2017_binary_model", lambda _: ValidModel())
    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", lambda *a, **k: FakeResponse(content))

    with pytest.raises(ArtifactPreparationError, match="SHA-256 does not match"):
        prepare_cicids2017_artifact()

    assert path.read_bytes() == existing
    assert list(path.parent.glob("*.tmp")) == []


@pytest.mark.parametrize("status_code", [404, 401])
def test_http_client_errors_fail_without_retry(monkeypatch, tmp_path, status_code):
    path = configure(monkeypatch, tmp_path)
    calls = []

    def get(*args, **kwargs):
        calls.append(1)
        return FakeResponse(status_code=status_code)

    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", get)
    with pytest.raises(ArtifactPreparationError, match="download was rejected"):
        prepare_cicids2017_artifact()
    assert len(calls) == 1


def test_transient_server_errors_retry(monkeypatch, tmp_path):
    content = b"retry-model"
    path = configure(monkeypatch, tmp_path, content)
    calls = []
    monkeypatch.setattr(cicids2017_binary, "load_cicids2017_binary_model", lambda _: ValidModel())

    def get(*args, **kwargs):
        calls.append(1)
        return FakeResponse(status_code=503 if len(calls) < 3 else 200, content=content)

    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", get)
    prepare_cicids2017_artifact()
    assert len(calls) == 3


def test_timeout_retries_and_cleans_temporary_file(monkeypatch, tmp_path):
    path = configure(monkeypatch, tmp_path)
    calls = []

    def get(*args, **kwargs):
        calls.append(1)
        raise requests.Timeout("private endpoint timeout")

    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", get)
    with pytest.raises(ArtifactPreparationError, match="failed after bounded retries"):
        prepare_cicids2017_artifact()
    assert len(calls) == 3
    assert not path.exists()
    assert list(path.parent.glob("*.tmp")) == [] if path.parent.exists() else True


def test_size_limit_rejects_stream_and_preserves_existing(monkeypatch, tmp_path):
    existing = b"existing"
    content = b"too-large"
    path = configure(monkeypatch, tmp_path, content)
    path.parent.mkdir()
    path.write_bytes(existing)
    monkeypatch.setenv("CICIDS2017_MODEL_MAX_BYTES", "3")
    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", lambda *a, **k: FakeResponse(content))

    with pytest.raises(ArtifactPreparationError, match="size limit"):
        prepare_cicids2017_artifact()
    assert path.read_bytes() == existing
    assert list(path.parent.glob("*.tmp")) == []


def test_empty_download_is_rejected(monkeypatch, tmp_path):
    path = configure(monkeypatch, tmp_path, b"")
    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", lambda *a, **k: FakeResponse(b""))

    with pytest.raises(ArtifactPreparationError, match="empty"):
        prepare_cicids2017_artifact()
    assert not path.exists()


def test_invalid_cached_model_is_not_reused(monkeypatch, tmp_path):
    content = b"invalid-model"
    path = configure(monkeypatch, tmp_path, content, url="")
    path.parent.mkdir()
    path.write_bytes(content)
    monkeypatch.setattr(cicids2017_binary, "load_cicids2017_binary_model", lambda _: ValidModel())
    monkeypatch.setattr(
        "backend.ml.cicids2017_artifact.validate_cicids2017_artifact",
        lambda _: (_ for _ in ()).throw(ArtifactPreparationError("invalid model")),
    )

    with pytest.raises(ArtifactPreparationError, match="missing or invalid"):
        prepare_cicids2017_artifact()


def test_invalid_download_model_is_rejected(monkeypatch, tmp_path):
    content = b"invalid-model"
    path = configure(monkeypatch, tmp_path, content)
    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", lambda *a, **k: FakeResponse(content))
    monkeypatch.setattr(
        "backend.ml.cicids2017_artifact.validate_cicids2017_artifact",
        lambda _: (_ for _ in ()).throw(ArtifactPreparationError("invalid model")),
    )

    with pytest.raises(ArtifactPreparationError, match="invalid model"):
        prepare_cicids2017_artifact()
    assert not path.exists()
    assert list(path.parent.glob("*.tmp")) == []


def test_missing_configuration_is_safe(monkeypatch):
    monkeypatch.delenv("CICIDS2017_MODEL_PATH", raising=False)
    monkeypatch.delenv("CICIDS2017_MODEL_URL", raising=False)
    monkeypatch.delenv("CICIDS2017_MODEL_SHA256", raising=False)
    assert prepare_cicids2017_artifact() == (None, None)


def test_hosted_use_is_disabled_by_default(monkeypatch, tmp_path):
    content = b"hosted-model"
    path = configure(monkeypatch, tmp_path, content)
    path.parent.mkdir()
    path.write_bytes(content)
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.delenv("CICIDS2017_MODEL_HOSTED_USE_APPROVED", raising=False)
    monkeypatch.setattr(
        "backend.ml.cicids2017_artifact.requests.get",
        lambda *args, **kwargs: pytest.fail("hosted download must be gated"),
    )

    with pytest.raises(ArtifactPreparationError, match="hosted use is not approved"):
        prepare_cicids2017_artifact()


@pytest.mark.parametrize("value", ["", "yes", "1", "on", "approved", "false"])
def test_ambiguous_hosted_use_values_are_rejected(monkeypatch, tmp_path, value):
    configure(monkeypatch, tmp_path, b"hosted-model")
    monkeypatch.setenv("SENTINEL_ENV", "production")
    monkeypatch.setenv("CICIDS2017_MODEL_HOSTED_USE_APPROVED", value)

    with pytest.raises(ArtifactPreparationError, match="hosted use is not approved"):
        prepare_cicids2017_artifact()


def test_hosted_use_accepts_case_and_surrounding_whitespace_only_for_true(
    monkeypatch, tmp_path
):
    content = b"approved-normalized-model"
    path = configure(monkeypatch, tmp_path, content)
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("CICIDS2017_MODEL_HOSTED_USE_APPROVED", "  TRUE ")
    monkeypatch.setattr(cicids2017_binary, "load_cicids2017_binary_model", lambda _: ValidModel())
    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", lambda *a, **k: FakeResponse(content))

    prepared_path, _ = prepare_cicids2017_artifact()

    assert prepared_path == path


def test_hosted_use_requires_explicit_approval(monkeypatch, tmp_path):
    content = b"approved-hosted-model"
    path = configure(monkeypatch, tmp_path, content)
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("CICIDS2017_MODEL_HOSTED_USE_APPROVED", "true")
    monkeypatch.setattr(cicids2017_binary, "load_cicids2017_binary_model", lambda _: ValidModel())
    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", lambda *a, **k: FakeResponse(content))

    prepared_path, _ = prepare_cicids2017_artifact()

    assert prepared_path == path
    assert path.read_bytes() == content


def test_url_without_path_is_rejected(monkeypatch):
    monkeypatch.setenv("CICIDS2017_MODEL_URL", "https://private.invalid/model")
    monkeypatch.delenv("CICIDS2017_MODEL_PATH", raising=False)
    with pytest.raises(ArtifactPreparationError, match="MODEL_PATH"):
        prepare_cicids2017_artifact()


def test_concurrent_prepare_downloads_once(monkeypatch, tmp_path):
    content = b"concurrent-model"
    path = configure(monkeypatch, tmp_path, content)
    calls = []
    monkeypatch.setattr(cicids2017_binary, "load_cicids2017_binary_model", lambda _: ValidModel())

    def get(*args, **kwargs):
        calls.append(1)
        return FakeResponse(content)

    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", get)
    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(lambda _: prepare_cicids2017_artifact(), range(4)))

    assert len(calls) == 1
    assert all(result[0] == path for result in results)


def test_download_logs_do_not_contain_url_or_token(monkeypatch, tmp_path, caplog):
    content = b"bad-log-model"
    path = configure(monkeypatch, tmp_path, content, url="https://private.invalid/signed?secret=redact-me")
    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", lambda *a, **k: FakeResponse(b"wrong"))
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(ArtifactPreparationError):
            prepare_cicids2017_artifact()
    assert "private.invalid" not in caplog.text
    assert "redact-me" not in caplog.text
    assert "test-token-not-for-logs" not in caplog.text


@pytest.mark.parametrize(
    "url",
    [
        "http://private.invalid/model",
        "https://user:password@private.invalid/model",
        "https://private.invalid/model#fragment",
        "ftp://private.invalid/model",
        "https://private.invalid\\model",
    ],
)
def test_staging_rejects_insecure_or_ambiguous_urls(monkeypatch, url):
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("CICIDS2017_MODEL_ALLOWED_HOSTS", "private.invalid")
    with pytest.raises(ArtifactPreparationError):
        _validate_artifact_url(url)


def test_staging_requires_exact_allowlisted_https_host(monkeypatch):
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.setenv("CICIDS2017_MODEL_ALLOWED_HOSTS", "private.invalid")
    _validate_artifact_url("https://PRIVATE.INVALID./model")
    for url in (
        "https://private.invalid.attacker.example/model",
        "https://private.invalid.evil/model",
        "https://private.invalid:8443/model",
        "https://127.0.0.1/model",
        "https://localhost/model",
        "https://metadata.internal/model",
    ):
        with pytest.raises(ArtifactPreparationError):
            _validate_artifact_url(url)


def test_staging_requires_allowlist(monkeypatch):
    monkeypatch.setenv("SENTINEL_ENV", "staging")
    monkeypatch.delenv("CICIDS2017_MODEL_ALLOWED_HOSTS", raising=False)
    with pytest.raises(ArtifactPreparationError, match="ALLOW.*HOSTS"):
        _validate_artifact_url("https://private.invalid/model")


def test_development_allows_explicit_loopback_http(monkeypatch):
    monkeypatch.setenv("SENTINEL_ENV", "development")
    monkeypatch.delenv("CICIDS2017_MODEL_ALLOWED_HOSTS", raising=False)
    _validate_artifact_url("http://127.0.0.1:8000/model")
    _validate_artifact_url("http://localhost/model")


def test_redirects_are_disabled_and_token_is_sent_only_to_initial_request(
    monkeypatch, tmp_path
):
    content = b"redirect-model"
    path = configure(monkeypatch, tmp_path, content)
    captured = {}
    monkeypatch.setattr(cicids2017_binary, "load_cicids2017_binary_model", lambda _: ValidModel())

    def get(*args, **kwargs):
        captured.update(kwargs)
        return FakeResponse(content, status_code=302)

    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", get)
    with pytest.raises(ArtifactPreparationError, match="redirects are not permitted"):
        prepare_cicids2017_artifact()
    assert captured["allow_redirects"] is False
    assert captured["headers"]["Authorization"] == "Bearer test-token-not-for-logs"
    assert not path.exists()


def test_replace_failure_cleans_temp_and_preserves_existing(monkeypatch, tmp_path):
    existing = b"existing-model"
    content = b"replacement-model"
    path = configure(monkeypatch, tmp_path, content)
    path.parent.mkdir()
    path.write_bytes(existing)
    monkeypatch.setattr(cicids2017_binary, "load_cicids2017_binary_model", lambda _: ValidModel())
    monkeypatch.setattr("backend.ml.cicids2017_artifact.requests.get", lambda *a, **k: FakeResponse(content))
    monkeypatch.setattr(
        "backend.ml.cicids2017_artifact.os.replace",
        lambda *args, **kwargs: (_ for _ in ()).throw(OSError("replace failed")),
    )
    with pytest.raises(ArtifactPreparationError, match="failed after bounded retries"):
        prepare_cicids2017_artifact()
    assert path.read_bytes() == existing
    assert list(path.parent.glob("*.tmp")) == []


def test_symlink_cache_is_rejected(monkeypatch, tmp_path):
    target = tmp_path / "outside.joblib"
    target.write_bytes(b"outside")
    path = configure(monkeypatch, tmp_path, b"outside", url="")
    path.parent.mkdir(exist_ok=True)
    try:
        path.symlink_to(target)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable: {exc}")
    with pytest.raises(ArtifactPreparationError, match="symlink"):
        prepare_cicids2017_artifact()
