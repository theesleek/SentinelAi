"""Private, checksum-verified CIC-IDS2017 model artifact preparation."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import stat
import tempfile
import time
from pathlib import Path
from threading import RLock
from typing import Optional
import ipaddress
from urllib.parse import urlparse

import requests

logger = logging.getLogger("sentinelai-x.cicids2017-artifact")
_PREPARE_LOCK = RLock()
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_DEFAULT_MAX_BYTES = 20 * 1024 * 1024
_DEFAULT_TIMEOUT_SECONDS = 30.0
_DEFAULT_RETRIES = 2
_CHUNK_SIZE = 64 * 1024


class ArtifactPreparationError(RuntimeError):
    """Safe, non-secret error raised when the model cannot be prepared."""


def _expected_sha256() -> str:
    value = os.getenv("CICIDS2017_MODEL_SHA256", "").strip().lower()
    if not _SHA256_PATTERN.fullmatch(value):
        raise ArtifactPreparationError(
            "CICIDS2017_MODEL_SHA256 must be set to the model artifact SHA-256."
        )
    return value


def _max_bytes() -> int:
    raw = os.getenv("CICIDS2017_MODEL_MAX_BYTES", str(_DEFAULT_MAX_BYTES)).strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise ArtifactPreparationError(
            "CICIDS2017_MODEL_MAX_BYTES must be a positive integer."
        ) from exc
    if value < 1:
        raise ArtifactPreparationError(
            "CICIDS2017_MODEL_MAX_BYTES must be a positive integer."
        )
    return value


def _timeout_seconds() -> float:
    raw = os.getenv(
        "CICIDS2017_MODEL_DOWNLOAD_TIMEOUT_SECONDS",
        str(_DEFAULT_TIMEOUT_SECONDS),
    ).strip()
    try:
        value = float(raw)
    except ValueError as exc:
        raise ArtifactPreparationError(
            "CICIDS2017_MODEL_DOWNLOAD_TIMEOUT_SECONDS is invalid."
        ) from exc
    if value <= 0:
        raise ArtifactPreparationError(
            "CICIDS2017_MODEL_DOWNLOAD_TIMEOUT_SECONDS is invalid."
        )
    return value


def _retries() -> int:
    raw = os.getenv("CICIDS2017_MODEL_DOWNLOAD_RETRIES", str(_DEFAULT_RETRIES)).strip()
    try:
        value = int(raw)
    except ValueError as exc:
        raise ArtifactPreparationError(
            "CICIDS2017_MODEL_DOWNLOAD_RETRIES is invalid."
        ) from exc
    if value < 0 or value > 5:
        raise ArtifactPreparationError(
            "CICIDS2017_MODEL_DOWNLOAD_RETRIES must be between 0 and 5."
        )
    return value


def _normalize_hostname(hostname: str) -> str:
    value = hostname.rstrip(".").lower()
    try:
        return value.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ArtifactPreparationError("CICIDS2017_MODEL_URL has an invalid hostname.") from exc


def _is_loopback(hostname: str) -> bool:
    if hostname.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _is_forbidden_staging_host(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        lowered = hostname.lower()
        return (
            lowered == "localhost"
            or lowered.endswith(".localhost")
            or lowered.endswith(".local")
            or lowered.endswith(".internal")
        )


def _validate_artifact_url(url: str) -> None:
    if any(character.isspace() for character in url) or "\\" in url:
        raise ArtifactPreparationError("CICIDS2017_MODEL_URL is malformed.")
    parsed = urlparse(url)
    if parsed.scheme.casefold() not in {"http", "https"} or not parsed.netloc:
        raise ArtifactPreparationError("CICIDS2017_MODEL_URL must be an HTTP(S) artifact URL.")
    if parsed.username or parsed.password or parsed.fragment:
        raise ArtifactPreparationError(
            "CICIDS2017_MODEL_URL must not contain userinfo or fragments."
        )
    try:
        hostname = _normalize_hostname(parsed.hostname or "")
        parsed.port
    except ValueError as exc:
        raise ArtifactPreparationError("CICIDS2017_MODEL_URL has an invalid host or port.") from exc
    if not hostname:
        raise ArtifactPreparationError("CICIDS2017_MODEL_URL has an invalid hostname.")

    environment = os.getenv("SENTINEL_ENV", "development").strip().lower()
    if environment in {"staging", "production"}:
        if parsed.scheme.casefold() != "https":
            raise ArtifactPreparationError(
                "CICIDS2017_MODEL_URL must use HTTPS outside development."
            )
        if parsed.port not in (None, 443):
            raise ArtifactPreparationError(
                "CICIDS2017_MODEL_URL must use the default HTTPS port."
            )
        if _is_forbidden_staging_host(hostname):
            raise ArtifactPreparationError(
                "CICIDS2017_MODEL_URL host is not permitted for staging or production."
            )
        raw_hosts = os.getenv("CICIDS2017_MODEL_ALLOWED_HOSTS", "")
        allowed_hosts = set()
        for raw_host in raw_hosts.split(","):
            candidate = raw_host.strip()
            if not candidate:
                continue
            if any(character in candidate for character in "/:@?#"):
                raise ArtifactPreparationError(
                    "CICIDS2017_MODEL_ALLOWED_HOSTS contains an invalid hostname."
                )
            normalized = _normalize_hostname(candidate)
            if _is_forbidden_staging_host(normalized):
                raise ArtifactPreparationError(
                    "CICIDS2017_MODEL_ALLOWED_HOSTS contains a forbidden hostname."
                )
            allowed_hosts.add(normalized)
        if not allowed_hosts or hostname not in allowed_hosts:
            raise ArtifactPreparationError(
                "CICIDS2017_MODEL_URL host is not in CICIDS2017_MODEL_ALLOWED_HOSTS."
            )
    elif not _is_loopback(hostname):
        raw_hosts = os.getenv("CICIDS2017_MODEL_ALLOWED_HOSTS", "")
        allowed_hosts = {
            _normalize_hostname(candidate.strip())
            for candidate in raw_hosts.split(",")
            if candidate.strip()
        }
        if hostname not in allowed_hosts:
            raise ArtifactPreparationError(
                "Non-loopback CICIDS2017 model URLs require an explicit host allowlist."
            )


def _secure_cache_path(configured_path: str) -> Path:
    path = Path(configured_path).expanduser()
    if not path.is_absolute() or ".." in path.parts:
        raise ArtifactPreparationError("CICIDS2017_MODEL_PATH must be an absolute cache path.")
    configured_root = os.getenv("CICIDS2017_MODEL_CACHE_DIR", "").strip()
    root = Path(configured_root).expanduser() if configured_root else path.parent
    if not root.is_absolute() or ".." in root.parts:
        raise ArtifactPreparationError("CICIDS2017_MODEL_CACHE_DIR must be an absolute path.")
    root.mkdir(parents=True, exist_ok=True)
    root_real = Path(os.path.realpath(root))
    path_parent_real = Path(os.path.realpath(path.parent))
    try:
        if os.path.commonpath([str(root_real), str(path_parent_real)]) != str(root_real):
            raise ArtifactPreparationError("CICIDS2017 model cache path escapes its cache directory.")
    except ValueError as exc:
        raise ArtifactPreparationError("CICIDS2017 model cache path is invalid.") from exc
    if path.exists() and path.is_symlink():
        raise ArtifactPreparationError("CICIDS2017 model cache path must not be a symlink.")
    if path.parent.is_symlink():
        raise ArtifactPreparationError("CICIDS2017 model cache directory must not be a symlink.")
    return path


def _restrict_permissions(path: Path) -> None:
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        if os.name != "nt" and stat.S_IMODE(path.stat().st_mode) & 0o077:
            raise ArtifactPreparationError("CICIDS2017 model permissions are not restrictive.")
    except ArtifactPreparationError:
        raise
    except OSError as exc:
        raise ArtifactPreparationError("CICIDS2017 model permissions could not be restricted.") from exc


def validate_cicids2017_artifact(path: str | Path):
    """Load and validate the artifact against application-owned expectations."""
    from backend.ml import cicids2017_binary

    artifact = Path(path)
    try:
        model = cicids2017_binary.load_cicids2017_binary_model(artifact)
    except Exception as exc:
        raise ArtifactPreparationError(
            "CIC-IDS2017 model artifact failed validation."
        ) from exc

    if (
        len(model.feature_names) != 77
        or len(set(model.feature_names)) != 77
        or model.metadata.get("feature_names") != model.feature_names
        or model.metadata.get("class_mapping") != {"BENIGN": 0, "DDoS": 1}
    ):
        raise ArtifactPreparationError(
            "CIC-IDS2017 model artifact does not match the expected schema."
        )
    return model


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(_CHUNK_SIZE), b""):
            digest.update(block)
    return digest.hexdigest()


def _validate_cached(path: Path, expected_sha256: str):
    if not path.is_file() or path.stat().st_size == 0:
        return None
    if _sha256(path) != expected_sha256:
        return None
    try:
        _restrict_permissions(path)
        return validate_cicids2017_artifact(path)
    except ArtifactPreparationError:
        return None


def _download(path: Path, url: str, token: str, expected_sha256: str) -> None:
    _validate_artifact_url(url)
    maximum = _max_bytes()
    timeout = _timeout_seconds()
    retries = _retries()
    path.parent.mkdir(parents=True, exist_ok=True)
    for attempt in range(retries + 1):
        temporary_path: Optional[Path] = None
        try:
                headers = {"Authorization": f"Bearer {token}"} if token else {}
                with requests.get(
                    url,
                    headers=headers,
                    stream=True,
                    timeout=(timeout, timeout),
                    allow_redirects=False,
                ) as response:
                    if 300 <= response.status_code < 400:
                        raise ArtifactPreparationError(
                            "CIC-IDS2017 model redirects are not permitted."
                        )
                    if response.status_code >= 500 and attempt < retries:
                        raise requests.RequestException("transient artifact source failure")
                    if response.status_code >= 400:
                        raise ArtifactPreparationError(
                            "CIC-IDS2017 model download was rejected by the artifact source."
                        )

                    declared_size = response.headers.get("Content-Length")
                    if declared_size is not None:
                        try:
                            if int(declared_size) > maximum:
                                raise ArtifactPreparationError(
                                    "CIC-IDS2017 model artifact exceeds the configured size limit."
                                )
                        except ValueError as exc:
                            raise ArtifactPreparationError(
                                "CIC-IDS2017 model download returned an invalid size."
                            ) from exc

                    digest = hashlib.sha256()
                    total = 0
                    with tempfile.NamedTemporaryFile(
                        mode="wb", prefix=f".{path.name}.", suffix=".tmp",
                        dir=path.parent, delete=False,
                    ) as temporary_file:
                        temporary_path = Path(temporary_file.name)
                        for chunk in response.iter_content(chunk_size=_CHUNK_SIZE):
                            if not chunk:
                                continue
                            total += len(chunk)
                            if total > maximum:
                                raise ArtifactPreparationError(
                                    "CIC-IDS2017 model artifact exceeds the configured size limit."
                                )
                            digest.update(chunk)
                            temporary_file.write(chunk)
                        temporary_file.flush()
                        os.fsync(temporary_file.fileno())
                    _restrict_permissions(temporary_path)

                    if total == 0:
                        raise ArtifactPreparationError(
                            "CIC-IDS2017 model download was empty."
                        )
                    if digest.hexdigest() != expected_sha256:
                        raise ArtifactPreparationError(
                            "CICIDS2017 model artifact SHA-256 does not match."
                        )
                    validate_cicids2017_artifact(temporary_path)
                    os.replace(temporary_path, path)
                    temporary_path = None
                    return
        except ArtifactPreparationError:
            raise
        except (requests.RequestException, OSError) as exc:
            if attempt >= retries:
                raise ArtifactPreparationError(
                    "CIC-IDS2017 model download failed after bounded retries."
                ) from exc
            time.sleep(0.05 * (attempt + 1))
        finally:
            if temporary_path is not None:
                try:
                    temporary_path.unlink(missing_ok=True)
                except OSError:
                    logger.warning("Could not remove temporary CIC-IDS2017 artifact file.")


def prepare_cicids2017_artifact() -> tuple[Optional[Path], Optional[object]]:
    """Prepare the configured model, returning ``(path, model)`` or ``(None, None)``.

    No model configuration keeps local development disabled as before. Any
    partial model configuration fails closed without accepting an unchecked file.
    """
    configured_path = os.getenv("CICIDS2017_MODEL_PATH", "").strip()
    configured_url = os.getenv("CICIDS2017_MODEL_URL", "").strip()
    configured_token = os.getenv("CICIDS2017_MODEL_TOKEN", "")
    if not configured_path and not configured_url:
        return None, None
    environment = os.getenv("SENTINEL_ENV", "development").strip().lower()
    hosted_use_approved = (
        os.getenv("CICIDS2017_MODEL_HOSTED_USE_APPROVED", "false").strip().lower()
        == "true"
    )
    if environment in {"staging", "production"} and not hosted_use_approved:
        raise ArtifactPreparationError(
            "CIC-IDS2017 hosted use is not approved for this environment."
        )
    if not configured_path:
        raise ArtifactPreparationError(
            "CICIDS2017_MODEL_PATH is required when a private model URL is configured."
        )

    path = _secure_cache_path(configured_path)
    expected_sha256 = _expected_sha256()
    if configured_url:
        _validate_artifact_url(configured_url)
    with _PREPARE_LOCK:
        cached_model = _validate_cached(path, expected_sha256)
        if cached_model is not None:
            return path, cached_model
        if path.is_file() and path.stat().st_size > 0 and _sha256(path) != expected_sha256:
            if not configured_url:
                raise ArtifactPreparationError(
                    "CICIDS2017 model artifact SHA-256 does not match."
                )
        if not configured_url:
            raise ArtifactPreparationError(
                "CICIDS2017 model cache is missing or invalid and no private model URL is configured."
            )
        _download(path, configured_url, configured_token, expected_sha256)
        return path, validate_cicids2017_artifact(path)
