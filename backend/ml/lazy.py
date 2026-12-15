"""Thread-safe lazy service initialization for optional heavyweight services."""

from __future__ import annotations

from threading import Lock
from typing import Callable, Generic, Optional, TypeVar


ServiceT = TypeVar("ServiceT")


class LazyService(Generic[ServiceT]):
    """Proxy that constructs one service instance on its first use.

    Initialization is serialized so concurrent first requests share the same
    instance. A construction failure is cached and re-raised explicitly on
    subsequent access; no fallback service or synthetic result is produced.
    """

    def __init__(self, factory: Callable[[], ServiceT], name: str) -> None:
        self._factory = factory
        self._name = name
        self._lock = Lock()
        self._instance: Optional[ServiceT] = None
        self._error: Optional[BaseException] = None

    @property
    def is_initialized(self) -> bool:
        return self._instance is not None

    def get(self) -> ServiceT:
        instance = self._instance
        if instance is not None:
            return instance
        if self._error is not None:
            raise RuntimeError(f"{self._name} initialization failed.") from self._error

        with self._lock:
            instance = self._instance
            if instance is not None:
                return instance
            if self._error is not None:
                raise RuntimeError(f"{self._name} initialization failed.") from self._error
            try:
                instance = self._factory()
            except Exception as exc:
                self._error = exc
                raise
            self._instance = instance
            return instance

    def __getattr__(self, attribute: str):
        return getattr(self.get(), attribute)
