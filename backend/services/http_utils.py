"""Utilidades HTTP compartidas por las integraciones externas (TI, CVE/EPSS y LLM).

- Un único punto de creación de clientes httpx, con transporte inyectable para pruebas.
- Caché en memoria con expiración (TTL) para respetar los límites de las APIs gratuitas.
- Modo sin conexión (TI_OFFLINE_MODE) que fuerza la simulación determinista.
"""
import os
import threading
import time
from typing import Any, Dict, Optional, Tuple

import httpx

_transport: Optional[httpx.BaseTransport] = None


def set_transport(transport: Optional[httpx.BaseTransport]) -> None:
    """Permite a las pruebas sustituir la red real por un httpx.MockTransport."""
    global _transport
    _transport = transport


def get_http_client(timeout: float) -> httpx.Client:
    kwargs: Dict[str, Any] = {
        "timeout": timeout,
        "headers": {"User-Agent": "SOC-Agent/1.0 (advisory-only)"},
        "follow_redirects": False,
    }
    if _transport is not None:
        kwargs["transport"] = _transport
    return httpx.Client(**kwargs)


def is_offline_mode() -> bool:
    return os.getenv("TI_OFFLINE_MODE", "").strip().lower() in ("1", "true", "yes", "on")


def env_flag(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


class TTLCache:
    """Caché sencilla y segura entre hilos con expiración por entrada."""

    def __init__(self, ttl_seconds: int, max_items: int = 2000) -> None:
        self.ttl = ttl_seconds
        self.max_items = max_items
        self._data: Dict[Any, Tuple[float, Any]] = {}
        self._lock = threading.Lock()

    def get(self, key: Any) -> Optional[Any]:
        with self._lock:
            item = self._data.get(key)
            if not item:
                return None
            expires, value = item
            if expires < time.monotonic():
                self._data.pop(key, None)
                return None
            return value

    def set(self, key: Any, value: Any) -> None:
        with self._lock:
            if len(self._data) >= self.max_items:
                # Elimina la entrada más próxima a expirar.
                oldest = min(self._data.items(), key=lambda kv: kv[1][0])[0]
                self._data.pop(oldest, None)
            self._data[key] = (time.monotonic() + self.ttl, value)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
