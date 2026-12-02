"""Cliente LLM modular para SOC-Agent (OpenAI, endpoints compatibles con OpenAI y Google Gemini)."""
import json
import logging
import os
import time
from typing import Any, Dict

from backend.services.http_utils import get_http_client

logger = logging.getLogger("soc_agent.llm")

DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
RETRYABLE_STATUS = {429, 500, 502, 503, 504}
DISABLED_VALUES = ("", "disabled", "none", "off", "rules")


class LLMError(Exception):
    """Se lanza cuando el proveedor falla, agota el tiempo o devuelve JSON inválido."""


def get_llm_config() -> Dict[str, Any]:
    provider = os.getenv("LLM_PROVIDER", "openai").strip().lower()
    api_key = os.getenv("LLM_API_KEY", "").strip()
    default_model = "gemini-2.0-flash" if provider == "gemini" else "gpt-4o-mini"
    model = os.getenv("LLM_MODEL", "").strip() or default_model
    # Una variable vacía (LLM_BASE_URL=) debe usar el endpoint oficial, no una URL rota.
    base_url = (os.getenv("LLM_BASE_URL", "").strip() or DEFAULT_OPENAI_BASE_URL).rstrip("/")
    try:
        timeout = max(2.0, float(os.getenv("LLM_TIMEOUT_SECONDS", "12").strip()))
    except ValueError:
        timeout = 12.0
    try:
        max_retries = min(3, max(0, int(os.getenv("LLM_MAX_RETRIES", "1").strip())))
    except ValueError:
        max_retries = 1

    return {
        "provider": provider,
        "api_key": api_key,
        "model": model,
        "base_url": base_url,
        "timeout": timeout,
        "max_retries": max_retries,
        "enabled": bool(api_key) and provider not in DISABLED_VALUES,
    }


def public_llm_config() -> Dict[str, Any]:
    """Configuración segura para mostrar en la interfaz (nunca incluye la clave)."""
    cfg = get_llm_config()
    return {
        "enabled": cfg["enabled"],
        "provider": cfg["provider"],
        "model": cfg["model"],
        "base_url": GEMINI_BASE_URL if cfg["provider"] == "gemini" else cfg["base_url"],
        "timeout_seconds": cfg["timeout"],
        "api_key_configured": bool(cfg["api_key"]),
    }


def _extract_json_object(raw_text: str) -> Dict[str, Any]:
    text = (raw_text or "").strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3:
            text = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        # Algunos modelos añaden texto alrededor del JSON: se intenta aislar el objeto.
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end <= start:
            raise LLMError("La respuesta del modelo no es un JSON válido.")
        try:
            parsed = json.loads(text[start : end + 1])
        except json.JSONDecodeError as exc:
            raise LLMError("La respuesta del modelo no es un JSON válido.") from exc
    if not isinstance(parsed, dict):
        raise LLMError("La respuesta del modelo debe ser un objeto JSON.")
    return parsed


def _call_gemini(client, cfg: Dict[str, Any], system_prompt: str, user_prompt: str) -> str:
    url = f"{GEMINI_BASE_URL}/models/{cfg['model']}:generateContent"
    payload = {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
    }
    # La clave viaja en cabecera (no en la URL) para que no quede en logs de proxies.
    resp = client.post(url, headers={"x-goog-api-key": cfg["api_key"]}, json=payload)
    if resp.status_code != 200:
        raise _HTTPStatus(resp.status_code, "Gemini")
    data = resp.json()
    candidates = data.get("candidates") or []
    if not candidates:
        raise LLMError("Gemini no devolvió candidatos de respuesta (posible bloqueo de seguridad).")
    parts = candidates[0].get("content", {}).get("parts") or []
    return parts[0].get("text", "") if parts else ""


def _call_openai(client, cfg: Dict[str, Any], system_prompt: str, user_prompt: str) -> str:
    url = f"{cfg['base_url']}/chat/completions"
    headers = {"Authorization": f"Bearer {cfg['api_key']}", "Content-Type": "application/json"}
    payload: Dict[str, Any] = {
        "model": cfg["model"],
        "temperature": 0.1,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    resp = client.post(url, headers=headers, json=payload)
    if resp.status_code == 400:
        # Algunos endpoints compatibles no soportan response_format: se reintenta sin él.
        payload.pop("response_format", None)
        resp = client.post(url, headers=headers, json=payload)
    if resp.status_code != 200:
        raise _HTTPStatus(resp.status_code, "LLM")
    data = resp.json()
    choices = data.get("choices") or []
    if not choices:
        raise LLMError("El proveedor LLM no devolvió respuestas.")
    return choices[0].get("message", {}).get("content", "") or ""


class _HTTPStatus(Exception):
    def __init__(self, status: int, provider: str) -> None:
        super().__init__(status)
        self.status = status
        self.provider = provider


def call_llm_json(system_prompt: str, user_prompt: str) -> Dict[str, Any]:
    """Llama al proveedor configurado y devuelve un dict JSON. Reintenta errores transitorios."""
    cfg = get_llm_config()
    if not cfg["enabled"]:
        raise LLMError("Proveedor LLM no configurado o deshabilitado.")

    caller = _call_gemini if cfg["provider"] == "gemini" else _call_openai
    attempts = cfg["max_retries"] + 1
    last_error = "Error desconocido"

    for attempt in range(attempts):
        try:
            with get_http_client(timeout=cfg["timeout"]) as client:
                text = caller(client, cfg, system_prompt, user_prompt)
            return _extract_json_object(text)
        except _HTTPStatus as exc:
            last_error = f"Error HTTP {exc.status} del proveedor {exc.provider}."
            if exc.status not in RETRYABLE_STATUS:
                raise LLMError(last_error) from None
        except LLMError:
            raise
        except Exception as exc:  # noqa: BLE001 - se clasifica el error para el fallback
            name = type(exc).__name__
            if "Timeout" in name:
                last_error = "Tiempo de espera agotado al consultar el proveedor LLM."
            else:
                last_error = f"Error de comunicación con el proveedor LLM: {name}"
        if attempt < attempts - 1:
            time.sleep(min(2.0, 0.5 * (attempt + 1)))
            logger.info("Reintentando llamada al LLM (%d/%d)", attempt + 2, attempts)

    raise LLMError(last_error)


def check_llm_connection() -> Dict[str, Any]:
    """Prueba mínima de extremo a extremo para verificar que el LLM responde JSON válido."""
    cfg = public_llm_config()
    if not cfg["enabled"]:
        return {**cfg, "ok": False, "latency_ms": 0,
                "error": "LLM deshabilitado: configura LLM_PROVIDER y LLM_API_KEY. El AnalystAgent usará reglas."}
    t0 = time.perf_counter()
    try:
        out = call_llm_json(
            'Responde únicamente con el objeto JSON {"status": "ok"}.',
            "Comprobación de conectividad de SOC-Agent.",
        )
        return {**cfg, "ok": str(out.get("status", "")).lower() == "ok",
                "latency_ms": int((time.perf_counter() - t0) * 1000), "error": None}
    except LLMError as exc:
        return {**cfg, "ok": False, "latency_ms": int((time.perf_counter() - t0) * 1000), "error": str(exc)}
