"""Modular LLM client for SOC-Agent (OpenAI, OpenAI-compatible, and Google Gemini)."""
import json
import os
from typing import Any, Dict

import httpx


class LLMError(Exception):
    """Raised when the LLM provider fails, times out, or returns invalid JSON."""


def get_llm_config() -> Dict[str, Any]:
    provider = os.getenv("LLM_PROVIDER", "openai").strip().lower()
    api_key = os.getenv("LLM_API_KEY", "").strip()
    default_model = "gemini-2.0-flash" if provider == "gemini" else "gpt-4o-mini"
    model = os.getenv("LLM_MODEL", default_model).strip() or default_model
    base_url = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/")
    try:
        timeout = max(2.0, float(os.getenv("LLM_TIMEOUT_SECONDS", "12").strip()))
    except ValueError:
        timeout = 12.0

    return {
        "provider": provider,
        "api_key": api_key,
        "model": model,
        "base_url": base_url,
        "timeout": timeout,
        "enabled": bool(api_key) and provider not in ("", "disabled", "none", "off"),
    }


def _extract_json_object(raw_text: str) -> Dict[str, Any]:
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3:
            text = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise LLMError("La respuesta del modelo no es un JSON válido.") from exc
    if not isinstance(parsed, dict):
        raise LLMError("La respuesta del modelo debe ser un objeto JSON.")
    return parsed


def call_llm_json(system_prompt: str, user_prompt: str) -> Dict[str, Any]:
    """Call the configured LLM provider and return a parsed JSON dict."""
    cfg = get_llm_config()
    if not cfg["enabled"]:
        raise LLMError("Proveedor LLM no configurado o deshabilitado.")

    provider = cfg["provider"]
    timeout = cfg["timeout"]

    try:
        with httpx.Client(timeout=timeout) as client:
            if provider == "gemini":
                url = (
                    f"https://generativelanguage.googleapis.com/v1beta/models/"
                    f"{cfg['model']}:generateContent"
                )
                payload = {
                    "systemInstruction": {"parts": [{"text": system_prompt}]},
                    "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
                    "generationConfig": {
                        "temperature": 0.1,
                        "responseMimeType": "application/json",
                    },
                }
                resp = client.post(url, params={"key": cfg["api_key"]}, json=payload)
                if resp.status_code != 200:
                    raise LLMError(f"Error HTTP {resp.status_code} del proveedor Gemini.")
                data = resp.json()
                candidates = data.get("candidates") or []
                if not candidates:
                    raise LLMError("Gemini no devolvió candidatos de respuesta.")
                parts = candidates[0].get("content", {}).get("parts") or []
                text = parts[0].get("text", "") if parts else ""
                return _extract_json_object(text)

            # OpenAI or OpenAI-compatible endpoint
            url = f"{cfg['base_url']}/chat/completions"
            headers = {
                "Authorization": f"Bearer {cfg['api_key']}",
                "Content-Type": "application/json",
            }
            payload = {
                "model": cfg["model"],
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
            resp = client.post(url, headers=headers, json=payload)
            if resp.status_code != 200:
                raise LLMError(f"Error HTTP {resp.status_code} del proveedor LLM.")
            data = resp.json()
            choices = data.get("choices") or []
            if not choices:
                raise LLMError("El proveedor LLM no devolvió respuestas.")
            text = choices[0].get("message", {}).get("content", "")
            return _extract_json_object(text)

    except httpx.TimeoutException as exc:
        raise LLMError("Tiempo de espera agotado al consultar el proveedor LLM.") from exc
    except LLMError:
        raise
    except Exception as exc:
        raise LLMError(f"Error de comunicación con el proveedor LLM: {type(exc).__name__}") from exc
