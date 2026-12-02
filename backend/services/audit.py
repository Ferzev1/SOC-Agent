"""Registro de auditoría de acciones sensibles (login, usuarios, importaciones, decisiones, estados)."""
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from backend.models.database import get_connection

logger = logging.getLogger("soc_agent.audit")

ACTION_LABELS = {
    "login_success": "Inicio de sesión",
    "login_failed": "Inicio de sesión fallido",
    "login_locked": "Inicio de sesión bloqueado",
    "logout": "Cierre de sesión",
    "user_created": "Usuario creado",
    "user_updated": "Usuario modificado",
    "user_deleted": "Usuario eliminado",
    "alerts_imported": "Alertas importadas",
    "alert_analyzed": "Alerta analizada",
    "bulk_analysis": "Análisis masivo",
    "alert_status_changed": "Estado de alerta modificado",
    "recommendation_approved": "Recomendación aprobada",
    "recommendation_rejected": "Recomendación rechazada",
    "report_downloaded": "Reporte descargado",
    "llm_check": "Prueba de conexión LLM",
}


def record_audit(
    actor: str,
    action: str,
    target: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    ip_address: Optional[str] = None,
) -> None:
    """Nunca debe incluir contraseñas, tokens ni claves API en `details`."""
    try:
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO audit_log (actor, action, target, details, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (
                    actor[:64],
                    action,
                    (target or "")[:200] or None,
                    json.dumps(details or {}, ensure_ascii=False)[:2000],
                    ip_address,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
    except Exception:  # noqa: BLE001 - la auditoría no debe romper la operación principal
        logger.exception("No se pudo registrar el evento de auditoría %s", action)
