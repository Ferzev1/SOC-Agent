"""Agente asesor de mitigación: genera recomendaciones SOC priorizadas y no destructivas.

Ninguna recomendación se ejecuta: todas quedan en estado "pendiente" hasta que un analista
las apruebe o rechace (aprobación humana, RF-09). Cada recomendación incluye:
- rationale: qué evidencia la motiva.
- impact: impacto operativo de aplicarla (bajo / medio / alto).
- requires_approval: siempre True (el sistema es solo de asesoramiento).
"""
import re
import time
from typing import Any, Dict, List

VERDICT_FP = "Probablemente benigno o falso positivo"


def _has(text: str, words: List[str]) -> bool:
    return any(re.search(rf"\b{re.escape(w)}", text) for w in words)


class MitigationAdvisorAgent:
    """Genera recomendaciones de mitigación sin ejecutar acciones reales."""

    name = "MitigationAdvisorAgent"

    def run(
        self,
        alert: Dict[str, Any],
        collector_result: Dict[str, Any],
        analyst_result: Dict[str, Any],
        prioritizer_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        recs: List[Dict[str, Any]] = []

        def add(title, category, urgency, description, note, rationale, impact) -> None:
            recs.append({
                "action_title": title,
                "category": category,
                "urgency": urgency,
                "description": description,
                "automated_note": note,
                "rationale": rationale,
                "impact": impact,
                "requires_approval": True,
            })

        classification = str(analyst_result.get("classification", "")).lower()
        verdict = analyst_result.get("verdict")
        priority = prioritizer_result.get("priority", "P4")
        risk = prioritizer_result.get("risk_score", 0)
        alert_text = " ".join(
            str(alert.get(k, "")) for k in ("title", "description", "event_type")
        ).lower()
        text = f"{classification} {alert_text}"
        is_fp = verdict == VERDICT_FP

        iocs = collector_result.get("iocs", []) or []
        bad_ips = [i["ioc_value"] for i in iocs if i.get("ioc_type") == "ip"
                   and i.get("reputation") in ("malicious", "suspicious")]
        bad_hosts = [i["ioc_value"] for i in iocs if i.get("ioc_type") in ("domain", "url")
                     and i.get("reputation") in ("malicious", "suspicious")]
        bad_hashes = [i["ioc_value"] for i in iocs if i.get("ioc_type") == "hash"
                      and i.get("reputation") in ("malicious", "suspicious")]
        cves = collector_result.get("cves", []) or []
        hostname = alert.get("hostname")
        username = alert.get("username") or "el usuario afectado"
        urgency_by_priority = {"P1": "Inmediata", "P2": "Alta", "P3": "Media"}.get(priority, "Baja")

        # 1. Contención del equipo
        if priority in ("P1", "P2") and hostname and not is_fp:
            add(
                f"Aislar el equipo {hostname}",
                "Contención",
                "Inmediata" if priority == "P1" else "Alta",
                f"Evaluar el aislamiento de {hostname} mediante la herramienta EDR para limitar un posible "
                "movimiento lateral. Preservar evidencias y memoria volátil antes de cualquier acción.",
                "Solo asesoramiento: no se ejecutó ningún aislamiento automático.",
                f"Prioridad {priority} con riesgo {risk}/100 y veredicto '{verdict}'.",
                "alto",
            )

        # 2. Direcciones IP
        if bad_ips:
            add(
                "Revisar y bloquear las direcciones IP sospechosas",
                "Seguridad de red",
                "Alta",
                "Evaluar reglas de bloqueo entrante y saliente para: "
                f"{', '.join(bad_ips[:5])}. Verificar antes que no correspondan a servicios legítimos.",
                "Solo asesoramiento: no se modificaron las reglas del firewall.",
                f"{len(bad_ips)} IP con reputación maliciosa o sospechosa según la inteligencia de amenazas.",
                "medio",
            )

        # 3. Dominios y URL
        if bad_hosts:
            add(
                "Revisar y bloquear dominios o URL sospechosos",
                "Seguridad de red",
                "Alta",
                "Evaluar el bloqueo de resolución DNS y del acceso vía proxy para: "
                f"{', '.join(bad_hosts[:5])}. Verificar su reputación antes de aplicar el bloqueo.",
                "Solo asesoramiento: no se modificaron políticas DNS ni reglas del proxy.",
                f"{len(bad_hosts)} dominio(s)/URL con reputación maliciosa o sospechosa.",
                "medio",
            )

        # 4. Hashes de malware
        if bad_hashes:
            add(
                "Bloquear el hash del archivo y buscarlo en el parque",
                "Respuesta a malware",
                "Alta",
                f"Añadir {', '.join(h[:16] + '…' for h in bad_hashes[:3])} a la lista de bloqueo del EDR y "
                "ejecutar una búsqueda (threat hunting) del mismo hash en el resto de equipos.",
                "Solo asesoramiento: no se modificaron políticas del EDR.",
                "Hash con reputación maliciosa o sospechosa en VirusTotal/OTX.",
                "medio",
            )

        # 5. Escenarios específicos (no aplican a posibles falsos positivos)
        scenario = "" if is_fp else text
        if _has(scenario, ["ransomware", "cifrado de datos"]):
            add(
                "Activar el plan de respuesta ante ransomware",
                "Respuesta a incidentes",
                "Inmediata",
                "Verificar la integridad y el aislamiento de las copias de seguridad, identificar recursos "
                "compartidos afectados y notificar al responsable de continuidad del negocio.",
                "Solo asesoramiento: no se ejecutaron acciones sobre copias ni recursos.",
                "La clasificación o el contenido de la alerta indican actividad de ransomware.",
                "alto",
            )
        if _has(scenario, ["phishing", "suplantación"]):
            add(
                "Investigar el correo de phishing y proteger la cuenta",
                "Seguridad de identidad",
                "Alta",
                "Buscar mensajes con el mismo remitente, asunto o indicadores en la pasarela de correo. "
                f"Evaluar la revocación de sesiones y el cambio de credenciales de {username} si se confirma exposición.",
                "Solo asesoramiento: no se modificaron buzones, credenciales ni sesiones.",
                "Alerta clasificada como phishing o recolección de credenciales.",
                "medio",
            )
        elif _has(scenario, ["volcado de credenciales", "mimikatz", "lsass", "credential dump"]):
            add(
                "Rotar las credenciales potencialmente expuestas",
                "Seguridad de identidad",
                "Inmediata" if priority in ("P1", "P2") else "Alta",
                f"Considerar comprometidas las credenciales en caché de {hostname or 'el equipo'}: restablecer las "
                "contraseñas de las cuentas privilegiadas que iniciaron sesión en él y revisar el uso de esas cuentas.",
                "Solo asesoramiento: no se restablecieron contraseñas ni se deshabilitaron cuentas.",
                "Indicios de volcado de credenciales (acceso a LSASS o herramientas como Mimikatz).",
                "alto",
            )
        elif _has(scenario, ["brute", "fuerza bruta", "credential stuffing", "relleno de credenciales"]):
            add(
                "Reforzar la autenticación de la cuenta",
                "Seguridad de identidad",
                "Media",
                f"Revisar los registros de autenticación de {username}, verificar intentos fallidos repetidos y "
                "evaluar MFA y bloqueos temporales.",
                "Solo asesoramiento: no se modificaron políticas IAM ni se bloquearon cuentas.",
                "Patrón de fuerza bruta o relleno de credenciales.",
                "bajo",
            )

        # 6. Vulnerabilidades (CVE / EPSS / KEV)
        for cve in cves:
            level = cve.get("risk_level")
            if level not in ("crítico", "alto"):
                continue
            epss = f"EPSS {round(cve['epss'] * 100, 1)}%" if cve.get("epss") is not None else "EPSS N/D"
            add(
                f"Priorizar el parcheo de {cve['cve_id']}",
                "Gestión de vulnerabilidades",
                "Inmediata" if level == "crítico" else "Alta",
                f"Identificar los activos afectados por {cve['cve_id']} y aplicar el parche o la mitigación del "
                "fabricante. Si no es posible, aplicar controles compensatorios (segmentación, WAF, deshabilitar el servicio).",
                "Solo asesoramiento: no se instalaron parches ni se modificaron servicios.",
                f"{epss}, CVSS {cve.get('cvss_score') or 'N/D'}{', incluido en CISA KEV' if cve.get('kev') else ''} "
                f"(riesgo {level}).",
                "medio",
            )

        # 7. Falso positivo probable: validar y ajustar la detección
        if is_fp:
            fp = analyst_result.get("false_positive") or {}
            add(
                "Validar y cerrar como posible falso positivo",
                "Validación",
                "Baja",
                "Confirmar con el propietario del activo que la actividad es legítima y, si se confirma, marcar la "
                "alerta como falso positivo para que el sistema aprenda de la decisión.",
                "Solo asesoramiento: el estado de la alerta no se cambió automáticamente.",
                fp.get("justification") or "Factores de falso positivo predominantes.",
                "bajo",
            )
            add(
                "Ajustar la regla de detección (tuning)",
                "Ingeniería de detección",
                "Baja",
                "Revisar la regla que originó la alerta y evaluar una excepción acotada (host, usuario o "
                "proceso) para reducir el ruido sin perder visibilidad.",
                "Solo asesoramiento: no se modificó ninguna regla del SIEM.",
                f"{fp.get('likelihood_pct', '?')}% de probabilidad de falso positivo.",
                "bajo",
            )
        else:
            # 8. Investigación y preservación de evidencias (toda alerta no descartada)
            add(
                "Recopilar y preservar evidencias del incidente",
                "Investigación",
                urgency_by_priority,
                "Exportar los registros relevantes (EDR, proxy, DNS, autenticación) de la ventana temporal de la "
                "alerta, documentar la línea de tiempo y correlacionar con otras alertas del mismo equipo o usuario.",
                "Solo asesoramiento: no se ejecutó ninguna recolección automática.",
                f"Prioridad {priority} con veredicto '{verdict}': se requiere evidencia para confirmar el alcance.",
                "bajo",
            )

        if not recs:
            add(
                "Supervisar y documentar el caso en el SOC",
                "Investigación",
                "Baja",
                "Mantener una supervisión pasiva durante las próximas 24 horas y correlacionar la alerta con "
                "otros eventos del equipo y de la red.",
                "Solo asesoramiento: no se ejecutó ninguna acción automática.",
                "Riesgo bajo sin indicadores accionables.",
                "bajo",
            )

        duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        with_evidence = sum(1 for r in recs if r["rationale"])
        quality = round(min(0.98, 0.80 + 0.15 * (with_evidence / len(recs)) + (0.03 if len(recs) >= 2 else 0.0)), 2)

        return {
            "agent_name": self.name,
            "status": "completed",
            "duration_ms": duration_ms,
            "quality_score": quality,
            "summary": (
                f"Se generaron {len(recs)} recomendaciones no destructivas, todas pendientes de aprobación humana."
            ),
            "recommendations": recs,
        }
