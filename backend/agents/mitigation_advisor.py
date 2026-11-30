
"""Agente asesor de mitigación: genera recomendaciones SOC priorizadas y no destructivas."""

import time
from typing import Any, Dict, List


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
        recs: List[Dict[str, str]] = []

        # Obtener información de los agentes anteriores
        classification = str(
            analyst_result.get("classification", "")
        ).lower()

        priority = prioritizer_result.get("priority", "P4")

        # Obtener el texto de la alerta para identificar categorías
        alert_text = " ".join([
            str(alert.get("title", "")),
            str(alert.get("description", "")),
            str(alert.get("event_type", "")),
        ]).lower()

        combined_text = f"{classification} {alert_text}"

        # Identificar los tipos de eventos
        is_phishing = any(
            word in combined_text
            for word in ["phishing", "suplantación", "credenciales"]
        )

        is_brute_force = any(
            word in combined_text
            for word in ["brute", "fuerza bruta", "credential stuffing"]
        )

        # Obtener los indicadores de compromiso (IoC) de forma segura
        iocs = collector_result.get("iocs", [])

        malicious_ips = [
            i.get("ioc_value")
            for i in iocs
            if i.get("ioc_type") == "ip"
            and i.get("reputation") in ("malicious", "suspicious")
            and i.get("ioc_value")
        ]

        malicious_domains = [
            i.get("ioc_value")
            for i in iocs
            if i.get("ioc_type") in ("domain", "url")
            and i.get("reputation") in ("malicious", "suspicious")
            and i.get("ioc_value")
        ]

        hostname = alert.get("hostname")
        username = alert.get("username") or "usuario afectado"

        # --------------------------------------------------
        # 1. Recomendación de contención del equipo
        # --------------------------------------------------

        if priority in ("P1", "P2") and hostname:
            recs.append({
                "action_title": f"Aislar el equipo {hostname} (Recomendado)",
                "category": "Contención",
                "urgency": "Inmediata" if priority == "P1" else "Alta",
                "description": (
                    f"Evaluar el aislamiento del equipo {hostname} "
                    "mediante la herramienta EDR para limitar un posible "
                    "movimiento lateral. Preservar las evidencias y la "
                    "memoria volátil antes de realizar cualquier acción."
                ),
                "automated_note": (
                    "Solo asesoramiento: no se ejecutó ningún aislamiento "
                    "automático."
                ),
            })

        # --------------------------------------------------
        # 2. Recomendación relacionada con direcciones IP
        # --------------------------------------------------

        if malicious_ips:
            recs.append({
                "action_title": "Revisar y bloquear las direcciones IP sospechosas",
                "category": "Seguridad de red",
                "urgency": "Alta",
                "description": (
                    "Evaluar la incorporación de reglas de bloqueo "
                    "entrantes y salientes para las siguientes direcciones IP: "
                    f"{', '.join(malicious_ips[:5])}. "
                    "Verificar previamente que no correspondan a servicios legítimos."
                ),
                "automated_note": (
                    "Solo asesoramiento: no se modificaron las reglas "
                    "del firewall."
                ),
            })

        # --------------------------------------------------
        # 3. Recomendación relacionada con dominios y URL
        # --------------------------------------------------

        if malicious_domains:
            recs.append({
                "action_title": "Revisar y bloquear dominios o URL sospechosos",
                "category": "Seguridad de red",
                "urgency": "Alta",
                "description": (
                    "Evaluar el bloqueo de la resolución DNS y el acceso "
                    "mediante proxy para los siguientes indicadores: "
                    f"{', '.join(malicious_domains[:5])}. "
                    "Verificar su reputación antes de aplicar cualquier bloqueo."
                ),
                "automated_note": (
                    "Solo asesoramiento: no se modificaron las políticas DNS "
                    "ni las reglas del proxy."
                ),
            })

        # --------------------------------------------------
        # 4. Recomendación para eventos de phishing
        # --------------------------------------------------

        if is_phishing:
            recs.append({
                "action_title": "Investigar el correo de phishing y proteger la cuenta",
                "category": "Seguridad de identidad",
                "urgency": "Alta",
                "description": (
                    "Buscar mensajes con el mismo remitente, asunto o "
                    "indicadores en la pasarela de correo. Evaluar la revocación "
                    f"de sesiones activas y el cambio de credenciales de {username} "
                    "si se confirma una exposición."
                ),
                "automated_note": (
                    "Solo asesoramiento: no se modificaron buzones, "
                    "credenciales ni sesiones."
                ),
            })

        # --------------------------------------------------
        # 5. Recomendación para ataques de fuerza bruta
        # --------------------------------------------------

        elif is_brute_force:
            recs.append({
                "action_title": "Reforzar la autenticación de la cuenta",
                "category": "Seguridad de identidad",
                "urgency": "Media",
                "description": (
                    f"Revisar los registros de autenticación de {username}, "
                    "verificar intentos fallidos repetidos y evaluar la "
                    "activación de autenticación multifactor (MFA) y medidas "
                    "temporales de protección de la cuenta."
                ),
                "automated_note": (
                    "Solo asesoramiento: no se modificaron las políticas IAM "
                    "ni se bloquearon cuentas."
                ),
            })

        # --------------------------------------------------
        # 6. Recomendación predeterminada
        # --------------------------------------------------

        if not recs:
            recs.append({
                "action_title": "Supervisar y documentar el caso en el SOC",
                "category": "Investigación",
                "urgency": "Baja",
                "description": (
                    "Mantener una supervisión pasiva durante las próximas "
                    "24 horas y correlacionar la alerta con otros eventos "
                    "relacionados del equipo y de la red."
                ),
                "automated_note": (
                    "Solo asesoramiento: no se ejecutó ninguna acción automática."
                ),
            })

        # --------------------------------------------------
        # Resultado del agente
        # --------------------------------------------------

        duration_ms = max(
            1,
            int((time.perf_counter() - t0) * 1000)
        )

        return {
            "agent_name": self.name,
            "status": "completed",
            "duration_ms": duration_ms,
            "quality_score": 0.93,
            "summary": (
                f"Se generaron {len(recs)} recomendaciones de "
                "mitigación no destructivas."
            ),
            "recommendations": recs,
        }
