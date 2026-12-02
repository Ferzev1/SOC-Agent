"""Catálogo MITRE ATT&CK (Enterprise) en español y normalización de identificadores."""
import re
from typing import Optional

TACTICS = {
    "TA0043": ("Reconnaissance", "Reconocimiento"),
    "TA0042": ("Resource Development", "Desarrollo de recursos"),
    "TA0001": ("Initial Access", "Acceso inicial"),
    "TA0002": ("Execution", "Ejecución"),
    "TA0003": ("Persistence", "Persistencia"),
    "TA0004": ("Privilege Escalation", "Escalada de privilegios"),
    "TA0005": ("Defense Evasion", "Evasión de defensas"),
    "TA0006": ("Credential Access", "Acceso a credenciales"),
    "TA0007": ("Discovery", "Descubrimiento"),
    "TA0008": ("Lateral Movement", "Movimiento lateral"),
    "TA0009": ("Collection", "Recopilación"),
    "TA0011": ("Command and Control", "Comando y control"),
    "TA0010": ("Exfiltration", "Exfiltración"),
    "TA0040": ("Impact", "Impacto"),
}

TECHNIQUES = {
    "T1003": ("OS Credential Dumping", "Volcado de credenciales del sistema operativo"),
    "T1021": ("Remote Services", "Servicios remotos"),
    "T1027": ("Obfuscated Files or Information", "Archivos o información ofuscados"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltración mediante canal C2"),
    "T1046": ("Network Service Discovery", "Descubrimiento de servicios de red"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltración por protocolo alternativo"),
    "T1053": ("Scheduled Task/Job", "Tarea o trabajo programado"),
    "T1059": ("Command and Scripting Interpreter", "Intérprete de comandos y scripts"),
    "T1059.001": ("PowerShell", "PowerShell"),
    "T1068": ("Exploitation for Privilege Escalation", "Explotación para escalada de privilegios"),
    "T1071": ("Application Layer Protocol", "Protocolo de capa de aplicación"),
    "T1078": ("Valid Accounts", "Cuentas válidas"),
    "T1082": ("System Information Discovery", "Descubrimiento de información del sistema"),
    "T1105": ("Ingress Tool Transfer", "Transferencia de herramientas al entorno"),
    "T1110": ("Brute Force", "Fuerza bruta"),
    "T1133": ("External Remote Services", "Servicios remotos externos"),
    "T1190": ("Exploit Public-Facing Application", "Explotación de aplicación expuesta públicamente"),
    "T1204": ("User Execution", "Ejecución por el usuario"),
    "T1486": ("Data Encrypted for Impact", "Cifrado de datos para impacto"),
    "T1498": ("Network Denial of Service", "Denegación de servicio de red"),
    "T1547": ("Boot or Logon Autostart Execution", "Ejecución automática al arranque o inicio de sesión"),
    "T1566": ("Phishing", "Phishing"),
    "T1566.001": ("Spearphishing Attachment", "Phishing dirigido con adjunto"),
    "T1566.002": ("Spearphishing Link", "Phishing dirigido con enlace"),
    "T1595": ("Active Scanning", "Escaneo activo"),
}

_ID_RE = re.compile(r"^\s*(TA\d{4}|T\d{4}(?:\.\d{3})?)\b\s*[-–:]?\s*(.*)$", re.I)
_TACTIC_ID_RE = re.compile(r"^TA\d{4}$")
_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _normalize(value: Optional[str], catalog: dict, id_re: re.Pattern) -> Optional[str]:
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None

    match = _ID_RE.match(text)
    if match:
        mid = match.group(1).upper()
        name = match.group(2).strip()
        if not id_re.match(mid):
            return text
        if mid in catalog:
            return f"{mid} - {catalog[mid][1]}"
        return f"{mid} - {name}" if name else mid

    lowered = text.lower()
    for mid, (en, es) in catalog.items():
        if lowered in (en.lower(), es.lower()):
            return f"{mid} - {es}"
    return text


def normalize_tactic(value: Optional[str]) -> Optional[str]:
    """'TA0011 - Command and Control' -> 'TA0011 - Comando y control'."""
    return _normalize(value, TACTICS, _TACTIC_ID_RE)


def normalize_technique(value: Optional[str]) -> Optional[str]:
    """'T1059.001 - PowerShell' -> 'T1059.001 - PowerShell' (nombre en español si existe)."""
    return _normalize(value, TECHNIQUES, _TECHNIQUE_ID_RE)


def extract_id(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    match = _ID_RE.match(str(value))
    return match.group(1).upper() if match else None


def is_valid_tactic(value: Optional[str]) -> bool:
    """Una táctica es válida solo si su identificador existe en el catálogo Enterprise."""
    mid = extract_id(value)
    return bool(mid and mid in TACTICS)


def is_valid_technique(value: Optional[str]) -> bool:
    """Acepta cualquier identificador con formato Txxxx o Txxxx.yyy."""
    mid = extract_id(value)
    return bool(mid and _TECHNIQUE_ID_RE.match(mid))
