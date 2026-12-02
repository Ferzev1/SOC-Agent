"""Service for importing JSON and CSV alert files into SQLite."""
import csv
import io
import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

from backend.models.database import get_connection

logger = logging.getLogger("soc_agent.importer")

UPLOAD_DIR = Path(__file__).resolve().parent.parent.parent / "uploads"
ALLOWED_EXTENSIONS = {".json", ".csv"}
SAFE_FILENAME_RE = re.compile(r"[^a-zA-Z0-9._-]")


def get_max_import_bytes() -> int:
    """Return maximum allowed import file size in bytes from environment."""
    raw_bytes = os.getenv("MAX_IMPORT_FILE_BYTES", "").strip()
    if raw_bytes.isdigit() and int(raw_bytes) > 0:
        return int(raw_bytes)
    raw_mb = os.getenv("MAX_IMPORT_FILE_SIZE_MB", "5").strip()
    try:
        mb = float(raw_mb)
        return max(1024, int(mb * 1024 * 1024))
    except ValueError:
        return 5 * 1024 * 1024


def sanitize_filename(filename: str) -> str:
    """Strip path traversal and dangerous characters from uploaded filenames."""
    base = Path(filename.replace("\\", "/")).name.strip()
    cleaned = SAFE_FILENAME_RE.sub("_", base).lstrip(".")
    if not cleaned:
        return "alertas.json"
    return cleaned[:120]


def get_max_import_records() -> int:
    raw = os.getenv("MAX_IMPORT_RECORDS", "5000").strip()
    return int(raw) if raw.isdigit() and int(raw) > 0 else 5000


MAX_TEXT_FIELD = 512
MAX_DESCRIPTION = 10000


def _pick(row: Dict[str, Any], *keys: str, default: Any = None) -> Any:
    for k in keys:
        if k in row and row[k] not in (None, ""):
            val = row[k]
            if isinstance(val, (list, tuple)):
                val = ", ".join(str(v) for v in val)
            elif isinstance(val, dict):
                val = json.dumps(val, ensure_ascii=False)
            return val
    return default


def _short(val: Any) -> Any:
    """Limita la longitud de los campos cortos para evitar registros abusivos."""
    if val is None:
        return None
    return str(val)[:MAX_TEXT_FIELD]


def normalize_alert_record(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize heterogeneous SIEM/EDR/firewall JSON or CSV rows into standard alert fields."""
    title = _pick(
        raw,
        "title",
        "alert_name",
        "rule_name",
        "name",
        "signature",
        "description",
        default="Untitled Security Alert",
    )
    description = _pick(raw, "description", "message", "details", "summary", default=str(title))
    severity = str(_pick(raw, "severity", "level", "risk_level", default="info")).lower()
    if severity in ("1", "2", "3", "low"):
        severity = "low"
    elif severity in ("4", "5", "6", "7", "medium", "med"):
        severity = "medium"
    elif severity in ("8", "9", "10", "11", "high"):
        severity = "high"
    elif severity in ("12", "13", "14", "15", "critical", "crit"):
        severity = "critical"
    elif severity not in ("critical", "high", "medium", "low", "info"):
        severity = "info"

    return {
        "external_id": _short(_pick(raw, "id", "alert_id", "event_id", "rule_id")),
        "title": str(title)[:240],
        "description": str(description)[:MAX_DESCRIPTION],
        "source": _short(_pick(raw, "source", "sensor", "product", "log_source", default="siem-import")),
        "event_type": _short(_pick(raw, "event_type", "category", "type", "rule_group", default="security_event")),
        "timestamp": _short(_pick(raw, "timestamp", "created_at", "event_time", "@timestamp", default=datetime.now(timezone.utc).isoformat())),
        "src_ip": _short(_pick(raw, "src_ip", "source_ip", "src", "client_ip", "ip")),
        "dst_ip": _short(_pick(raw, "dst_ip", "dest_ip", "destination_ip", "dst", "server_ip")),
        "domain": _short(_pick(raw, "domain", "hostname_dst", "dns_query", "sender_domain")),
        "url": _short(_pick(raw, "url", "uri", "malicious_url", "request_url")),
        "file_hash": _short(_pick(raw, "file_hash", "hash", "sha256", "md5", "sha1")),
        "username": _short(_pick(raw, "username", "user", "account", "actor")),
        "hostname": _short(_pick(raw, "hostname", "host", "agent_name", "computer_name")),
        "rule_id": _short(_pick(raw, "rule_id", "signature_id")),
        "mitre_tactic": _short(_pick(raw, "mitre_tactic", "tactic", "tactics")),
        "mitre_technique": _short(_pick(raw, "mitre_technique", "technique", "techniques")),
        "cve": _short(_pick(raw, "cve", "cve_id", "cves", "vulnerability", "vulnerability_id")),
        "severity": severity,
        "raw_data": json.dumps(raw, ensure_ascii=False),
    }


def parse_file_content(filename: str, content_bytes: bytes) -> Tuple[str, List[Dict[str, Any]]]:
    """Parse uploaded JSON or CSV bytes into a list of normalized alert dicts."""
    safe_name = sanitize_filename(filename)
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Extensión no permitida ({ext or 'sin extensión'}). Solo se admiten archivos .json o .csv.")

    if not content_bytes:
        raise ValueError("El archivo está vacío.")

    if b"\x00" in content_bytes:
        raise ValueError("El archivo contiene bytes nulos o contenido binario no permitido.")

    try:
        text = content_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("El archivo debe estar codificado en UTF-8 válido.") from exc

    if ext == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError("El archivo JSON está malformado y no se pudo analizar.") from exc

        if isinstance(data, dict):
            records = data.get("alerts") or data.get("events") or data.get("records") or [data]
        elif isinstance(data, list):
            records = data
        else:
            raise ValueError("El JSON debe ser un objeto o un arreglo de objetos de alerta.")

        if not isinstance(records, list):
            records = [records]
        if len(records) > get_max_import_records():
            raise ValueError(f"El archivo supera el máximo de {get_max_import_records()} alertas por importación.")
        normalized = [normalize_alert_record(r) for r in records if isinstance(r, dict)]
        if not normalized:
            raise ValueError("El archivo JSON no contiene alertas válidas.")
        return "json", normalized

    if ext == ".csv":
        try:
            reader = csv.DictReader(io.StringIO(text))
            if not reader.fieldnames or all(not str(h).strip() for h in reader.fieldnames):
                raise ValueError("El archivo CSV no tiene encabezados válidos.")
            records = [dict(row) for row in reader]
        except csv.Error as exc:
            raise ValueError("El archivo CSV está malformado y no se pudo analizar.") from exc

        if not records:
            raise ValueError("El archivo CSV no contiene filas de alertas.")
        if len(records) > get_max_import_records():
            raise ValueError(f"El archivo supera el máximo de {get_max_import_records()} alertas por importación.")
        return "csv", [normalize_alert_record(r) for r in records]

    raise ValueError("Formato de archivo no soportado. Solo se admiten .json o .csv.")


def save_uploaded_file(filename: str, content_bytes: bytes) -> Path:
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    safe_name = f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{sanitize_filename(filename)}"
    upload_root = UPLOAD_DIR.resolve()
    dest = (upload_root / safe_name).resolve()
    if not dest.is_relative_to(upload_root):
        raise ValueError("Nombre de archivo inválido.")
    dest.write_bytes(content_bytes)
    return dest


def import_alerts(filename: str, content_bytes: bytes, save_file: bool = True) -> Dict[str, Any]:
    """Save file, parse alerts, and insert them into SQLite."""
    file_type, normalized = parse_file_content(filename, content_bytes)
    if save_file:
        save_uploaded_file(filename, content_bytes)

    batch_id = f"batch_{uuid.uuid4().hex[:10]}"
    now = datetime.now(timezone.utc).isoformat()
    inserted_ids: List[int] = []

    with get_connection() as conn:
        conn.execute(
            "INSERT INTO import_batches (id, filename, file_type, total_alerts, created_at) VALUES (?, ?, ?, ?, ?)",
            (batch_id, sanitize_filename(filename), file_type, len(normalized), now),
        )
        for item in normalized:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    external_id, title, description, source, event_type, timestamp,
                    src_ip, dst_ip, domain, url, file_hash, username, hostname,
                    rule_id, mitre_tactic, mitre_technique, cve, raw_data,
                    status, severity, original_severity, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?)
                """,
                (
                    item["external_id"],
                    item["title"],
                    item["description"],
                    item["source"],
                    item["event_type"],
                    item["timestamp"],
                    item["src_ip"],
                    item["dst_ip"],
                    item["domain"],
                    item["url"],
                    item["file_hash"],
                    item["username"],
                    item["hostname"],
                    item["rule_id"],
                    item["mitre_tactic"],
                    item["mitre_technique"],
                    item["cve"],
                    item["raw_data"],
                    item["severity"],
                    item["severity"],
                    now,
                ),
            )
            inserted_ids.append(cur.lastrowid)

    return {
        "batch_id": batch_id,
        "filename": sanitize_filename(filename),
        "file_type": file_type,
        "imported_count": len(inserted_ids),
        "alert_ids": inserted_ids,
    }
