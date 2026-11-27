"""Service for importing JSON and CSV alert files into SQLite."""
import csv
import io
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

from backend.models.database import get_connection

UPLOAD_DIR = Path(__file__).resolve().parent.parent.parent / "uploads"


def _pick(row: Dict[str, Any], *keys: str, default: Any = None) -> Any:
    for k in keys:
        if k in row and row[k] not in (None, ""):
            return row[k]
    return default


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
        "external_id": _pick(raw, "id", "alert_id", "event_id", "rule_id"),
        "title": str(title)[:240],
        "description": str(description),
        "source": _pick(raw, "source", "sensor", "product", "log_source", default="siem-import"),
        "event_type": _pick(raw, "event_type", "category", "type", "rule_group", default="security_event"),
        "timestamp": _pick(raw, "timestamp", "created_at", "event_time", "@timestamp", default=datetime.now(timezone.utc).isoformat()),
        "src_ip": _pick(raw, "src_ip", "source_ip", "src", "client_ip", "ip"),
        "dst_ip": _pick(raw, "dst_ip", "dest_ip", "destination_ip", "dst", "server_ip"),
        "domain": _pick(raw, "domain", "hostname_dst", "dns_query", "sender_domain"),
        "url": _pick(raw, "url", "uri", "malicious_url", "request_url"),
        "file_hash": _pick(raw, "file_hash", "hash", "sha256", "md5", "sha1"),
        "username": _pick(raw, "username", "user", "account", "actor"),
        "hostname": _pick(raw, "hostname", "host", "agent_name", "computer_name"),
        "rule_id": _pick(raw, "rule_id", "signature_id"),
        "mitre_tactic": _pick(raw, "mitre_tactic", "tactic", "tactics"),
        "mitre_technique": _pick(raw, "mitre_technique", "technique", "techniques"),
        "severity": severity,
        "raw_data": json.dumps(raw, ensure_ascii=False),
    }


def parse_file_content(filename: str, content_bytes: bytes) -> Tuple[str, List[Dict[str, Any]]]:
    """Parse uploaded JSON or CSV bytes into a list of normalized alert dicts."""
    ext = Path(filename).suffix.lower()
    text = content_bytes.decode("utf-8-sig")

    if ext == ".json":
        data = json.loads(text)
        if isinstance(data, dict):
            records = data.get("alerts") or data.get("events") or data.get("records") or [data]
        elif isinstance(data, list):
            records = data
        else:
            raise ValueError("JSON must be an object or an array of alert objects.")
        return "json", [normalize_alert_record(r) for r in records if isinstance(r, dict)]

    if ext == ".csv":
        reader = csv.DictReader(io.StringIO(text))
        records = [dict(row) for row in reader]
        if not records:
            raise ValueError("CSV file contains no rows.")
        return "csv", [normalize_alert_record(r) for r in records]

    raise ValueError(f"Unsupported file format: {ext}. Please upload .json or .csv.")


def save_uploaded_file(filename: str, content_bytes: bytes) -> Path:
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    safe_name = f"{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{Path(filename).name}"
    dest = UPLOAD_DIR / safe_name
    dest.write_bytes(content_bytes)
    return dest


def import_alerts(filename: str, content_bytes: bytes) -> Dict[str, Any]:
    """Save file, parse alerts, and insert them into SQLite."""
    file_type, normalized = parse_file_content(filename, content_bytes)
    save_uploaded_file(filename, content_bytes)

    batch_id = f"batch_{uuid.uuid4().hex[:10]}"
    now = datetime.now(timezone.utc).isoformat()
    inserted_ids: List[int] = []

    with get_connection() as conn:
        conn.execute(
            "INSERT INTO import_batches (id, filename, file_type, total_alerts, created_at) VALUES (?, ?, ?, ?, ?)",
            (batch_id, Path(filename).name, file_type, len(normalized), now),
        )
        for item in normalized:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    external_id, title, description, source, event_type, timestamp,
                    src_ip, dst_ip, domain, url, file_hash, username, hostname,
                    rule_id, mitre_tactic, mitre_technique, raw_data,
                    status, severity, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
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
                    item["raw_data"],
                    item["severity"],
                    now,
                ),
            )
            inserted_ids.append(cur.lastrowid)

    return {
        "batch_id": batch_id,
        "filename": Path(filename).name,
        "file_type": file_type,
        "imported_count": len(inserted_ids),
        "alert_ids": inserted_ids,
    }
