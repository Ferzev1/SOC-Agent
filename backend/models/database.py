"""SQLite database initialization and connection helpers for SOC-Agent."""
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DEFAULT_DB_PATH = BASE_DIR / "database" / "soc_agent.db"


def get_db_path() -> Path:
    env_path = os.getenv("DATABASE_PATH")
    if env_path:
        p = Path(env_path)
        return p if p.is_absolute() else BASE_DIR / p
    return DEFAULT_DB_PATH


# Columnas añadidas después de la primera versión del esquema.
# Se aplican con ALTER TABLE para que las bases existentes sigan funcionando.
MIGRATION_COLUMNS = {
    "alerts": [
        ("original_severity", "TEXT"),
        ("cve", "TEXT"),
        ("max_epss", "REAL"),
        ("max_cvss", "REAL"),
        ("kev", "INTEGER DEFAULT 0"),
        ("verdict", "TEXT"),
        ("fp_likelihood", "REAL"),
        ("analysis_method", "TEXT"),
        ("last_run_id", "TEXT"),
    ],
    "agent_executions": [
        ("run_id", "TEXT"),
        ("error", "TEXT"),
    ],
    "recommendations": [
        ("run_id", "TEXT"),
        ("rationale", "TEXT"),
        ("impact", "TEXT"),
        ("requires_approval", "INTEGER DEFAULT 1"),
        ("created_at", "TEXT"),
        ("superseded_at", "TEXT"),
    ],
}


def _ensure_columns(conn: sqlite3.Connection) -> None:
    for table, columns in MIGRATION_COLUMNS.items():
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        for name, decl in columns:
            if name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
    # La severidad original nunca debe ser sobrescrita por el Prioritizer.
    conn.execute("UPDATE alerts SET original_severity = severity WHERE original_severity IS NULL")


def init_db() -> None:
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                external_id TEXT,
                title TEXT NOT NULL,
                description TEXT,
                source TEXT,
                event_type TEXT,
                timestamp TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                domain TEXT,
                url TEXT,
                file_hash TEXT,
                username TEXT,
                hostname TEXT,
                rule_id TEXT,
                mitre_tactic TEXT,
                mitre_technique TEXT,
                raw_data TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                severity TEXT NOT NULL DEFAULT 'info',
                classification TEXT,
                risk_score INTEGER DEFAULT 0,
                confidence REAL DEFAULT 0.0,
                priority TEXT DEFAULT 'P4',
                analyzed_at TEXT,
                analysis_duration_ms INTEGER DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS iocs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                ioc_type TEXT NOT NULL,
                ioc_value TEXT NOT NULL,
                reputation TEXT DEFAULT 'unknown',
                malicious_score INTEGER DEFAULT 0,
                source_intel TEXT,
                details TEXT,
                FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS cve_intel (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                cve_id TEXT NOT NULL,
                epss REAL,
                epss_percentile REAL,
                cvss_score REAL,
                cvss_severity TEXT,
                kev INTEGER DEFAULT 0,
                risk_level TEXT,
                mode TEXT,
                details TEXT,
                FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS agent_executions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                batch_id TEXT,
                agent_name TEXT NOT NULL,
                step_order INTEGER NOT NULL,
                status TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                quality_score REAL DEFAULT 0.0,
                summary TEXT,
                output_json TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS recommendations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                action_title TEXT NOT NULL,
                category TEXT NOT NULL,
                urgency TEXT NOT NULL,
                description TEXT NOT NULL,
                automated_note TEXT NOT NULL,
                FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS import_batches (
                id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                file_type TEXT NOT NULL,
                total_alerts INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                full_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'analyst')),
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                last_login_at TEXT
            );

            CREATE TABLE IF NOT EXISTS user_sessions (
                id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS human_decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                recommendation_id INTEGER NOT NULL UNIQUE,
                decision TEXT NOT NULL CHECK(decision IN ('approved', 'rejected')),
                user_id INTEGER NOT NULL,
                analyst_username TEXT NOT NULL,
                comments TEXT,
                decided_at TEXT NOT NULL,
                FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE,
                FOREIGN KEY (recommendation_id) REFERENCES recommendations(id) ON DELETE CASCADE,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                ip_address TEXT,
                success INTEGER NOT NULL,
                attempted_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                details TEXT,
                ip_address TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_recs_alert ON recommendations(alert_id);
            CREATE INDEX IF NOT EXISTS idx_login_attempts_user ON login_attempts(username, attempted_at);
            """
        )
        _ensure_columns(conn)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_exec_alert_run ON agent_executions(alert_id, run_id)"
        )
        conn.commit()


@contextmanager
def get_connection():
    db_path = get_db_path()
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON;")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()
