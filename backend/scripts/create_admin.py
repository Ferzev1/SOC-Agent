"""CLI utility to create or promote the initial SOC-Agent administrator user."""
import argparse
import getpass
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

from backend.models.database import get_connection, init_db
from backend.models.schemas import validate_password_strength
from backend.services.auth import hash_password

BASE_DIR = Path(__file__).resolve().parent.parent.parent


def create_admin_user(username: str, password: str, full_name: str = "Administrador SOC") -> None:
    if len(password) < 8:
        raise ValueError("La contraseña debe tener al menos 8 caracteres.")
    validate_password_strength(password)

    init_db()
    now = datetime.now(timezone.utc).isoformat()
    pwd_hash = hash_password(password)

    with get_connection() as conn:
        existing = conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            conn.execute(
                """
                UPDATE users
                SET full_name = ?, password_hash = ?, role = 'admin', is_active = 1, updated_at = ?
                WHERE id = ?
                """,
                (full_name, pwd_hash, now, existing["id"]),
            )
            print(f"Usuario '{username}' actualizado y promovido a Administrador.")
        else:
            conn.execute(
                """
                INSERT INTO users (username, full_name, password_hash, role, is_active, created_at, updated_at)
                VALUES (?, ?, ?, 'admin', 1, ?, ?)
                """,
                (username, full_name, pwd_hash, now, now),
            )
            print(f"Administrador '{username}' creado correctamente.")


def main() -> None:
    load_dotenv(BASE_DIR / ".env")
    parser = argparse.ArgumentParser(description="Crear el primer usuario administrador de SOC-Agent SIEM")
    parser.add_argument("--username", required=True, help="Nombre de usuario del administrador")
    parser.add_argument("--full-name", default="Administrador SOC", help="Nombre completo")
    parser.add_argument("--password", default=None, help="Contraseña (si se omite, se solicitará de forma segura)")
    args = parser.parse_args()

    password = args.password
    if not password:
        password = getpass.getpass("Contraseña del administrador (mínimo 8 caracteres): ")
        confirm = getpass.getpass("Confirmar contraseña: ")
        if password != confirm:
            raise SystemExit("Error: las contraseñas no coinciden.")

    create_admin_user(args.username.strip(), password, args.full_name.strip())


if __name__ == "__main__":
    main()
