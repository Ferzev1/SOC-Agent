"""CLI utility to create or promote the initial SOC-Agent administrator user."""
import argparse
import getpass
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

from backend.models.database import get_connection, init_db
from backend.models.schemas import validate_password_strength
from backend.services.auth import hash_password, is_production

BASE_DIR = Path(__file__).resolve().parent.parent.parent
DEMO_ADMIN_USER = "admin"
DEMO_ADMIN_PASS = "SocAgent-Demo-2026!"
DEMO_ADMIN_NAME = "Administrador SOC-Agent"


def create_admin_user(username: str, password: str, full_name: str = DEMO_ADMIN_NAME) -> bool:
    """Crea el usuario administrador si no existe. Retorna True si fue creado, False si ya existía."""
    if len(password) < 8:
        raise ValueError("La contraseña debe tener al menos 8 caracteres.")
    validate_password_strength(password)

    init_db()
    now = datetime.now(timezone.utc).isoformat()
    pwd_hash = hash_password(password)

    with get_connection() as conn:
        existing = conn.execute("SELECT id, role FROM users WHERE username = ?", (username,)).fetchone()
        if existing:
            print(f"El usuario '{username}' ya existe (rol: {existing['role']}). No se realizaron cambios.")
            return False

        conn.execute(
            """
            INSERT INTO users (username, full_name, password_hash, role, is_active, created_at, updated_at)
            VALUES (?, ?, ?, 'admin', 1, ?, ?)
            """,
            (username, full_name, pwd_hash, now, now),
        )
        print(f"Administrador '{username}' creado correctamente.")
        return True


def main() -> None:
    load_dotenv(BASE_DIR / ".env")
    parser = argparse.ArgumentParser(description="Crear el usuario administrador inicial de SOC-Agent SIEM")
    parser.add_argument("--username", default=DEMO_ADMIN_USER, help="Nombre de usuario del administrador (por defecto: admin)")
    parser.add_argument("--full-name", default=DEMO_ADMIN_NAME, help="Nombre completo")
    parser.add_argument("--password", default=None, help="Contraseña (si se omite con usuario por defecto en desarrollo, usa la de demostración)")
    args = parser.parse_args()

    username = args.username.strip()
    full_name = args.full_name.strip()
    password = args.password

    if not password:
        if username == DEMO_ADMIN_USER and not is_production():
            password = DEMO_ADMIN_PASS
        else:
            if is_production():
                print("Modo producción detectado: las credenciales de demostración están deshabilitadas.")
            password = getpass.getpass("Contraseña del administrador (mínimo 8 caracteres): ")
            confirm = getpass.getpass("Confirmar contraseña: ")
            if password != confirm:
                raise SystemExit("Error: las contraseñas no coinciden.")

    try:
        create_admin_user(username, password, full_name)
    except ValueError as exc:
        raise SystemExit(f"Error de validación: {exc}") from exc


if __name__ == "__main__":
    main()
