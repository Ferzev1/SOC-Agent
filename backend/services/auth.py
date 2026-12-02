"""Authentication, password hashing, JWT (HS256), and SQLite session management for SOC-Agent."""
import base64
import hashlib
import hmac
import json
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Optional

from fastapi import Cookie, Depends, Header, HTTPException, Request, status

from backend.models.database import get_connection

ACCESS_COOKIE_NAME = "soc_access_token"
_EPHEMERAL_SECRET = secrets.token_urlsafe(48)

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1


MIN_SECRET_LENGTH = 32


def is_production() -> bool:
    return os.getenv("APP_ENV", "development").strip().lower() in ("production", "prod")


def _get_jwt_secret() -> str:
    env_secret = os.getenv("JWT_SECRET_KEY", "").strip()
    return env_secret if env_secret else _EPHEMERAL_SECRET


def validate_security_config() -> None:
    """En producción se exige un secreto JWT persistente y robusto."""
    if not is_production():
        return
    secret = os.getenv("JWT_SECRET_KEY", "").strip()
    if len(secret) < MIN_SECRET_LENGTH:
        raise RuntimeError(
            f"En producción JWT_SECRET_KEY es obligatorio y debe tener al menos {MIN_SECRET_LENGTH} caracteres."
        )


def get_client_ip(request: Optional[Request]) -> Optional[str]:
    if request is None or request.client is None:
        return None
    return request.client.host


# ---------------------------------------------------------------- protección de login

def _int_env(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    return int(raw) if raw.isdigit() and int(raw) > 0 else default


def get_lockout_policy() -> tuple[int, int]:
    """(intentos fallidos permitidos, minutos de bloqueo)."""
    return _int_env("LOGIN_MAX_ATTEMPTS", 5), _int_env("LOGIN_LOCKOUT_MINUTES", 15)


def is_login_locked(username: str) -> int:
    """Devuelve los minutos restantes de bloqueo (0 si no está bloqueado)."""
    max_attempts, minutes = get_lockout_policy()
    since = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat()
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT attempted_at FROM login_attempts
            WHERE username = ? AND success = 0 AND attempted_at >= ?
            ORDER BY attempted_at ASC
            """,
            (username.lower(), since),
        ).fetchall()
    if len(rows) < max_attempts:
        return 0
    first = datetime.fromisoformat(rows[-max_attempts]["attempted_at"])
    remaining = (first + timedelta(minutes=minutes) - datetime.now(timezone.utc)).total_seconds()
    return max(1, int(remaining // 60) + 1)


def record_login_attempt(username: str, ip: Optional[str], success: bool) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO login_attempts (username, ip_address, success, attempted_at) VALUES (?, ?, ?, ?)",
            (username.lower(), ip, 1 if success else 0, now_iso),
        )
        if success:
            conn.execute("DELETE FROM login_attempts WHERE username = ? AND success = 0", (username.lower(),))
        # Limpieza de registros antiguos (más de 30 días).
        old = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat()
        conn.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (old,))


def get_token_ttl_minutes() -> int:
    raw = os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "480").strip()
    try:
        minutes = int(raw)
        return max(1, minutes)
    except ValueError:
        return 480


def hash_password(password: str) -> str:
    """Hash a password using scrypt with a random 16-byte salt."""
    salt = os.urandom(16)
    derived = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=64,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    hash_b64 = base64.urlsafe_b64encode(derived).decode("ascii")
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt_b64}${hash_b64}"


_DUMMY_HASH: Optional[str] = None


def verify_password_dummy(password: str) -> None:
    """Ejecuta una verificación ficticia para que un usuario inexistente tarde lo mismo
    que uno existente (evita enumerar usuarios por tiempo de respuesta)."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = hash_password(secrets.token_urlsafe(16))
    verify_password(password, _DUMMY_HASH)


def revoke_user_sessions(user_id: int, except_session: Optional[str] = None) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            "UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL AND id != ?",
            (now_iso, user_id, except_session or ""),
        )


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored scrypt hash in constant time."""
    try:
        algo, n_str, r_str, p_str, salt_b64, hash_b64 = stored_hash.split("$")
        if algo != "scrypt":
            return False
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(hash_b64.encode("ascii"))
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_str),
            r=int(r_str),
            p=int(p_str),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    padding = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode((segment + padding).encode("ascii"))


def create_access_token(
    user_id: int,
    username: str,
    role: str,
    session_id: str,
    expires_delta: Optional[timedelta] = None,
) -> tuple[str, datetime]:
    """Create a signed HS256 JWT token."""
    now = datetime.now(timezone.utc)
    ttl = expires_delta if expires_delta is not None else timedelta(minutes=get_token_ttl_minutes())
    exp = now + ttl

    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": str(user_id),
        "username": username,
        "role": role,
        "jti": session_id,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }

    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    sig = hmac.new(_get_jwt_secret().encode("utf-8"), signing_input, hashlib.sha256).digest()
    token = f"{header_b64}.{payload_b64}.{_b64url_encode(sig)}"
    return token, exp


def decode_access_token(token: str) -> Dict[str, Any]:
    """Validate HS256 JWT signature and expiration."""
    try:
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Malformed token")
        header_b64, payload_b64, sig_b64 = parts
        header = json.loads(_b64url_decode(header_b64))
        if header.get("alg") != "HS256":
            raise ValueError("Unsupported algorithm")

        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(_get_jwt_secret().encode("utf-8"), signing_input, hashlib.sha256).digest()
        provided_sig = _b64url_decode(sig_b64)
        if not hmac.compare_digest(expected_sig, provided_sig):
            raise ValueError("Invalid signature")

        payload = json.loads(_b64url_decode(payload_b64))
        exp = int(payload.get("exp", 0))
        if datetime.now(timezone.utc).timestamp() >= exp:
            raise ValueError("Token expired")
        return payload
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError("Invalid token") from exc


def create_user_session(user_id: int, username: str, role: str, expires_delta: Optional[timedelta] = None) -> tuple[str, str, datetime]:
    """Persist a session in SQLite and return (token, session_id, expires_at)."""
    session_id = uuid.uuid4().hex
    token, exp = create_access_token(user_id, username, role, session_id, expires_delta=expires_delta)
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute("DELETE FROM user_sessions WHERE expires_at < ?", (now_iso,))
        conn.execute(
            """
            INSERT INTO user_sessions (id, user_id, expires_at, revoked_at, created_at)
            VALUES (?, ?, ?, NULL, ?)
            """,
            (session_id, user_id, exp.isoformat(), now_iso),
        )
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_iso, user_id))
    return token, session_id, exp


def revoke_session(session_id: str) -> None:
    now_iso = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        conn.execute(
            "UPDATE user_sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (now_iso, session_id),
        )


def serialize_user(row: Any) -> Dict[str, Any]:
    """Return user fields without password_hash."""
    d = dict(row)
    return {
        "id": d["id"],
        "username": d["username"],
        "full_name": d["full_name"],
        "role": d["role"],
        "is_active": bool(d["is_active"]),
        "created_at": d["created_at"],
        "updated_at": d["updated_at"],
        "last_login_at": d.get("last_login_at"),
    }


def _extract_token(
    authorization: Optional[str],
    cookie_token: Optional[str],
) -> Optional[str]:
    if authorization and authorization.lower().startswith("bearer "):
        return authorization.split(" ", 1)[1].strip()
    if cookie_token:
        return cookie_token.strip()
    return None


def get_current_user(
    authorization: Optional[str] = Header(default=None),
    soc_access_token: Optional[str] = Cookie(default=None),
) -> Dict[str, Any]:
    """FastAPI dependency that validates JWT, active SQLite session, and active user."""
    token = _extract_token(authorization, soc_access_token)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Autenticación requerida.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
        session_id = str(payload["jti"])
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sesión inválida o expirada.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    now_iso = datetime.now(timezone.utc).isoformat()
    with get_connection() as conn:
        sess = conn.execute(
            "SELECT id, expires_at, revoked_at FROM user_sessions WHERE id = ? AND user_id = ?",
            (session_id, user_id),
        ).fetchone()
        if not sess or sess["revoked_at"] is not None or sess["expires_at"] <= now_iso:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Sesión expirada o revocada.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        user_row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user_row or not bool(user_row["is_active"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Usuario inactivo o no encontrado.",
                headers={"WWW-Authenticate": "Bearer"},
            )

    user = serialize_user(user_row)
    user["session_id"] = session_id
    return user


def require_roles(*allowed_roles: str) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """FastAPI dependency factory enforcing role-based access control."""

    def _checker(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
        if current_user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="No cuentas con permisos suficientes para esta operación.",
            )
        return current_user

    return _checker
