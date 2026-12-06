"""Pydantic schemas for SOC-Agent API."""
import re
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

ALERT_STATUSES = ("open", "under_review", "resolved", "false_positive", "archived")


def validate_password_strength(password: str) -> str:
    """Política mínima: 8+ caracteres con al menos una letra y un dígito, sin espacios al inicio o final."""
    if password != password.strip():
        raise ValueError("La contraseña no puede empezar ni terminar con espacios.")
    if not re.search(r"[A-Za-zÁÉÍÓÚáéíóúÑñ]", password) or not re.search(r"\d", password):
        raise ValueError("La contraseña debe contener al menos una letra y un número.")
    return password


class AlertStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(open|under_review|resolved|false_positive|archived)$")
    comments: Optional[str] = Field(None, max_length=500)


class BulkAnalyzeRequest(BaseModel):
    alert_ids: Optional[List[int]] = Field(None, max_length=1000)
    only_unanalyzed: bool = True


class IoCItem(BaseModel):
    ioc_type: str
    ioc_value: str
    reputation: str
    malicious_score: int
    source_intel: str
    details: Optional[Dict[str, Any]] = None


class RecommendationItem(BaseModel):
    action_title: str
    category: str
    urgency: str
    description: str
    automated_note: str


class AgentExecutionItem(BaseModel):
    agent_name: str
    step_order: int
    status: str
    duration_ms: int
    quality_score: float
    summary: str
    output_json: Optional[Dict[str, Any]] = None
    created_at: str


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern="^[a-zA-Z0-9._-]+$")
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def _strong_password(cls, v: str) -> str:
        return validate_password_strength(v)


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern="^[a-zA-Z0-9._-]+$")
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(..., pattern="^(admin|analyst)$")

    @field_validator("password")
    @classmethod
    def _strong_password(cls, v: str) -> str:
        return validate_password_strength(v)


class UserUpdateRequest(BaseModel):
    full_name: Optional[str] = Field(None, min_length=2, max_length=120)
    role: Optional[str] = Field(None, pattern="^(admin|analyst)$")
    is_active: Optional[bool] = None
    password: Optional[str] = Field(None, min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def _strong_password(cls, v: Optional[str]) -> Optional[str]:
        return validate_password_strength(v) if v is not None else v


class UserResponse(BaseModel):
    id: int
    username: str
    full_name: str
    role: str
    is_active: bool
    created_at: str
    updated_at: str
    last_login_at: Optional[str] = None


class HumanDecisionRequest(BaseModel):
    decision: str = Field(..., pattern="^(approved|rejected)$")
    comments: Optional[str] = Field(None, max_length=500)
