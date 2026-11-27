"""Pydantic schemas for SOC-Agent API."""
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class AlertStatusUpdate(BaseModel):
    status: str = Field(..., pattern="^(open|under_review|resolved|archived)$")


class BulkAnalyzeRequest(BaseModel):
    alert_ids: Optional[List[int]] = None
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
