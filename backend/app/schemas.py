from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class SecurityEvent(BaseModel):
    """An incoming event to analyze, for example an email with a URL."""

    event_id: str
    event_type: str = "email"
    payload: dict[str, Any] = Field(default_factory=dict)


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Evidence(BaseModel):
    """One structured finding produced by a security module."""

    event_id: str
    module: str
    finding: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: dict[str, Any] = Field(default_factory=dict)
    explanation: str


class ModuleResult(BaseModel):
    """What running one module produced, including timing and any error."""

    module: str
    status: str  # "ok" or "error"
    duration_ms: float
    evidence: list[Evidence] = Field(default_factory=list)
    error: str | None = None
