from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator

SCHEMA_VERSION = "1.0"
MAX_TEXT_LENGTH = 200
MAX_PAYLOAD_CHARS = 65536  # keys and text of a payload, together
MAX_PAYLOAD_DEPTH = 12


def payload_problem(value: Any) -> str | None:
    """Look at a payload without recursion, so a hostile one cannot crash the check itself."""
    stack, total = [(value, 1)], 0
    while stack:
        item, depth = stack.pop()
        if depth > MAX_PAYLOAD_DEPTH:
            return f"payload is nested more than {MAX_PAYLOAD_DEPTH} levels"
        total += 1
        if isinstance(item, dict):
            for key, child in item.items():
                total += len(str(key))
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            stack.extend((child, depth + 1) for child in item)
        elif isinstance(item, str):
            total += len(item)
        if total > MAX_PAYLOAD_CHARS:
            return f"payload is larger than {MAX_PAYLOAD_CHARS} characters"
    return None


class SecurityEvent(BaseModel):
    """An incoming event to analyze, for example an email with a URL."""

    event_id: str = Field(pattern=r"^[A-Za-z0-9._:-]{1,64}$")
    event_type: str = Field(default="email", max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("payload")
    @classmethod
    def payload_within_limits(cls, value):
        problem = payload_problem(value)
        if problem:
            raise ValueError(problem)
        return value


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


SEVERITY_RANK = {Severity.INFO: 0, Severity.LOW: 1, Severity.MEDIUM: 2, Severity.HIGH: 3, Severity.CRITICAL: 4}


class Direction(str, Enum):
    RISK = "risk"        # raises suspicion
    BENIGN = "benign"    # lowers suspicion
    GAP = "gap"          # information is missing or unreliable, a reason to look deeper
    NEUTRAL = "neutral"  # checked, nothing to report


class Source(BaseModel):
    """Where a piece of evidence came from."""

    name: str
    updated: str | None = None


def _check_text(value: Any, where: str) -> None:
    """Data minimization: evidence may describe a URL (host, domain) but never carry one."""
    if isinstance(value, str):
        if "://" in value or len(value) > MAX_TEXT_LENGTH:
            raise ValueError(f"{where} may not hold URLs or long text")
    elif isinstance(value, dict):
        for key, item in value.items():
            _check_text(key, where)
            _check_text(item, where)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_text(item, where)


class Evidence(BaseModel):
    """One structured finding produced by a security module (schema version 1.0).

    confidence is the module's certainty that the finding is correct about the target.
    It is not the probability that the event is malicious.
    """

    schema_version: str = SCHEMA_VERSION
    evidence_id: str | None = None
    event_id: str
    module: str
    signal: str
    finding: str
    direction: Direction
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: dict[str, Any] = Field(default_factory=dict)
    sources: list[Source] = Field(default_factory=list)
    explanation: str

    @field_validator("evidence")
    @classmethod
    def evidence_holds_no_raw_content(cls, value):
        _check_text(value, "evidence data")
        return value

    @field_validator("explanation")
    @classmethod
    def explanation_is_short_and_safe(cls, value):
        if "://" in value or len(value) > 300:
            raise ValueError("explanation may not hold URLs or long text")
        return value

    @model_validator(mode="after")
    def matches_signal_catalog(self):
        from app.signals import ALL_SIGNALS  # imported here to avoid a circular import

        signal = ALL_SIGNALS.get(self.signal)
        if signal is None:
            raise ValueError(f"unknown signal '{self.signal}'")
        if signal.module not in ("any", self.module):
            raise ValueError(f"signal '{self.signal}' does not belong to module '{self.module}'")
        if signal.direction != self.direction:
            raise ValueError(f"signal '{self.signal}' must have direction '{signal.direction.value}'")
        return self


class ModuleResult(BaseModel):
    """What running one module produced, including timing and any error."""

    schema_version: str = SCHEMA_VERSION
    module: str
    version: str = "1.0"
    cost: str = "cheap"
    status: str  # "ok" or "error"
    duration_ms: float
    evidence: list[Evidence] = Field(default_factory=list)
    error: str | None = None
