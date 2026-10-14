"""Evidence fusion: turn the results of several modules into one unified, decision-ready object.

Fusion normalizes and combines evidence. It does not decide anything: the baseline rules (Phase 6)
and the AI (Phase 7) read this object and decide.
"""
from typing import Any

from pydantic import BaseModel, Field, model_validator

from app.schemas import SCHEMA_VERSION, SEVERITY_RANK, Direction, Evidence, ModuleResult, Severity
from app.security_modules.registry import REGISTRY
from app.security_modules.utils import load_data

FUSION_VERSION = "1.0"
EVENT_ID_PATTERN = r"^[A-Za-z0-9._:-]{1,64}$"  # same rule as SecurityEvent.event_id

# Which module feeds which named risk feature.
MODULE_FEATURES = {
    "url_analyzer": "url_risk",
    "domain_analyzer": "domain_risk",
    "typosquatting": "impersonation_risk",
    "reputation": "reputation_risk",
}


class ModuleSummary(BaseModel):
    module: str
    status: str
    risk_score: float
    max_severity: Severity
    risk: int
    benign: int
    gap: int
    neutral: int


class EvidenceRef(BaseModel):
    """A compact pointer to one evidence item, so later steps can cite it."""

    evidence_id: str | None
    module: str
    signal: str
    finding: str
    direction: Direction
    severity: Severity
    confidence: float


class Conflict(BaseModel):
    benign: str
    risk: str


class Coverage(BaseModel):
    expected: list[str]
    ok: list[str]
    failed: list[str]
    missing: list[str]


class Scores(BaseModel):
    combined_risk: float
    data_uncertainty: float


class FusedEvidence(BaseModel):
    fusion_version: str = FUSION_VERSION
    schema_version: str = SCHEMA_VERSION
    method: str
    event_id: str
    scores: Scores
    features: dict[str, Any]
    max_severity: Severity
    risk_signals: list[str]
    benign_signals: list[str]
    gap_signals: list[str]
    conflicts: list[Conflict]
    coverage: Coverage
    modules: list[ModuleSummary]
    evidence: list[EvidenceRef]


class FuseRequest(BaseModel):
    event_id: str = Field(pattern=EVENT_ID_PATTERN)
    module_results: list[ModuleResult]

    @model_validator(mode="after")
    def results_belong_together(self):
        names = [result.module for result in self.module_results]
        if len(names) != len(set(names)):
            raise ValueError("each module may appear only once")
        for result in self.module_results:
            if any(item.event_id != self.event_id for item in result.evidence):
                raise ValueError(f"evidence from {result.module} belongs to a different event")
        return self


def combine(values: list[float], method: str) -> float:
    """Combine independent risk values. noisy_or treats them as independent chances; max keeps the largest."""
    if not values:
        return 0.0
    if method == "max":
        return max(values)
    remaining = 1.0
    for value in values:
        remaining *= 1.0 - value
    return 1.0 - remaining


def _risk_values(items: list[Evidence], weights: dict[str, float]) -> list[float]:
    return [weights[item.severity.value] * item.confidence for item in items if item.direction == Direction.RISK]


def _first_data(items: list[Evidence], key: str) -> Any:
    for item in items:
        if key in item.evidence:
            return item.evidence[key]
    return None


def _ordered_signals(items: list[Evidence], direction: Direction) -> list[str]:
    chosen = [item for item in items if item.direction == direction]
    chosen.sort(key=lambda item: (-SEVERITY_RANK[item.severity], -item.confidence, item.signal))
    ordered: list[str] = []
    for item in chosen:
        if item.signal not in ordered:
            ordered.append(item.signal)
    return ordered


def fuse(event_id: str, results: list[ModuleResult], config: dict | None = None) -> FusedEvidence:
    config = config or load_data("fusion.json")
    method = config["method"]
    weights = config["severity_weight"]
    results = sorted(results, key=lambda result: result.module)

    items = [item for result in results if result.status == "ok" for item in result.evidence]
    by_module = {result.module: result.evidence for result in results if result.status == "ok"}

    # coverage: the cheap stage is expected to run every cheap module
    expected = sorted(name for name, module in REGISTRY.items() if module.cost == "cheap")
    ok = sorted(result.module for result in results if result.status == "ok")
    failed = sorted(result.module for result in results if result.status != "ok")
    missing = sorted(name for name in expected if name not in {result.module for result in results})

    # per-module summaries and named risk features
    summaries = []
    module_scores: dict[str, float] = {}
    for result in results:
        evidence = result.evidence if result.status == "ok" else []
        score = combine(_risk_values(evidence, weights), method)
        module_scores[result.module] = score
        top = max((item.severity for item in evidence), key=lambda s: SEVERITY_RANK[s], default=Severity.INFO)
        count = lambda direction: sum(1 for item in evidence if item.direction == direction)
        summaries.append(
            ModuleSummary(
                module=result.module,
                status=result.status,
                risk_score=round(score, 3),
                max_severity=top,
                risk=count(Direction.RISK),
                benign=count(Direction.BENIGN),
                gap=count(Direction.GAP),
                neutral=count(Direction.NEUTRAL),
            )
        )
    combined = combine(list(module_scores.values()), method)

    risk_signals = _ordered_signals(items, Direction.RISK)
    benign_signals = _ordered_signals(items, Direction.BENIGN)
    gap_signals = _ordered_signals(items, Direction.GAP)

    # conflicts: strong benign evidence next to serious risk evidence
    rule = config["conflict"]
    min_rank = SEVERITY_RANK[Severity(rule["min_risk_severity"])]
    strong_benign = {i.signal for i in items if i.direction == Direction.BENIGN and i.confidence >= rule["min_benign_confidence"]}
    serious_risk = {i.signal for i in items if i.direction == Direction.RISK and SEVERITY_RANK[i.severity] >= min_rank}
    conflicts = [Conflict(benign=b, risk=r) for b in sorted(strong_benign) for r in sorted(serious_risk)]

    # uncertainty: missing, stale or conflicting information
    settings = config["uncertainty"]
    contributions = [settings["gap_weights"].get(signal, settings["default_gap"]) for signal in gap_signals]
    contributions += [settings["module_failed"]] * len(failed)
    contributions += [settings["module_missing"]] * len(missing)
    contributions += [settings["conflict"]] * min(len(conflicts), 2)
    uncertainty = combine(contributions, "noisy_or")

    reputation = _first_data(by_module.get("reputation", []), "reputation") or "unavailable"
    brand = next((i for i in by_module.get("typosquatting", []) if i.signal == "brand.impersonation"), None)
    features = {
        "url_risk": 0.0, "domain_risk": 0.0, "impersonation_risk": 0.0, "reputation_risk": 0.0,
        "combined_risk": round(combined, 3),
        "reputation": reputation,
        "domain_age_days": _first_data(by_module.get("domain_analyzer", []), "domain_age_days"),
        "suspicious_tld": "domain.suspicious_tld" in risk_signals,
        "impersonated_brand": brand.evidence["reference"] if brand else None,
        "impersonation_technique": brand.evidence["technique"] if brand else None,
        "impersonation_similarity": brand.evidence["similarity"] if brand else None,
        "threat_feeds_stale": "rep.feeds_stale" in gap_signals,
    }
    for module_name, feature in MODULE_FEATURES.items():
        features[feature] = round(module_scores.get(module_name, 0.0), 3)

    return FusedEvidence(
        method=method,
        event_id=event_id,
        scores=Scores(combined_risk=round(combined, 3), data_uncertainty=round(uncertainty, 3)),
        features=features,
        max_severity=max((i.severity for i in items), key=lambda s: SEVERITY_RANK[s], default=Severity.INFO),
        risk_signals=risk_signals,
        benign_signals=benign_signals,
        gap_signals=gap_signals,
        conflicts=conflicts,
        coverage=Coverage(expected=expected, ok=ok, failed=failed, missing=missing),
        modules=summaries,
        evidence=[
            EvidenceRef(
                evidence_id=i.evidence_id, module=i.module, signal=i.signal, finding=i.finding,
                direction=i.direction, severity=i.severity, confidence=i.confidence,
            )
            for i in items
        ],
    )
