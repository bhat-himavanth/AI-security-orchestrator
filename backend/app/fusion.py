"""Evidence fusion: turn the results of several modules into one unified, decision-ready object.

Fusion normalizes and combines evidence. It does not decide anything: the baseline rules (Phase 6)
and the AI (Phase 7) read this object and decide.

Version 1.1 (Phase 6b) adds three things:
  * the same signal reported twice by one module is counted once (protection for future modules),
  * correlation rules (data/correlation.json) that lift the score when risk signals appear together,
  * a drop-one contribution per risk signal, so every score can be explained with numbers.
"""
from typing import Any

from pydantic import BaseModel, Field, model_validator

from app.schemas import SCHEMA_VERSION, SEVERITY_RANK, Direction, Evidence, ModuleResult, Severity
from app.security_modules.registry import API_REGISTRY, REGISTRY
from app.security_modules.utils import load_data
from app.signals import ALL_SIGNALS

FUSION_VERSION = "1.1"
EVENT_ID_PATTERN = r"^[A-Za-z0-9._:-]{1,64}$"  # same rule as SecurityEvent.event_id

# Which module feeds which named risk feature.
MODULE_FEATURES = {
    "url_analyzer": "url_risk",
    "domain_analyzer": "domain_risk",
    "typosquatting": "impersonation_risk",
    "reputation": "reputation_risk",
}
API_MODULE_FEATURES = {
    "api_request": "request_risk",
    "api_behaviour": "behaviour_risk",
    "api_auth": "auth_risk",
    "api_response": "response_risk",
}
# Each kind of event has its own modules and its own correlation rules; everything after fusion is shared.
CORRELATION_FILES = {"url": "correlation.json", "api": "api_correlation.json"}


def domain_of_results(results: list[ModuleResult]) -> str:
    """'api' when every result comes from an API module, else 'url' (the link checks)."""
    return "api" if results and all(result.module in API_REGISTRY for result in results) else "url"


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


class Correlation(BaseModel):
    """A correlation rule that fired: risk signals that are stronger together than apart."""

    id: str
    signals: list[str]
    risk: float
    why: str


class Contribution(BaseModel):
    """How much the combined risk falls if one risk signal is removed (drop-one)."""

    signal: str
    delta: float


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
    domain: str = "url"  # "url" for links (phishing), "api" for API traffic
    method: str
    event_id: str
    scores: Scores
    features: dict[str, Any]
    max_severity: Severity
    risk_signals: list[str]
    benign_signals: list[str]
    gap_signals: list[str]
    correlations: list[Correlation] = Field(default_factory=list)
    contributions: list[Contribution] = Field(default_factory=list)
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


def validate_correlation(config: dict) -> None:
    """Fail loudly on a broken correlation file instead of scoring wrongly."""
    seen = set()
    for rule in config["rules"]:
        if rule["id"] in seen:
            raise ValueError(f"duplicate correlation rule id '{rule['id']}'")
        seen.add(rule["id"])
        if not rule["require"] or any(not group for group in rule["require"]):
            raise ValueError(f"rule '{rule['id']}': every requirement group needs at least one signal")
        for group in rule["require"]:
            for signal in group:
                if signal not in ALL_SIGNALS:
                    raise ValueError(f"rule '{rule['id']}': unknown signal '{signal}'")
                if ALL_SIGNALS[signal].direction != Direction.RISK:
                    raise ValueError(f"rule '{rule['id']}': '{signal}' is not a risk signal")
        if not 0.0 < rule["risk"] <= 1.0:
            raise ValueError(f"rule '{rule['id']}': risk must be above 0 and at most 1")
        used = {signal for group in rule["require"] for signal in group}
        for signal, name in rule.get("min_severity", {}).items():
            if signal not in used:
                raise ValueError(f"rule '{rule['id']}': min_severity names '{signal}', which the rule does not use")
            if name not in [level.value for level in Severity]:
                raise ValueError(f"rule '{rule['id']}': unknown severity '{name}'")


def _risk_values(items: list[Evidence], weights: dict[str, float]) -> list[float]:
    """Risk values of one module. The same signal reported twice counts once (the stronger one)."""
    strongest: dict[str, float] = {}
    for item in items:
        if item.direction == Direction.RISK:
            value = weights[item.severity.value] * item.confidence
            strongest[item.signal] = max(value, strongest.get(item.signal, 0.0))
    return [strongest[signal] for signal in sorted(strongest)]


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


def _fired(rules: dict, present: dict[str, int]) -> list[dict]:
    """Correlation rules whose requirements are all met.

    Every group needs at least one present signal. A rule may also demand a minimum severity for a
    signal, so a weak brand match does not trigger a rule that was written for a strong one.
    """
    if not rules.get("enabled", True):
        return []
    fired = []
    for rule in rules["rules"]:
        minimum = {signal: SEVERITY_RANK[Severity(name)] for signal, name in rule.get("min_severity", {}).items()}
        counts = lambda signal: signal in present and present[signal] >= minimum.get(signal, 0)
        if all(any(counts(signal) for signal in group) for group in rule["require"]):
            fired.append(rule)
    return fired


def _score(by_module: dict[str, list[Evidence]], weights: dict, method: str, rules: dict):
    """Per-module scores, fired correlation rules and the combined risk for one set of evidence."""
    module_scores = {name: combine(_risk_values(items, weights), method) for name, items in by_module.items()}
    present: dict[str, int] = {}
    for items in by_module.values():
        for item in items:
            if item.direction == Direction.RISK:
                present[item.signal] = max(present.get(item.signal, 0), SEVERITY_RANK[item.severity])
    fired = _fired(rules, present)
    # Overlapping rules describe the same situation, so only the strongest one counts.
    correlation = max((rule["risk"] for rule in fired), default=0.0)
    combined = combine(list(module_scores.values()) + ([correlation] if correlation else []), method)
    return module_scores, fired, correlation, combined


def fuse(event_id: str, results: list[ModuleResult], config: dict | None = None, correlation: dict | None = None) -> FusedEvidence:
    config = config or load_data("fusion.json")
    domain = domain_of_results(results)
    rules = correlation if correlation is not None else load_data(CORRELATION_FILES[domain])
    validate_correlation(rules)
    method = config["method"]
    weights = config["severity_weight"]
    results = sorted(results, key=lambda result: result.module)
    registry = API_REGISTRY if domain == "api" else REGISTRY

    items = [item for result in results if result.status == "ok" for item in result.evidence]
    by_module = {result.module: result.evidence for result in results if result.status == "ok"}

    # coverage: the cheap stage is expected to run every cheap module
    expected = sorted(name for name, module in registry.items() if module.cost == "cheap")
    ok = sorted(result.module for result in results if result.status == "ok")
    failed = sorted(result.module for result in results if result.status != "ok")
    missing = sorted(name for name in expected if name not in {result.module for result in results})

    # scores: module scores, correlation rules and the combined risk
    module_scores, fired, correlation_risk, combined = _score(by_module, weights, method, rules)

    # per-module summaries
    summaries = []
    for result in results:
        evidence = result.evidence if result.status == "ok" else []
        top = max((item.severity for item in evidence), key=lambda s: SEVERITY_RANK[s], default=Severity.INFO)
        count = lambda direction: sum(1 for item in evidence if item.direction == direction)
        summaries.append(
            ModuleSummary(
                module=result.module,
                status=result.status,
                risk_score=round(module_scores.get(result.module, 0.0), 3),
                max_severity=top,
                risk=count(Direction.RISK),
                benign=count(Direction.BENIGN),
                gap=count(Direction.GAP),
                neutral=count(Direction.NEUTRAL),
            )
        )

    risk_signals = _ordered_signals(items, Direction.RISK)
    benign_signals = _ordered_signals(items, Direction.BENIGN)
    gap_signals = _ordered_signals(items, Direction.GAP)

    # drop-one contributions: recompute the combined risk without each risk signal
    contributions = []
    for signal in risk_signals:
        reduced = {name: [i for i in evidence if i.signal != signal] for name, evidence in by_module.items()}
        without = _score(reduced, weights, method, rules)[3]
        contributions.append(Contribution(signal=signal, delta=round(combined - without, 3)))
    contributions.sort(key=lambda c: (-c.delta, c.signal))

    # conflicts: strong benign evidence next to serious risk evidence
    rule = config["conflict"]
    min_rank = SEVERITY_RANK[Severity(rule["min_risk_severity"])]
    strong_benign = {i.signal for i in items if i.direction == Direction.BENIGN and i.confidence >= rule["min_benign_confidence"]}
    serious_risk = {i.signal for i in items if i.direction == Direction.RISK and SEVERITY_RANK[i.severity] >= min_rank}
    conflicts = [Conflict(benign=b, risk=r) for b in sorted(strong_benign) for r in sorted(serious_risk)]

    # uncertainty: missing, stale or conflicting information
    settings = config["uncertainty"]
    uncertainty_parts = [settings["gap_weights"].get(signal, settings["default_gap"]) for signal in gap_signals]
    uncertainty_parts += [settings["module_failed"]] * len(failed)
    uncertainty_parts += [settings["module_missing"]] * len(missing)
    uncertainty_parts += [settings["conflict"]] * min(len(conflicts), 2)
    uncertainty = combine(uncertainty_parts, "noisy_or")

    if domain == "api":
        features = {name: round(module_scores.get(module_name, 0.0), 3) for module_name, name in API_MODULE_FEATURES.items()}
        features.update({
            "combined_risk": round(combined, 3),
            "correlation_risk": round(correlation_risk, 3),
            "known_bad_source": "api.known_bad_source" in risk_signals,
            "allowlisted": "api.allowlisted_client" in benign_signals,
            "requests": _first_data(by_module.get("api_behaviour", []), "requests"),
        })
    else:
        features = _link_features(by_module, risk_signals, gap_signals, module_scores, combined, correlation_risk)

    return FusedEvidence(
        domain=domain,
        method=method,
        event_id=event_id,
        scores=Scores(combined_risk=round(combined, 3), data_uncertainty=round(uncertainty, 3)),
        features=features,
        max_severity=max((i.severity for i in items), key=lambda s: SEVERITY_RANK[s], default=Severity.INFO),
        risk_signals=risk_signals,
        benign_signals=benign_signals,
        gap_signals=gap_signals,
        correlations=[
            Correlation(id=r["id"], signals=sorted({s for g in r["require"] for s in g if s in risk_signals}), risk=r["risk"], why=r["why"])
            for r in sorted(fired, key=lambda r: (-r["risk"], r["id"]))
        ],
        contributions=contributions,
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


def _link_features(by_module, risk_signals, gap_signals, module_scores, combined, correlation_risk) -> dict:
    """The named features of a link event, as the rules, the AI and the aggregator have always read them."""
    reputation = _first_data(by_module.get("reputation", []), "reputation") or "unavailable"
    brand = next((i for i in by_module.get("typosquatting", []) if i.signal == "brand.impersonation"), None)
    features = {
        "url_risk": 0.0, "domain_risk": 0.0, "impersonation_risk": 0.0, "reputation_risk": 0.0,
        "combined_risk": round(combined, 3),
        "correlation_risk": round(correlation_risk, 3),
        "reputation": reputation,
        "domain_age_days": _first_data(by_module.get("domain_analyzer", []), "domain_age_days"),
        "suspicious_tld": "domain.suspicious_tld" in risk_signals,
        "impersonated_brand": brand.evidence.get("reference") if brand else None,
        "impersonation_technique": brand.evidence.get("technique") if brand else None,
        "impersonation_similarity": brand.evidence.get("similarity") if brand else None,
        "threat_feeds_stale": "rep.feeds_stale" in gap_signals,
    }
    for module_name, feature in MODULE_FEATURES.items():
        features[feature] = round(module_scores.get(module_name, 0.0), 3)
    return features
