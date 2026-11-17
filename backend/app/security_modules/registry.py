from app.apisec.modules import ApiAuth, ApiBehaviour, ApiRequest, ApiResponse
from app.security_modules.base import SecurityModule
from app.security_modules.domain_analyzer import DomainAnalyzer
from app.security_modules.reputation import ReputationChecker
from app.security_modules.typosquatting import TyposquattingDetector
from app.security_modules.url_analyzer import UrlAnalyzer

_MODULES: list[SecurityModule] = [
    UrlAnalyzer(),
    DomainAnalyzer(),
    TyposquattingDetector(),
    ReputationChecker(),
]

# The link (phishing) checks. Many tools (aggregator, experiments, ATT&CK tagger) read this list as it always was.
REGISTRY: dict[str, SecurityModule] = {module.name: module for module in _MODULES}

# The API checks (Phase 25). They read the facts that app/apisec/collect.py builds from a batch of API requests.
API_REGISTRY: dict[str, SecurityModule] = {module.name: module for module in [ApiRequest(), ApiBehaviour(), ApiAuth(), ApiResponse()]}


def is_api_event(event_type: str) -> bool:
    return event_type == "api" or event_type.startswith("api_")


def registry_for(event_type: str) -> dict[str, SecurityModule]:
    """The modules that analyse this kind of event."""
    return API_REGISTRY if is_api_event(event_type) else REGISTRY


def find_module(name: str) -> SecurityModule:
    return REGISTRY[name] if name in REGISTRY else API_REGISTRY[name]
