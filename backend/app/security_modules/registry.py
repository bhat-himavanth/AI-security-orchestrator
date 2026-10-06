from app.security_modules.base import SecurityModule
from app.security_modules.domain_analyzer import DomainAnalyzer
from app.security_modules.reputation import ReputationChecker
from app.security_modules.typosquatting import TyposquattingDetector
from app.security_modules.url_analyzer import UrlAnalyzer

# To add a module later, create it and add one line here.
_MODULES: list[SecurityModule] = [
    UrlAnalyzer(),
    DomainAnalyzer(),
    TyposquattingDetector(),
    ReputationChecker(),
]

REGISTRY: dict[str, SecurityModule] = {module.name: module for module in _MODULES}
