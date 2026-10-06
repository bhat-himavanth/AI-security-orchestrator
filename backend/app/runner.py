import time

from app.schemas import ModuleResult, SecurityEvent
from app.security_modules.registry import REGISTRY


def run_modules(event: SecurityEvent, names: list[str] | None = None) -> list[ModuleResult]:
    """Run the named modules (or all of them) and never let one failure stop the rest."""
    selected = names if names is not None else list(REGISTRY)
    results = []

    for name in selected:
        module = REGISTRY[name]
        started = time.perf_counter()

        try:
            evidence = module.analyze(event)
            status, error = "ok", None
        except Exception as exc:
            evidence, status, error = [], "error", f"{type(exc).__name__}: {exc}"

        duration_ms = round((time.perf_counter() - started) * 1000, 3)
        results.append(
            ModuleResult(
                module=name,
                status=status,
                duration_ms=duration_ms,
                evidence=evidence,
                error=error,
            )
        )

    return results
