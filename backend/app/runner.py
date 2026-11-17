import time
from concurrent.futures import ThreadPoolExecutor

from app.schemas import ModuleResult, SecurityEvent
from app.security_modules.registry import find_module, registry_for


def _run_one(event: SecurityEvent, name: str) -> ModuleResult:
    module = find_module(name)
    started = time.perf_counter()

    try:
        evidence = module.analyze(event)
        for number, item in enumerate(evidence, start=1):
            item.evidence_id = f"{event.event_id}/{name}/{number}"
        status, error = "ok", None
    except Exception as exc:
        evidence, status, error = [], "error", f"{type(exc).__name__}: {exc}"

    duration_ms = round((time.perf_counter() - started) * 1000, 3)
    return ModuleResult(
        module=name,
        version=module.version,
        cost=module.cost,
        status=status,
        duration_ms=duration_ms,
        evidence=evidence,
        error=error,
    )


def run_modules(event: SecurityEvent, names: list[str] | None = None, parallel: bool = False) -> list[ModuleResult]:
    """Run the named modules (or all the modules for this kind of event) and never let one failure stop the rest.

    Results come back in the order of `names`, also when the modules run in parallel.
    Parallel runs pay off for slow modules (network calls); the cheap ones finish in milliseconds.
    """
    selected = names if names is not None else list(registry_for(event.event_type))
    if parallel and len(selected) > 1:
        with ThreadPoolExecutor(max_workers=len(selected)) as pool:
            return list(pool.map(lambda name: _run_one(event, name), selected))
    return [_run_one(event, name) for name in selected]
