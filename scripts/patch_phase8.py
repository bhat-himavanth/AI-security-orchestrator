"""Adds the adaptive endpoints to main.py and the routed evaluation to evaluate.py. Safe to run twice."""
from pathlib import Path


def patch(path: str, pairs: list[tuple[str, str]], skip_if_present: str) -> None:
    file = Path(path)
    text = file.read_text()
    if skip_if_present in text:
        print(f"already patched: {path}")
        return
    for old, new in pairs:
        assert old in text, f"{path}: text not found: {old[:70]!r}"
        text = text.replace(old, new, 1)
    file.write_text(text)
    print(f"patched: {path}")


patch("backend/app/main.py", [
    ('version="0.7.0"', 'version="0.8.0"'),
    ('from app.ai import AiError, AiOutcome, ai_status, decide_ai, unload_model\n',
     'from app.adaptive import AdaptiveOutcome, Mode, analyze_adaptive, decide_adaptive, reset_stats, stats_report\n'
     'from app.ai import AiError, AiOutcome, ai_status, decide_ai, unload_model\n'),
    ('@app.get("/signals")\n', '''@app.post("/decide/adaptive", response_model=AdaptiveOutcome)
def decide_with_routing(fused: FusedEvidence, mode: Mode | None = None):
    return decide_adaptive(fused, mode)


@app.post("/analyze/adaptive")
def analyze_with_routing(event: SecurityEvent, mode: Mode | None = None):
    started = time.perf_counter()
    results, fused, outcome = analyze_adaptive(event, mode)
    return {
        "event_id": event.event_id,
        "module_results": results,
        "fused": fused,
        "outcome": outcome,
        "processing_time_ms": round((time.perf_counter() - started) * 1000, 3),
    }


@app.get("/adaptive/stats")
def adaptive_stats():
    return stats_report()


@app.post("/adaptive/stats/reset")
def adaptive_stats_reset():
    reset_stats()
    return {"status": "reset"}


@app.get("/signals")
'''),
], skip_if_present="/decide/adaptive")

patch("backend/app/evaluate.py", [
    ('    add --ai to evaluate the local AI instead of the baseline rules (slow: one model call per event)\n',
     '    add --ai to evaluate the local AI instead of the baseline rules (slow: one model call per event)\n'
     '    add --adaptive (or --mode=adaptive|baseline_only|ai_always) to evaluate the routed pipeline\n'),
    ('from app.ai import STATS, decide_ai\n',
     'from app.adaptive import analyze_adaptive, reset_stats, stats_report\nfrom app.ai import STATS, decide_ai\n'),
    ('def load_rows(path: str) -> list[dict]:\n', '''def adaptive_decider(mode: str = "adaptive", ai_client=None) -> Callable[[SecurityEvent], Decision]:
    def decide(event: SecurityEvent) -> Decision:
        return analyze_adaptive(event, mode, ai_client=ai_client)[2].decision

    return decide


def load_rows(path: str) -> list[dict]:
'''),
    ('''f"mean {ai['mean_latency_ms']} ms per call; tokens in/out: {ai['prompt_tokens']}/{ai['output_tokens']}")
''', '''f"mean {ai['mean_latency_ms']} ms per call; tokens in/out: {ai['prompt_tokens']}/{ai['output_tokens']}")
    if result.get("adaptive"):
        routed = result["adaptive"]
        print(f"Routing: {routed['by_route']}; the AI was called for {routed['ai_calls']} of {routed['events']} events "
              f"and avoided for {routed['ai_avoided']} (about {routed['estimated_ai_ms_saved']} ms of model time saved)")
'''),
    ('''    use_ai = "--ai" in sys.argv
    result = evaluate(load_rows(arguments[0]), ai_decider if use_ai else baseline_decider)
    if use_ai:
''', '''    use_ai = "--ai" in sys.argv
    mode = next((argument.split("=", 1)[1] for argument in sys.argv[1:] if argument.startswith("--mode=")), None)
    use_adaptive = mode is not None or "--adaptive" in sys.argv
    if use_adaptive:
        reset_stats()
        decider = adaptive_decider(mode or "adaptive")
    else:
        decider = ai_decider if use_ai else baseline_decider
    result = evaluate(load_rows(arguments[0]), decider)
    if use_ai or use_adaptive:
'''),
    ('''    print(json.dumps(result, indent=2)) if "--json" in sys.argv else print_report(result)
''', '''    if use_adaptive:
        result["adaptive"] = stats_report()
    print(json.dumps(result, indent=2)) if "--json" in sys.argv else print_report(result)
'''),
], skip_if_present="adaptive_decider")
