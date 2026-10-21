"""Adds the policy endpoints to main.py and the governed evaluation to evaluate.py. Safe to run twice."""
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
    ('version="0.8.0"', 'version="0.9.0"'),
    ('from app.intel.paths import intel_enabled\n',
     'from app.intel.paths import intel_enabled\n'
     'from app.policy import (\n'
     '    GovernedOutcome,\n'
     '    PolicyDecision,\n'
     '    PolicyMode,\n'
     '    PolicyRequest,\n'
     '    analyze_governed,\n'
     '    decide_governed,\n'
     '    evaluate_policy,\n'
     '    policy_summary,\n'
     '    reset_state,\n'
     ')\n'
     'from app.policy import stats_report as policy_stats_report\n'),
    ('@app.get("/signals")\n', '''@app.post("/policy/evaluate", response_model=PolicyDecision)
def policy_check(request: PolicyRequest, policy_mode: PolicyMode | None = None):
    return evaluate_policy(request.decision, request.baseline, request.route, policy_mode)


@app.post("/decide/governed", response_model=GovernedOutcome)
def decide_with_policy(fused: FusedEvidence, mode: Mode | None = None, policy_mode: PolicyMode | None = None):
    return decide_governed(fused, mode, policy_mode)


@app.post("/analyze/governed")
def analyze_with_policy(event: SecurityEvent, mode: Mode | None = None, policy_mode: PolicyMode | None = None):
    started = time.perf_counter()
    results, fused, governed = analyze_governed(event, mode, policy_mode)
    return {
        "event_id": event.event_id,
        "module_results": results,
        "fused": fused,
        "governed": governed,
        "processing_time_ms": round((time.perf_counter() - started) * 1000, 3),
    }


@app.get("/policy")
def policy_info():
    return policy_summary()


@app.get("/policy/stats")
def policy_stats():
    return policy_stats_report()


@app.post("/policy/stats/reset")
def policy_stats_reset():
    reset_state()
    return {"status": "reset"}


@app.get("/signals")
'''),
], skip_if_present="/policy/evaluate")

patch("backend/app/evaluate.py", [
    ('    add --adaptive (or --mode=adaptive|baseline_only|ai_always) to evaluate the routed pipeline\n',
     '    add --adaptive (or --mode=adaptive|baseline_only|ai_always) to evaluate the routed pipeline\n'
     '    add --governed (or --policy=advisory|semi_auto|auto) to apply the policy engine on top and count approvals\n'),
    ('from app.fusion import fuse\n',
     'from app.fusion import fuse\n'
     'from app.policy import analyze_governed\n'
     'from app.policy import reset_state as reset_policy\n'
     'from app.policy import stats_report as policy_stats\n'),
    ('def load_rows(path: str) -> list[dict]:\n', '''def governed_decider(mode: str = "adaptive", policy_mode=None, ai_client=None) -> Callable[[SecurityEvent], Decision]:
    """The decision after the policy: its action is the final action, which may differ from the recommendation."""
    def decide(event: SecurityEvent) -> Decision:
        governed = analyze_governed(event, mode, policy_mode, ai_client)[2]
        return governed.outcome.decision.model_copy(update={"recommended_action": governed.policy.final_action})

    return decide


def load_rows(path: str) -> list[dict]:
'''),
    ('''f"and avoided for {routed['ai_avoided']} (about {routed['estimated_ai_ms_saved']} ms of model time saved)")
''', '''f"and avoided for {routed['ai_avoided']} (about {routed['estimated_ai_ms_saved']} ms of model time saved)")
    if result.get("policy"):
        governed = result["policy"]
        print(f"Policy: {governed['evaluated']} evaluated, {governed['changed']} changed, "
              f"{governed['pending_approval']} waiting for approval ({governed['pending_approval_rate']}); rules fired: {governed['by_rule']}")
'''),
    ('''    use_adaptive = mode is not None or "--adaptive" in sys.argv
    if use_adaptive:
        reset_stats()
        decider = adaptive_decider(mode or "adaptive")
''', '''    policy_mode = next((argument.split("=", 1)[1] for argument in sys.argv[1:] if argument.startswith("--policy=")), None)
    use_governed = "--governed" in sys.argv or policy_mode is not None
    use_adaptive = use_governed or mode is not None or "--adaptive" in sys.argv
    if use_adaptive:
        reset_stats()
        reset_policy()
        decider = governed_decider(mode or "adaptive", policy_mode) if use_governed else adaptive_decider(mode or "adaptive")
'''),
    ('''        result["adaptive"] = stats_report()
''', '''        result["adaptive"] = stats_report()
    if use_governed:
        result["policy"] = policy_stats()
'''),
], skip_if_present="governed_decider")
