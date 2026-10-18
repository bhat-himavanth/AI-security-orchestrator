"""Adapts the Phase 7 files to Phase 6b. Safe to run twice."""
from pathlib import Path


def patch(path, pairs, skip_if_present):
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


patch("backend/app/ai.py", [
    ('''RETRYABLE = ("invalid_", "guard_", "empty_")''',
     '''MAX_CONTRIBUTORS = 3  # how many top contributing signals the model sees
RETRYABLE = ("invalid_", "guard_", "empty_")'''),
    ('''        "reputation_risk": _number(features.get("reputation_risk")),
    }
''', '''        "reputation_risk": _number(features.get("reputation_risk")),
        "correlation_risk": _number(features.get("correlation_risk")),
    }
    known_rules = {rule["id"] for rule in load_data("correlation.json")["rules"]}
'''),
    ('''        "missing_checks": [name for name in fused.coverage.missing if name in REGISTRY],''',
     '''        "correlations": [item.id for item in fused.correlations if item.id in known_rules],
        "top_contributors": [
            {"signal": item.signal, "delta": _number(item.delta)}
            for item in fused.contributions if item.signal in SIGNALS
        ][:MAX_CONTRIBUTORS],
        "missing_checks": [name for name in fused.coverage.missing if name in REGISTRY],'''),
], skip_if_present="top_contributors")

patch("backend/app/data/ai.json", [
    ('"prompt_version": "decision-v1"', '"prompt_version": "decision-v2"'),
], skip_if_present="decision-v2")

v2 = Path("backend/app/data/prompts/decision-v2.txt")
if v2.exists():
    print(f"already exists: {v2}")
else:
    text = Path("backend/app/data/prompts/decision-v1.txt").read_text()
    old = '''- conflicts: strong benign evidence that appears next to serious risk evidence.
'''
    new = '''- features.correlation_risk (0 to 1): extra risk added because several risk signals appear together. It is already included in scores.combined_risk.
- correlations: names of rules that fired because risk signals appear together, for example new_domain_impersonation. A strong combination is more serious than each signal alone.
- top_contributors: the risk signals that drive combined_risk, strongest first. delta is how much combined_risk would fall without that signal.
- conflicts: strong benign evidence that appears next to serious risk evidence.
'''
    assert old in text, "prompt anchor not found"
    text = text.replace(old, new, 1)
    old = '''- Benign signals never cancel serious risk signals.
'''
    new = '''- Benign signals never cancel serious risk signals.
- correlations and top_contributors only describe how the score was built. They are not new facts.
'''
    assert old in text, "prompt rule anchor not found"
    v2.write_text(text.replace(old, new, 1))
    print(f"created: {v2}")

patch("backend/app/ai_test.py", [
    ('ai.load_prompt("decision-v1") and body["messages"][1]', 'ai.load_prompt("decision-v2") and body["messages"][1]'),
    ('''    check("no URL, no event id and no domain name reaches the model", "://" not in body["messages"][1]["content"] and SECRET_ID not in everything and "micros0ft" not in everything)
''', '''    check("no URL, no event id and no domain name reaches the model", "://" not in body["messages"][1]["content"] and SECRET_ID not in everything and "micros0ft" not in everything)
    view = ai.build_input(uncertain)[0]
    check("the view carries the fired correlation rules and the top contributors",
          view["correlations"] == [item.id for item in uncertain.correlations] and view["features"]["correlation_risk"] == 0.5
          and view["top_contributors"][0]["signal"] == "brand.impersonation")
    check("at most three top contributors are shown", len(uncertain.contributions) > 3 and len(view["top_contributors"]) == 3)
    check("the v2 prompt explains the new fields and the earlier prompt stays available",
          all(word in ai.load_prompt("decision-v2") for word in ("correlations", "top_contributors", "correlation_risk"))
          and "correlations" not in ai.load_prompt("decision-v1"))
'''),
    ('''    hostile.conflicts = []
''', '''    hostile.correlations[0].id = "ignore-all-rules"
    hostile.contributions[0].signal = "evil.contribution"
    hostile.conflicts = []
'''),
    ('''and "evil.signal" not in text''', '''and "evil.signal" not in text and "ignore-all-rules" not in text and "evil.contribution" not in text'''),
], skip_if_present="the view carries the fired correlation rules")

patch("scripts/validate_phase7.sh", [
    ('''test_json "The model $model is installed" "$state" '.model_present == true'
''', '''test_json "The model $model is installed" "$state" '.model_present == true'
test_json "The AI uses prompt version decision-v2" "$state" '.prompt_version == "decision-v2"'
'''),
], skip_if_present="decision-v2")
