"""Tags of the API signals: the OWASP API Security Top 10 (2023) category and the MITRE ATT&CK techniques.

The mapping lives in data/apisec.json ("tags"), so a new OWASP edition changes one file. Injection has no category of
its own in the 2023 API list, so injection signals carry an ATT&CK tag only.
"""
from app.security_modules.utils import load_data


def tag_signals(signals: list[str], config: dict | None = None) -> dict:
    """OWASP categories and ATT&CK techniques of these signals, each once, in the order of the signals."""
    config = config or load_data("apisec.json")
    owasp: dict[str, None] = {}
    attack: dict[str, None] = {}
    for signal in signals:
        tags = config["tags"].get(signal, {})
        owasp.update(dict.fromkeys(tags.get("owasp", [])))
        attack.update(dict.fromkeys(tags.get("attack", [])))
    return {
        "owasp": [{"id": item, "name": config["owasp_names"].get(item, item)} for item in owasp],
        "attack": [{"id": item, "name": config["attack_names"].get(item, item)} for item in attack],
    }


def validate_tags(config: dict, signals: dict) -> list[str]:
    """Problems with the mapping: unknown signals, untagged risk signals, names missing for an id."""
    problems = [f"tag for unknown signal {name}" for name in config["tags"] if name not in signals]
    problems += [f"risk signal {name} has no tag entry" for name, signal in signals.items()
                 if signal.direction.value == "risk" and name not in config["tags"]]
    for name, tags in config["tags"].items():
        problems += [f"{name}: no name for {item}" for item in tags.get("owasp", []) if item not in config["owasp_names"]]
        problems += [f"{name}: no name for {item}" for item in tags.get("attack", []) if item not in config["attack_names"]]
    return problems
