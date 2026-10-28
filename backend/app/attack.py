"""MITRE ATT&CK tags for what the pipeline finds.

    python -m app.attack catalog
    python -m app.attack coverage
    python -m app.attack explain ID
    python -m app.attack tag --url URL [--age DAYS]
    python -m app.attack verify STIX_FILE
    python -m app.attack dataset NAME [--split test] [--limit N] [--layer FILE]
    python -m app.attack audit [--limit N] [--layer FILE]

Every finding the modules, the correlation rules and the mail rules can report is mapped, in data/attack.json, to the ATT&CK
techniques it is evidence for, or marked there as having no technique, with a reason. Nothing in the pipeline changes: the tags are
derived from signal names whenever they are asked for and are never stored, so a newer ATT&CK version re-tags old records.

A tag is a statement about the evidence, not about the sender. Two strengths exist:
  observed   at least one signal is a defining property of the technique (a double file extension, a feed listing the exact URL)
  suspected  only signals that are also common in harmless traffic point to it
"""
import argparse
import json
import re
import sys
from collections import Counter, deque
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app import audit
from app import dataset as datasets
from app import experiment, stats
from app.fusion import FusedEvidence, fuse
from app.runner import run_modules
from app.schemas import Direction, SecurityEvent, Severity, SEVERITY_RANK
from app.security_modules.registry import REGISTRY
from app.security_modules.utils import load_data
from app.signals import SIGNALS

RELATIONS = ("direct", "supporting")
KINDS = ("signals", "correlations", "mail_rules")
TECHNIQUE_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
TACTIC_ID = re.compile(r"^TA\d{4}$")
TECHNIQUE_URL = "https://attack.mitre.org/techniques/{}/"
ENTRY_KINDS = ("decision", "mail_verdict")


class AttackError(Exception):
    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.message, self.status = message, status


Name = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_.-]{1,80}$")]


class TagRequest(BaseModel):
    """Findings to tag, named as the pipeline reports them: signals, correlation rules and mail rules."""

    model_config = ConfigDict(extra="forbid")
    signals: list[Name] = Field(default_factory=list, max_length=100)
    correlations: list[Name] = Field(default_factory=list, max_length=100)
    mail_rules: list[Name] = Field(default_factory=list, max_length=100)


# ---------- the catalog ----------

def known_ids() -> dict[str, set[str]]:
    """Everything that can be mapped: the risk signals, the correlation rules and the mail rules that exist right now."""
    mail = load_data("mailrules.json")
    return {
        "signals": {signal.id for signal in SIGNALS.values() if signal.direction == Direction.RISK} | set(mail["signals"]),
        "correlations": {rule["id"] for rule in load_data("correlation.json")["rules"]},
        "mail_rules": {rule["id"] for rule in mail["rules"]},
    }


def catalog() -> dict:
    found = load_data("attack.json")
    validate(found)
    return found


def validate(found: dict, known: dict[str, set[str]] | None = None) -> None:
    """Fail loudly on a catalog that no longer matches the pipeline, instead of tagging with a stale map."""
    known = known or known_ids()
    attack = found["attack"]
    if not attack.get("version") or attack.get("domain") != "enterprise-attack":
        raise ValueError("attack.version is missing or attack.domain is not enterprise-attack")
    ids, shortnames = set(), set()
    for tactic in found["tactics"]:
        if not TACTIC_ID.match(tactic["id"]) or not tactic["shortname"] or not tactic["name"]:
            raise ValueError(f"tactic {tactic} is not usable")
        if tactic["id"] in ids or tactic["shortname"] in shortnames:
            raise ValueError(f"tactic {tactic['id']} is listed twice")
        ids.add(tactic["id"])
        shortnames.add(tactic["shortname"])
    for technique_id, technique in found["techniques"].items():
        if not TECHNIQUE_ID.match(technique_id) or not technique.get("name"):
            raise ValueError(f"technique '{technique_id}' needs an ID like T1566.002 and a name")
        if ("." in technique_id) != bool(technique.get("parent")):
            raise ValueError(f"technique '{technique_id}': a sub-technique needs a parent name and a technique must not have one")
        if not technique["tactics"] or any(name not in shortnames for name in technique["tactics"]):
            raise ValueError(f"technique '{technique_id}': tactics must be listed in 'tactics'")
    used = set()
    for kind in KINDS:
        mapped, unmapped = found[kind], found["unmapped"][kind]
        for name in list(mapped) + list(unmapped):
            if name not in known[kind]:
                raise ValueError(f"{kind}: '{name}' does not exist in the pipeline")
        for name in set(mapped) & set(unmapped):
            raise ValueError(f"{kind}: '{name}' is both mapped and unmapped")
        for name in sorted(known[kind] - set(mapped) - set(unmapped)):
            raise ValueError(f"{kind}: '{name}' is neither mapped to a technique nor listed as unmapped")
        for name, reason in unmapped.items():
            if not str(reason).strip():
                raise ValueError(f"{kind}: unmapped '{name}' needs a reason")
        for name, links in mapped.items():
            if not links:
                raise ValueError(f"{kind}: '{name}' is mapped to nothing")
            seen = set()
            for link in links:
                if link["technique"] not in found["techniques"]:
                    raise ValueError(f"{kind}: '{name}' names the technique {link['technique']}, which is not in 'techniques'")
                if link["relation"] not in RELATIONS:
                    raise ValueError(f"{kind}: '{name}' has the relation '{link['relation']}'; use one of {RELATIONS}")
                if not str(link.get("why", "")).strip():
                    raise ValueError(f"{kind}: '{name}' -> {link['technique']} needs a 'why'")
                if link["technique"] in seen:
                    raise ValueError(f"{kind}: '{name}' lists {link['technique']} twice")
                seen.add(link["technique"])
                used.add(link["technique"])
    for technique_id in found["techniques"]:
        if technique_id not in used:
            raise ValueError(f"technique {technique_id} is in the catalog but nothing maps to it")


def display_name(technique: dict) -> str:
    return f"{technique['parent']}: {technique['name']}" if technique.get("parent") else technique["name"]


def technique_url(technique_id: str) -> str:
    return TECHNIQUE_URL.format(technique_id.replace(".", "/"))


# ---------- tagging ----------

def worst(first: str | None, second: str | None) -> str | None:
    if first is None or second is None:
        return first or second
    return first if SEVERITY_RANK[Severity(first)] >= SEVERITY_RANK[Severity(second)] else second


def tag(signals=(), correlations=(), mail_rules=(), severities: dict[str, str] | None = None, found: dict | None = None) -> dict:
    """Tags for the findings of one event or one message. Findings the catalog has never heard of are returned, not guessed at."""
    found = found or catalog()
    severities = severities or {}
    present = {"signals": sorted(set(signals)), "correlations": sorted(set(correlations)), "mail_rules": sorted(set(mail_rules))}
    unknown, unmapped, by_technique = [], [], {}
    for kind in KINDS:
        for name in present[kind]:
            if name in found["unmapped"][kind]:
                unmapped.append(name)
            elif name in found[kind]:
                for link in found[kind][name]:
                    entry = by_technique.setdefault(link["technique"], {"direct": False, "severity": None, **{k: [] for k in KINDS}})
                    entry[kind].append(name)
                    entry["direct"] = entry["direct"] or link["relation"] == "direct"
                    entry["severity"] = worst(entry["severity"], severities.get(name))
            elif not (kind == "signals" and name in SIGNALS and SIGNALS[name].direction != Direction.RISK):
                unknown.append(f"{kind}:{name}")  # benign, gap and neutral signals are not evidence for a technique and are skipped
    order = {tactic["shortname"]: place for place, tactic in enumerate(found["tactics"])}
    tags = []
    for technique_id, entry in by_technique.items():
        technique = found["techniques"][technique_id]
        tags.append({
            "technique": technique_id, "name": display_name(technique), "url": technique_url(technique_id),
            "tactics": [{"id": t["id"], "name": t["name"]} for t in found["tactics"] if t["shortname"] in technique["tactics"]],
            "status": "observed" if entry["direct"] else "suspected",
            "support": sum(len(entry[kind]) for kind in KINDS),
            "severity": entry["severity"],
            "signals": entry["signals"], "correlations": entry["correlations"], "mail_rules": entry["mail_rules"],
        })
    tags.sort(key=lambda t: (min(order[name] for name in found["techniques"][t["technique"]]["tactics"]),
                             t["status"] != "observed", -t["support"], t["technique"]))
    return {"attack_version": found["attack"]["version"], "tags": tags, "tactics": group_by_tactic(tags, found),
            "unmapped": unmapped, "unknown": unknown}


def group_by_tactic(tags: list[dict], found: dict) -> list[dict]:
    groups = []
    for tactic in found["tactics"]:
        members = [t["technique"] for t in tags if any(item["id"] == tactic["id"] for item in t["tactics"])]
        if members:
            groups.append({"id": tactic["id"], "name": tactic["name"], "techniques": members})
    return groups


def from_fused(fused: FusedEvidence, found: dict | None = None) -> dict:
    """Tag what the cheap modules and the correlation rules found for one event."""
    severities: dict[str, str] = {}
    for item in fused.evidence:
        if item.direction == Direction.RISK:
            severities[item.signal] = worst(severities.get(item.signal), item.severity.value)
    return tag(fused.risk_signals, [rule.id for rule in fused.correlations], severities=severities, found=found)


def analyze_event(event: SecurityEvent) -> dict:
    """The live endpoint: run the modules, then tag. Advisory: it decides nothing and stores nothing."""
    fused = fuse(event.event_id, run_modules(event))
    result = from_fused(fused)
    return {"event_id": event.event_id, "combined_risk": fused.scores.combined_risk, "risk_signals": fused.risk_signals, **result,
            "note": "Advisory only: tags say what the evidence is consistent with. This endpoint decides nothing and stores nothing."}


def tag_request(signals: list[str], correlations: list[str], mail_rules: list[str]) -> dict:
    result = tag(signals, correlations, mail_rules)
    if result["unknown"]:
        raise AttackError("unknown: " + ", ".join(result["unknown"]), 422)
    return result


def overview() -> dict:
    found = catalog()
    uses = Counter()
    for kind in KINDS:
        for links in found[kind].values():
            uses.update(link["technique"] for link in links)
    return {
        "attack": found["attack"], "relations": found["relations"],
        "tactics": found["tactics"],
        "techniques": [{"technique": key, "name": display_name(value), "tactics": value["tactics"], "mapped_from": uses[key], "url": technique_url(key)}
                       for key, value in sorted(found["techniques"].items())],
        "unmapped": found["unmapped"],
    }


# ---------- the audit log ----------

def tag_entry(entry: dict, found: dict | None = None) -> tuple[dict, bool] | None:
    """Tags of one stored audit entry, and whether the entry held any risk evidence. Other kinds of entries give None."""
    payload = entry["payload"]
    if entry["kind"] == "decision":
        export = payload["export"]
        risky = [item for item in export["signals"] if item["direction"] == "risk"]
        severities = {item["signal"]: item["severity"] for item in risky}
        result = tag([item["signal"] for item in risky], export["correlations"], severities=severities, found=found)
        return result, bool(risky)
    if entry["kind"] == "mail_verdict":
        result = tag(payload["signals"], mail_rules=payload["rules"], found=found)
        return result, bool(payload["signals"] or payload["rules"])
    return None


def read_entries(store, limit: int) -> list[dict]:
    """The newest `limit` entries of each kind that carries evidence, oldest first."""
    kept = {kind: deque(maxlen=limit) for kind in ENTRY_KINDS}
    for kind in ENTRY_KINDS:
        after = 0
        while True:
            page = store.entries(kind, after_seq=after, limit=audit.MAX_LIMIT)
            if not page:
                break
            kept[kind].extend(page)
            after = page[-1]["seq"]
    return sorted((entry for kind in ENTRY_KINDS for entry in kept[kind]), key=lambda entry: entry["seq"])


def summarize_entries(entries: list[dict], found: dict | None = None) -> dict:
    found = found or catalog()
    counts, observed, tactics = Counter(), Counter(), Counter()
    total = clean = tagged = risk_without_tag = 0
    for entry in entries:
        outcome = tag_entry(entry, found)
        if outcome is None:
            continue
        result, risky = outcome
        total += 1
        if result["tags"]:
            tagged += 1
        elif risky:
            risk_without_tag += 1
        else:
            clean += 1
        for item in result["tags"]:
            counts[item["technique"]] += 1
            observed[item["technique"]] += item["status"] == "observed"
        tactics.update(group["id"] for group in result["tactics"])
    return {
        "attack_version": found["attack"]["version"],
        "entries": total, "clean": clean, "tagged": tagged, "risk_without_tag": risk_without_tag,
        "techniques": [{"technique": key, "name": display_name(found["techniques"][key]), "entries": count, "observed": observed[key]}
                       for key, count in sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))],
        "tactics": [{"id": t["id"], "name": t["name"], "entries": tactics[t["id"]]} for t in found["tactics"] if tactics[t["id"]]],
        "note": "Derived on request from stored signal names. Nothing is written back.",
    }


def audit_summary(limit: int = 500) -> dict:
    return summarize_entries(read_entries(audit.get_store(), max(1, min(limit, 5000))))


# ---------- a labelled dataset ----------

def dataset_report(name: str, split: str = "test", limit: int | None = None) -> dict:
    """How the tags fall on labelled links: which techniques phishing carries and which benign links carry too."""
    rows = datasets.read_dataset(name)
    if split != "all":
        rows = [row for row in rows if row["split"] == split]
    if not rows:
        raise AttackError(f"dataset '{name}' has no events in the '{split}' split", 422)
    if limit:
        rows = sorted(rows, key=lambda row: datasets.hash_key(1, row["event_id"]))[:limit]
    found, names, correlation = catalog(), list(REGISTRY), load_data("correlation.json")
    label_total, any_tag, no_signal, missed = Counter(), Counter(), Counter(), Counter()
    tagged_by = {key: Counter() for key in found["techniques"]}
    observed_by = {key: Counter() for key in found["techniques"]}
    untagged_signals = Counter()
    with experiment.environment(ENABLE_RDAP_LOOKUP="false", INTEL_ENABLED="false"):
        for row in rows:
            payload = {"url": row["url"], **({"domain_age_days": row["domain_age_days"]} if "domain_age_days" in row else {})}
            fused = fuse(row["event_id"], run_modules(SecurityEvent(event_id=row["event_id"], payload=payload), names), correlation=correlation)
            result = from_fused(fused, found)
            label = row["label"]
            label_total[label] += 1
            if result["tags"]:
                any_tag[label] += 1
            elif fused.risk_signals:
                missed[label] += 1
            else:
                no_signal[label] += 1
            for item in result["tags"]:
                tagged_by[item["technique"]][label] += 1
                observed_by[item["technique"]][label] += item["status"] == "observed"
            if label == "phishing" and not result["tags"]:
                untagged_signals.update(fused.risk_signals)
    phishing, benign = label_total["phishing"], label_total["benign"]
    if not phishing or not benign:
        raise AttackError("the report needs both phishing and benign events", 422)
    techniques = []
    for key, counter in tagged_by.items():
        tagged = counter["phishing"] + counter["benign"]
        if tagged:
            techniques.append({
                "technique": key, "name": display_name(found["techniques"][key]),
                "tagged": tagged, "phishing": counter["phishing"], "benign": counter["benign"],
                "observed": sum(observed_by[key].values()),
                "precision": counter["phishing"] / tagged, "share_of_phishing": counter["phishing"] / phishing,
                "share_of_benign": counter["benign"] / benign,
            })
    techniques.sort(key=lambda item: (-item["share_of_phishing"], item["technique"]))
    meta = datasets.read_meta(name)
    return {
        "attack_version": found["attack"]["version"], "dataset": name, "split": split, "events": phishing + benign,
        "phishing": phishing, "benign": benign, "synthetic": bool(meta.get("synthetic")),
        "phishing_tagged": any_tag["phishing"], "benign_tagged": any_tag["benign"],
        "phishing_signal_but_no_tag": missed["phishing"], "phishing_no_signal": no_signal["phishing"],
        "phishing_tagged_interval": stats.wilson(any_tag["phishing"], phishing),
        "benign_tagged_interval": stats.wilson(any_tag["benign"], benign),
        "techniques": techniques,
        "untagged_phishing_signals": untagged_signals.most_common(6),
    }


# ---------- the Navigator layer ----------

def layer(name: str, description: str, scores: dict[str, tuple[float, str]], maximum: float, found: dict | None = None) -> dict:
    """A layer file for the ATT&CK Navigator (layer format 4.5). scores: technique ID -> (score, comment)."""
    found = found or catalog()
    return {
        "name": name, "description": description, "domain": found["attack"]["domain"],
        "versions": {"attack": found["attack"]["version"].split(".")[0], "navigator": "5.2.0", "layer": "4.5"},
        "sorting": 3,
        "layout": {"layout": "side", "showName": True, "showID": True, "expandedSubtechniques": "annotated"},
        "hideDisabled": False,
        "techniques": [{"techniqueID": key, "score": round(score, 1), "comment": comment} for key, (score, comment) in sorted(scores.items())],
        "gradient": {"colors": ["#ffe8cc", "#d9480f"], "minValue": 0, "maxValue": maximum},
    }


def layer_from_audit(summary: dict) -> dict:
    scores = {item["technique"]: (item["entries"], f"{item['entries']} audit entries, {item['observed']} with a defining signal") for item in summary["techniques"]}
    peak = max([item["entries"] for item in summary["techniques"]], default=1)
    return layer("Techniques seen in the audit log", f"Audit entries tagged per technique ({summary['entries']} entries). Tags are hand-mapped, not proof.", scores, peak)


def layer_from_dataset(report: dict) -> dict:
    scores = {item["technique"]: (100 * item["share_of_phishing"],
                                  f"{item['phishing']} of {report['phishing']} phishing events; {item['benign']} of {report['benign']} benign events; precision {100 * item['precision']:.0f}%")
              for item in report["techniques"]}
    return layer(f"Techniques on {report['dataset']} ({report['split']})", "Score = share of phishing events carrying the tag (percent)." + (" SYNTHETIC data." if report["synthetic"] else ""), scores, 100)


# ---------- checking the catalog against the official ATT&CK data ----------

def verify(path: str, found: dict | None = None) -> dict:
    """Compare the catalog with an official ATT&CK STIX bundle (enterprise-attack-X.Y.json). Returns problems and warnings."""
    found = found or catalog()
    objects = json.loads(Path(path).read_text(encoding="utf-8"))["objects"]
    by_id = {item["id"]: item for item in objects}
    patterns: dict[str, list[dict]] = {}
    tactics, version = {}, None
    for item in objects:
        if item["type"] == "attack-pattern":
            for reference in item.get("external_references", []):
                if reference.get("source_name") == "mitre-attack":
                    patterns.setdefault(reference["external_id"], []).append(item)
        elif item["type"] == "x-mitre-tactic":
            tactics[item["x_mitre_shortname"]] = (item["external_references"][0]["external_id"], item["name"])
        elif item["type"] == "x-mitre-collection":
            version = item.get("x_mitre_version")
    parents = {}
    replaced = {}
    for item in objects:
        if item["type"] == "relationship" and item["relationship_type"] == "subtechnique-of":
            parents[item["source_ref"]] = by_id.get(item["target_ref"])
        elif item["type"] == "relationship" and item["relationship_type"] == "revoked-by":
            replaced[item["source_ref"]] = by_id.get(item["target_ref"])
    problems, warnings = [], []
    if version is None:
        warnings.append("the file holds no ATT&CK version")
    elif version != found["attack"]["version"]:
        warnings.append(f"the catalog was written for ATT&CK {found['attack']['version']}; this file is ATT&CK {version}")
    for tactic in found["tactics"]:
        official = tactics.get(tactic["shortname"])
        if official is None:
            problems.append(f"tactic {tactic['shortname']} is not in ATT&CK {version}")
        elif official != (tactic["id"], tactic["name"]):
            problems.append(f"tactic {tactic['shortname']} is {official[0]} '{official[1]}' in ATT&CK {version}; the catalog says {tactic['id']} '{tactic['name']}'")
    for technique_id, technique in found["techniques"].items():
        candidates = patterns.get(technique_id, [])
        if not candidates:
            problems.append(f"{technique_id} does not exist in ATT&CK {version}")
            continue
        current = [item for item in candidates if not item.get("revoked") and not item.get("x_mitre_deprecated")]
        if not current:
            successor = replaced.get(candidates[0]["id"])
            hint = ""
            if successor is not None:
                new_id = next(r["external_id"] for r in successor["external_references"] if r.get("source_name") == "mitre-attack")
                hint = f"; replaced by {new_id} ({successor['name']})"
            problems.append(f"{technique_id} is revoked or deprecated in ATT&CK {version}{hint}")
            continue
        official = current[0]
        if official["name"] != technique["name"]:
            problems.append(f"{technique_id} is named '{official['name']}' in ATT&CK {version}; the catalog says '{technique['name']}'")
        parent = parents.get(official["id"])
        if (parent["name"] if parent else None) != technique.get("parent"):
            problems.append(f"{technique_id}: the parent is '{parent['name'] if parent else None}' in ATT&CK {version}; the catalog says '{technique.get('parent')}'")
        phases = sorted(phase["phase_name"] for phase in official.get("kill_chain_phases", []))
        if phases != sorted(technique["tactics"]):
            problems.append(f"{technique_id}: the tactics are {phases} in ATT&CK {version}; the catalog says {sorted(technique['tactics'])}")
        if found["attack"]["domain"] not in official.get("x_mitre_domains", []):
            problems.append(f"{technique_id} is not in the {found['attack']['domain']} domain")
    return {"bundle_version": version, "catalog_version": found["attack"]["version"], "checked": len(found["techniques"]) + len(found["tactics"]),
            "problems": problems, "warnings": warnings}


# ---------- command line ----------

def percent(part: float) -> str:
    return f"{100 * part:.1f}%"


def print_tags(result: dict) -> None:
    if not result["tags"]:
        print("  no technique is supported by this evidence")
    for group in result["tactics"]:
        print(f"{group['name']} ({group['id']})")
        for item in (t for t in result["tags"] if t["technique"] in group["techniques"]):
            print(f"  {item['technique']:<10} {item['name']:<52} {item['status']:<9} support {item['support']}" + (f"  severity {item['severity']}" if item["severity"] else ""))
            for kind in KINDS:
                if item[kind]:
                    print(f"             {kind.replace('_', ' ')}: {', '.join(item[kind])}")
    if result["unmapped"]:
        print("Seen, but no technique describes them: " + ", ".join(result["unmapped"]))
    if result["unknown"]:
        print("Not in the catalog: " + ", ".join(result["unknown"]))


def print_dataset(report: dict) -> None:
    low, high = report["phishing_tagged_interval"]
    print(f"ATT&CK {report['attack_version']}   dataset {report['dataset']} ({report['split']})   {report['events']} events: {report['phishing']} phishing, {report['benign']} benign")
    if report["synthetic"]:
        print("WARNING: SYNTHETIC data. The shares below show the tooling works; they say nothing about real phishing.")
    print(f"Phishing events with at least one tag: {report['phishing_tagged']} of {report['phishing']} ({percent(report['phishing_tagged'] / report['phishing'])}, 95% interval {percent(low)} to {percent(high)})")
    low, high = report["benign_tagged_interval"]
    print(f"Benign events with at least one tag:   {report['benign_tagged']} of {report['benign']} ({percent(report['benign_tagged'] / report['benign'])}, 95% interval {percent(low)} to {percent(high)})")
    print(f"Phishing events with findings but no technique: {report['phishing_signal_but_no_tag']};  with no finding at all: {report['phishing_no_signal']}")
    print()
    print(f"{'technique':<10} {'name':<44} {'tagged':>6} {'phishing':>8} {'benign':>6} {'precision':>9} {'of phishing':>11} {'of benign':>9} {'observed':>8}")
    for item in report["techniques"]:
        print(f"{item['technique']:<10} {item['name'][:44]:<44} {item['tagged']:>6} {item['phishing']:>8} {item['benign']:>6} {percent(item['precision']):>9} "
              f"{percent(item['share_of_phishing']):>11} {percent(item['share_of_benign']):>9} {item['observed']:>8}")
    if report["untagged_phishing_signals"]:
        print()
        print("Findings most often present on phishing events that got no tag: " + ", ".join(f"{name} ({count})" for name, count in report["untagged_phishing_signals"]))


def write_layer(path: str, content: dict) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(content, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote the Navigator layer to {path}: open it at https://mitre-attack.github.io/attack-navigator/ with 'Open Existing Layer' then 'Upload from local'.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.attack", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("catalog")
    commands.add_parser("coverage")
    sub = commands.add_parser("explain")
    sub.add_argument("id")
    sub = commands.add_parser("tag")
    sub.add_argument("--url", required=True)
    sub.add_argument("--age", type=int)
    sub = commands.add_parser("verify")
    sub.add_argument("path")
    sub = commands.add_parser("dataset")
    sub.add_argument("name")
    sub.add_argument("--split", default="test")
    sub.add_argument("--limit", type=int)
    sub.add_argument("--layer")
    sub = commands.add_parser("audit")
    sub.add_argument("--limit", type=int, default=500)
    sub.add_argument("--layer")
    args = parser.parse_args(argv)
    try:
        found = catalog()
        if args.command == "catalog":
            info = overview()
            print(f"ATT&CK {info['attack']['version']} ({info['attack']['domain']}), checked {info['attack']['checked']}")
            for tactic in info["tactics"]:
                print(f"{tactic['name']} ({tactic['id']})")
                for item in info["techniques"]:
                    if tactic["shortname"] in item["tactics"]:
                        print(f"  {item['technique']:<10} {item['name']:<52} mapped from {item['mapped_from']} findings")
        elif args.command == "coverage":
            known = known_ids()
            for kind in KINDS:
                mapped, unmapped = sorted(found[kind]), sorted(found["unmapped"][kind])
                print(f"{kind.replace('_', ' ')}: {len(mapped)} mapped, {len(unmapped)} without a technique (of {len(known[kind])})")
                for name in unmapped:
                    print(f"  no technique: {name} - {found['unmapped'][kind][name]}")
        elif args.command == "explain":
            labels = {"signals": "signal", "correlations": "correlation rule", "mail_rules": "mail rule"}
            if TECHNIQUE_ID.match(args.id):
                if args.id not in found["techniques"]:
                    raise AttackError(f"{args.id} is not in the catalog", 404)
                print(f"{args.id}  {display_name(found['techniques'][args.id])}  {technique_url(args.id)}")
                for kind in KINDS:
                    for name, links in found[kind].items():
                        for link in links:
                            if link["technique"] == args.id:
                                print(f"  {labels[kind]} {name} ({link['relation']}): {link['why']}")
            else:
                hits = 0
                for kind in KINDS:
                    for link in found[kind].get(args.id, []):
                        hits += 1
                        print(f"{args.id} -> {link['technique']} {display_name(found['techniques'][link['technique']])} ({link['relation']}): {link['why']}")
                    if args.id in found["unmapped"][kind]:
                        hits += 1
                        print(f"{args.id} has no technique: {found['unmapped'][kind][args.id]}")
                if not hits:
                    raise AttackError(f"'{args.id}' is not a signal, correlation rule, mail rule or technique of the catalog", 404)
        elif args.command == "tag":
            event = SecurityEvent(event_id="attack-cli", payload={"url": args.url, **({"domain_age_days": args.age} if args.age is not None else {})})
            fused = fuse(event.event_id, run_modules(event))
            print(f"ATT&CK {found['attack']['version']}   combined risk {fused.scores.combined_risk}   risk signals: {', '.join(fused.risk_signals) or 'none'}")
            print_tags(from_fused(fused, found))
        elif args.command == "verify":
            result = verify(args.path, found)
            print(f"Checked {result['checked']} catalog entries against ATT&CK {result['bundle_version']} (the catalog was written for {result['catalog_version']})")
            for line in result["warnings"]:
                print("WARNING: " + line)
            for line in result["problems"]:
                print("PROBLEM: " + line)
            print("Catalog matches the official data." if not result["problems"] else f"{len(result['problems'])} problem(s): fix data/attack.json.")
            return 0 if not result["problems"] else 1
        elif args.command == "dataset":
            report = dataset_report(args.name, args.split, args.limit)
            print_dataset(report)
            if args.layer:
                write_layer(args.layer, layer_from_dataset(report))
        else:
            summary = audit_summary(args.limit)
            print(f"ATT&CK {summary['attack_version']}   {summary['entries']} audit entries read: {summary['tagged']} tagged, {summary['risk_without_tag']} with findings but no technique, {summary['clean']} without risk evidence")
            for item in summary["techniques"]:
                print(f"  {item['technique']:<10} {item['name']:<52} {item['entries']:>5} entries, {item['observed']} with a defining signal")
            if args.layer:
                write_layer(args.layer, layer_from_audit(summary))
    except AttackError as error:
        print(f"error: {error.message}")
        return 2
    except (ValueError, OSError) as error:  # a broken catalog, an unknown dataset, a missing file
        print(f"error: {error}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
