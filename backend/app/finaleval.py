"""Phase 20: the final evaluation of the mail pipeline, layer by layer.

    python -m app.finaleval collect NAME --source SPEC [--source SPEC ...] [--model TEXTMODEL] [--feeds on|off]
    python -m app.finaleval show NAME [--point alert_or_higher|review_or_higher|quarantine_or_higher] [--reps N] [--json]
    python -m app.finaleval runs
    python -m app.finaleval report NAME [--urls RUN ...] [--assurance] [--out FILE]

A SPEC is the one of Phase 18 (mbox: or folder:, with label=phishing|benign, source=NAME, and for a Gmail export include= and exclude=).
Unlike a text corpus, whole messages are read, because the headers and the attachments are evidence too.

'collect' is the slow step. For every message it records, and only records, which signals each part of the code raised, what each
link was rated and where it was routed (rules or AI), and how long each part took. No address, text or link is stored. 'show' then
works from these records and takes seconds: it switches the signal families on and off and compares the verdicts.

Configurations (a family is one part of the code, see data/finaleval.json):
    links_only        the link checks alone (Phases 1 to 13)
    links+FAMILY      the link checks and one family
    full              everything that can be replayed on stored mail
    full-FAMILY       everything except one family (what it is worth when the rest is there)
    no_links          every family but the link checks
    FAMILY_only       one family alone

What cannot be replayed: the sandbox (it needs live pages) and the AI (it needs the model). They are measured differently: how often each
would run is counted exactly from the records, and what each would cost is that count times a duration you measure.
The text model is judged only on messages that are not in the training split of its corpus.
"""
import argparse
import email
import hashlib
import json
import os
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from email import policy
from pathlib import Path

from app import experiment, sandbox, stats, textclf, textdata
from app.adaptive import pick_route
from app.decision import decide_baseline
from app.fusion import fuse
from app.ingest import load_config as ingest_config, parse_message
from app.intel.paths import DATA_DIR
from app.mailsignals import Facts, _brands, attachment_signals, auth_signals, judge, link_text_signals, load_rules, registered, sender_signals, text_signals
from app.runner import run_modules
from app.schemas import SecurityEvent
from app.security_modules.utils import load_data

OFFLINE_ORDER = ["link_text", "authentication", "sender", "attachments", "text"]
TIMED = ["links", *OFFLINE_ORDER]
AI_MS_OVERRIDE: float | None = None  # set by --ai-ms: the time of one AI call that you measured, instead of the assumption in routing.json
DATA_FILES = ("mailrules.json", "ingest.json", "sandbox.json", "routing.json", "textclf.json", "finaleval.json")


# ---------- settings ----------

def settings() -> dict:
    found = load_data("finaleval.json")
    validate_settings(found)
    return found


def validate_settings(found: dict) -> None:
    """Fail loudly: a signal that belongs to no family would silently stay switched on in every ablation."""
    families = found["families"]
    if set(families) != set(OFFLINE_ORDER) | {"sandbox"}:
        raise ValueError(f"families must be exactly {OFFLINE_ORDER + ['sandbox']}")
    for name, entry in families.items():
        if entry["offline"] != (name != "sandbox"):
            raise ValueError(f"family '{name}': only the sandbox cannot be replayed offline")
    claimed = [signal for entry in families.values() for signal in entry["signals"]]
    if len(claimed) != len(set(claimed)):
        raise ValueError("a signal is listed in two families")
    known = set(load_data("mailrules.json")["signals"])
    if set(claimed) != known:
        raise ValueError(f"the families must list every mail signal exactly once; difference: {sorted(set(claimed) ^ known)}")
    order = ingest_config()["verdict_order"]
    for point, actions in found["operating_points"].items():
        if not actions or not set(actions) <= set(order):
            raise ValueError(f"operating point '{point}' must list known verdicts")
    if found["default_point"] not in found["operating_points"]:
        raise ValueError("default_point is not an operating point")
    if int(found["bootstrap"]["reps"]) < 0:
        raise ValueError("bootstrap.reps must not be negative")


def final_dir() -> Path:
    return Path(os.getenv("EVAL_DIR") or DATA_DIR / "eval") / "final"


def run_paths(name: str) -> tuple[Path, Path]:
    if not name or not all(ch.isalnum() or ch in "_.-" for ch in name):
        raise ValueError("a name may only hold letters, digits, dot, dash and underscore")
    return final_dir() / f"{name}.meta.json", final_dir() / f"{name}.records.jsonl"


def data_hashes() -> dict:
    return {name: hashlib.sha256((DATA_DIR / name).read_bytes()).hexdigest()[:12] for name in DATA_FILES if (DATA_DIR / name).exists()}


# ---------- reading whole messages ----------

def iter_source(spec: str):
    """(label, source, raw message) for every message a SPEC selects, after the Gmail label filter."""
    kind, path, options = textdata.parse_spec(spec)
    if kind not in ("mbox", "folder"):
        raise ValueError(f"source '{spec}': the final evaluation needs whole messages, use mbox: or folder:")
    label = options.get("label", "")
    if label not in ("phishing", "benign"):
        raise ValueError(f"source '{spec}': this source needs label=phishing or label=benign")
    source = options.get("source", Path(path).name)
    include, exclude = textdata.label_words(options.get("include", "")), textdata.label_words(options.get("exclude", ""))
    limit = int(options["limit"]) if options.get("limit") else None
    for _, raw in textdata.iter_messages(path, limit, int(options.get("seed", 1)), True if kind == "mbox" else None):
        if include or exclude:
            found = textdata.gmail_labels(raw)
            if (include and not found & include) or found & exclude:
                yield None, source, None
                continue
        yield label, source, raw


# ---------- one message ----------

class Context:
    """What the same for every message: the rules, the brands, the routing, the text model."""

    def __init__(self, model):
        self.rules, self.brands, self.ingest = load_rules(), _brands(), ingest_config()
        self.routing, self.model = load_data("routing.json"), model
        self.excluded: set = set()
        self.seen: dict = {}
        self.conflicts: set = set()


def timed(function):
    started = time.perf_counter()
    value = function()
    return value, round((time.perf_counter() - started) * 1000, 3)


def link_pass(links: list[str], routing: dict) -> tuple[list[str], list[str]]:
    """What the rules rate each link, and where the adaptive router would send it (rules or AI). The AI is not called."""
    actions, routes = [], []
    for number, link in enumerate(links, start=1):
        event = SecurityEvent(event_id=f"f-{number}", payload={"url": link})
        fused = fuse(event.event_id, run_modules(event))
        baseline = decide_baseline(fused)
        actions.append(baseline.recommended_action.value)
        routes.append(pick_route(baseline, fused, routing)["path"])
    return actions, routes


def domain_key(link: str) -> str:
    """A link is reduced to a short hash of its registered domain: enough to count one visit per domain, nothing to read."""
    from urllib.parse import urlsplit
    try:
        host = urlsplit(link).hostname or ""
    except ValueError:  # a malformed host, such as the [placeholder_1] that phishing_pot uses to hide addresses
        host = ""
    return "h" + hashlib.sha256(registered(host).encode()).hexdigest()[:10]


def make_record(raw: bytes, label: str, source: str, ctx: Context) -> tuple[dict | None, str]:
    try:
        parsed = parse_message(raw)
        message = email.message_from_bytes(raw, policy=policy.default)
        extracted = textclf.text_of_message(message)
    except Exception:
        return None, "unreadable"
    digest = textclf.text_digest(extracted.text) if extracted.text.strip() else hashlib.sha256(raw).hexdigest()[:20]
    if digest in ctx.excluded:
        return None, "in the training split of the text model"
    if digest in ctx.seen:
        if ctx.seen[digest] != label:
            ctx.conflicts.add(digest)
        return None, "copy"
    ctx.seen[digest] = label
    ms, signals = {}, {}
    (actions, routes), ms["links"] = timed(lambda: link_pass(parsed.links, ctx.routing))
    htmls = []
    for part in message.walk():
        try:
            if part.get_content_type() == "text/html" and part.get_content_disposition() != "attachment":
                htmls.append(part.get_content())
        except Exception:
            continue
    producers = {
        "link_text": lambda facts: link_text_signals(htmls, ctx.rules, ctx.ingest, ctx.brands, facts),
        "authentication": lambda facts: auth_signals(message, ctx.rules, facts),
        "sender": lambda facts: sender_signals(message, ctx.brands, facts),
        "attachments": lambda facts: attachment_signals(message, ctx.rules, facts),
    }
    for name, produce in producers.items():
        facts = Facts()
        _, ms[name] = timed(lambda: produce(facts))
        signals[name] = sorted(facts.signals)
    text = None
    if ctx.model is not None:
        facts = Facts()

        def score():
            result = textclf.score_extracted(textclf.text_of_message(message), ctx.model)
            text_signals(result, facts)
            return result

        result, ms["text"] = timed(score)
        signals["text"] = sorted(facts.signals)
        text = {key: result.get(key) for key in ("scored", "score", "band")}
    else:
        signals["text"], ms["text"] = [], 0.0
    return {"label": label, "source": source, "digest": digest, "link_keys": [domain_key(link) for link in parsed.links],
            "link_actions": actions, "link_routes": routes, "signals": signals, "text": text, "ms": ms}, ""


# ---------- collecting ----------

def collect(name: str, specs: list[str], model_name: str | None = None, feeds: bool = False, say=print) -> dict:
    found = settings()
    meta_path, records_path = run_paths(name)
    model = textclf.load_model(model_name) if model_name else None
    ctx = Context(model)
    corpus = None
    if model is not None:
        corpus = model.data["training"]["corpus"]
        ctx.excluded = {row["digest"] for row in textdata.read_corpus(corpus) if row["split"] == "train"}
        say(f"text model {model.name} ({model.digest()}), trained on corpus {corpus}: its {len(ctx.excluded)} training messages are left out")
    environments = {"ENABLE_RDAP_LOOKUP": "false"}
    if not feeds:
        environments["INTEL_ENABLED"] = "false"
    records, skipped, read = [], Counter(), 0
    with experiment.environment(**environments):
        for spec in specs:
            for label, source, raw in iter_source(spec):
                read += 1
                if label is None:
                    skipped["label filter"] += 1
                    continue
                record, reason = make_record(raw, label, source, ctx)
                if record is None:
                    skipped[reason] += 1
                else:
                    records.append(record)
                if read % found["progress_every"] == 0:
                    say(f"  ... {read} messages read, {len(records)} used")
    records = [record for record in records if record["digest"] not in ctx.conflicts]
    if ctx.conflicts:
        skipped["conflicting labels"] = len(ctx.conflicts)
    if not records:
        raise ValueError("no message could be used (check the paths, the labels and the label filter)")
    if len({record["label"] for record in records}) < 2:
        raise ValueError("the messages hold only one class; give at least one phishing source and one benign source")
    by_source: dict = {}
    for record in records:
        entry = by_source.setdefault(record["source"], {"label": record["label"], "messages": 0})
        entry["messages"] += 1
    meta = {"name": name, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "sources": specs, "feeds": feeds,
            "model": None if model is None else {"name": model.name, "digest": model.digest(), "corpus": corpus},
            "read": read, "used": len(records), "skipped": dict(skipped), "by_source": by_source,
            "data_hashes": {**experiment.data_fingerprint(), **data_hashes()}}
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    records_path.write_text("".join(json.dumps(record, sort_keys=True) + "\n" for record in records), encoding="utf-8")
    meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True), encoding="utf-8")
    return meta


def load(name: str) -> tuple[dict, list[dict]]:
    meta_path, records_path = run_paths(name)
    if not records_path.exists():
        raise ValueError(f"run '{name}' not found in {final_dir()}. List the runs with 'runs'")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    return meta, [json.loads(line) for line in records_path.read_text(encoding="utf-8").splitlines() if line.strip()]


# ---------- the configurations ----------

def configurations(families: list[str]) -> dict:
    configs = {"links_only": {"links": True, "families": []}}
    configs.update({f"links+{name}": {"links": True, "families": [name]} for name in families})
    configs["full"] = {"links": True, "families": list(families)}
    configs["no_links"] = {"links": False, "families": list(families)}
    configs.update({f"full-{name}": {"links": True, "families": [other for other in families if other != name]} for name in families})
    configs.update({f"{name}_only": {"links": False, "families": [name]} for name in families})
    return configs


def link_verdict_of(record: dict, order: list[str]) -> str:
    strongest = order[0]
    for action in record["link_actions"]:
        if order.index(action) > order.index(strongest):
            strongest = action
    return strongest


def verdicts(records: list[dict], config: dict, order: list[str], rules: dict) -> list[str]:
    """The verdict of every message under one configuration, through the same mail rules as the live pipeline."""
    memo, found = {}, []
    for record in records:
        link = link_verdict_of(record, order) if config["links"] else order[0]
        signals = frozenset(signal for name in config["families"] for signal in record["signals"].get(name, ()))
        key = (link, signals)
        if key not in memo:
            facts = Facts()
            facts.signals = set(signals)
            memo[key] = judge(link, facts, rules)["verdict"]
        found.append(memo[key])
    return found


def families_present(meta: dict) -> list[str]:
    return [name for name in OFFLINE_ORDER if name != "text" or meta.get("model")]


# ---------- measuring ----------

def rates(flags: list[bool], truth: list[bool]) -> dict:
    c = stats.confusion(truth, flags)
    positives, negatives = c["tp"] + c["fn"], c["fp"] + c["tn"]
    return {"tp": c["tp"], "fp": c["fp"], "tn": c["tn"], "fn": c["fn"], "phishing": positives, "benign": negatives,
            "recall": c["recall"], "recall_ci": stats.wilson(c["tp"], positives), "false_positive_rate": c["false_positive_rate"],
            "false_positive_rate_ci": stats.wilson(c["fp"], negatives), "precision": c["precision"]}


def per_source(records: list[dict], flags: list[bool]) -> dict:
    table: dict = {}
    for record, flagged in zip(records, flags):
        entry = table.setdefault(record["source"], {"label": record["label"], "messages": 0, "flagged": 0})
        entry["messages"] += 1
        entry["flagged"] += int(flagged)
    for entry in table.values():
        entry["rate"], entry["ci"] = stats.ratio(entry["flagged"], entry["messages"]), stats.wilson(entry["flagged"], entry["messages"])
    return table


def spread(values: list[float]) -> dict:
    return {"mean": round(sum(values) / len(values), 3) if values else None, "median": experiment.percentile(values, 0.5), "p95": experiment.percentile(values, 0.95)}


def timing(records: list[dict]) -> dict:
    """Milliseconds per message and part, on the machine that collected. The AI and the sandbox are not in it: see 'frequency'."""
    return {name: spread([record["ms"][name] for record in records]) for name in TIMED} | {"all": spread([sum(record["ms"].values()) for record in records])}


def frequency(records: list[dict], full: list[str], order: list[str]) -> dict:
    """How often the two expensive layers would run, counted exactly from the records (the AI is not called, no page is opened)."""
    config = sandbox.load_config()
    result = {}
    for label in ("phishing", "benign"):
        chosen = [(record, verdict) for record, verdict in zip(records, full) if record["label"] == label]
        messages = len(chosen)
        ai_events = sum(route == "ai" for record, _ in chosen for route in record["link_routes"])
        events = sum(len(record["link_routes"]) for record, _ in chosen)
        with_ai = sum(any(route == "ai" for route in record["link_routes"]) for record, _ in chosen)
        visits = decided = candidates = 0
        for record, verdict in chosen:
            if order.index(verdict) >= order.index("QUARANTINE"):
                decided += 1  # already decided: the sandbox would not be asked
                continue
            links = [f"https://{key}.example/" for key in record["link_keys"]]
            picked = sandbox.pick(links, [{"final_action": action} for action in record["link_actions"]], config, order)
            visits += len(picked)
            candidates += 1 if picked else 0
        result[label] = {"messages": messages, "link_events": events, "ai_events": ai_events, "ai_event_share": stats.ratio(ai_events, events),
                         "messages_with_ai": with_ai, "messages_with_ai_share": stats.ratio(with_ai, messages),
                         "ai_calls_per_1000_messages": round(1000 * ai_events / messages, 1) if messages else None,
                         "already_decided": decided, "sandbox_messages": candidates, "sandbox_message_share": stats.ratio(candidates, messages),
                         "sandbox_visits": visits, "sandbox_visits_per_1000_messages": round(1000 * visits / messages, 1) if messages else None}
    result["assumed_ai_ms"] = AI_MS_OVERRIDE or load_data("routing.json")["assumed_ai_ms"]
    result["sandbox_budget_per_hour"] = config["budget_per_hour"]
    result["sandbox_max_per_message"] = config["max_per_message"]
    return result


def analyse(meta: dict, records: list[dict], point: str | None = None, reps: int | None = None) -> dict:
    found = settings()
    point = point or found["default_point"]
    if point not in found["operating_points"]:
        raise ValueError(f"operating point must be one of {list(found['operating_points'])}")
    actions = found["operating_points"][point]
    order = ingest_config()["verdict_order"]
    rules = load_rules()
    reps = found["bootstrap"]["reps"] if reps is None else reps
    families = families_present(meta)
    configs = configurations(families)
    truth = [record["label"] == "phishing" for record in records]
    outcome = {name: verdicts(records, config, order, rules) for name, config in configs.items()}
    flags = {name: [verdict in actions for verdict in found_verdicts] for name, found_verdicts in outcome.items()}
    table = {name: rates(flags[name], truth) for name in configs}
    rows = {name: [{"event_id": number, "label": record["label"], "final": verdict, "repeat": 1} for number, (record, verdict) in enumerate(zip(records, outcome[name]))]
            for name in configs}
    settings_for_compare = {"bootstrap": {"reps": reps, "seed": found["bootstrap"]["seed"]}}
    pairs = [("full", "links_only")] + [(f"full-{name}", "full") for name in families] + [(f"links+{name}", "links_only") for name in families]
    compared = {f"{first} vs {second}": experiment.compare_runs(rows[first], rows[second], actions, settings_for_compare, reps) for first, second in pairs}
    return {"point": point, "actions": actions, "families": families, "configs": table, "compare": compared, "by_source": per_source(records, flags["full"]),
            "by_source_links_only": per_source(records, flags["links_only"]), "frequency": frequency(records, outcome["full"], order), "timing": timing(records),
            "verdicts_full": dict(sorted(Counter(outcome["full"]).items())), "phishing": sum(truth), "benign": len(truth) - sum(truth)}


# ---------- printing ----------

def warnings_for(meta: dict, result: dict) -> list[str]:
    notes = []
    found = settings()
    if not meta.get("model"):
        notes.append("No text model was given, so the text family is not evaluated.")
    if not meta.get("feeds"):
        notes.append("The threat feeds were off (offline rules only). Old mail would be judged against today's lists, which is not a fair test of the feeds; run with --feeds on only to see what they add.")
    if result["phishing"] < found["small_class_warning"] or result["benign"] < found["small_class_warning"]:
        notes.append(f"A class has fewer than {found['small_class_warning']} messages: its rates have wide intervals.")
    notes.append("Every source holds one class, so a difference between classes can be a difference between sources (see Phase 18). The false-positive rate of your own mail is the figure least affected by this.")
    notes.append("Link verdicts are the rules' own (baseline); what the AI and the policy would change is not replayed here.")
    return notes


def print_show(meta: dict, result: dict) -> None:
    for note in warnings_for(meta, result):
        print("NOTE: " + note)
    print(f"\nRun {meta['name']}: {meta['used']} messages used of {meta['read']} read ({result['phishing']} phishing, {result['benign']} benign); skipped {meta['skipped']}")
    print(f"Operating point '{result['point']}': a detection is a verdict in {result['actions']}")
    if meta.get("model"):
        print(f"Text model {meta['model']['name']} ({meta['model']['digest']}), trained on {meta['model']['corpus']}; its training messages are not scored")
    header = ["configuration", "recall (95% CI)", "false pos. rate (95% CI)", "benign flagged per 1000", "precision"]
    body = []
    for name, item in result["configs"].items():
        body.append([name, experiment.pct_ci(item["recall"], item["recall_ci"]), experiment.pct_ci(item["false_positive_rate"], item["false_positive_rate_ci"]),
                     "-" if item["false_positive_rate"] is None else f"{item['false_positive_rate'] * 1000:.1f}", experiment.pct(item["precision"])])
    print()
    experiment.print_table(header, body)
    print("\nWhat each family changes (paired, on the same messages; the interval is for first minus second, in percentage points):")
    header = ["comparison", "recall diff (95% CI)", "false pos. diff (95% CI)", "McNemar p (all)"]
    body = []
    for name, item in result["compare"].items():
        cells = []
        for key in ("recall_difference", "false_positive_rate_difference"):
            d = item[key]
            interval = "" if not d["ci"] else f" [{d['ci'][0] * 100:+.1f}, {d['ci'][1] * 100:+.1f}]"
            cells.append("-" if d["value"] is None else f"{d['value'] * 100:+.1f}{interval}")
        body.append([name, cells[0], cells[1], str(item["mcnemar_all"]["p_value"])])
    experiment.print_table(header, body)
    print("\nBy source, the share flagged ('full' | 'links_only'); for a phishing source this is the detection rate, for a benign source the false alarm rate:")
    for source, entry in result["by_source"].items():
        alone = result["by_source_links_only"][source]
        print(f"  {source:<28} {entry['label']:<9} {entry['messages']:>6} messages   {experiment.pct_ci(entry['rate'], entry['ci'])} | {experiment.pct_ci(alone['rate'], alone['ci'])}")
    print(f"\nFinal verdicts of 'full': {result['verdicts_full']}")
    print("\nTime per message on this machine (milliseconds; the AI and the sandbox are not included):")
    experiment.print_table(["part", "mean", "median", "95th percentile"], [[name, *[f"{value}" if value is not None else "-" for value in item.values()]] for name, item in result["timing"].items()])
    freq = result["frequency"]
    print("\nHow often the two expensive layers would run (counted from the records; adaptive routing sends a link to the AI, 'full' verdicts decide the sandbox):")
    header = ["", "messages", "links to the AI", "AI calls per 1000 messages", "messages with an AI call", "already QUARANTINE+", "messages for the sandbox", "sandbox visits per 1000 messages"]
    body = []
    for label in ("phishing", "benign"):
        item = freq[label]
        body.append([label, str(item["messages"]), experiment.pct(item["ai_event_share"]), str(item["ai_calls_per_1000_messages"]), experiment.pct(item["messages_with_ai_share"]),
                     str(item["already_decided"]), experiment.pct(item["sandbox_message_share"]), str(item["sandbox_visits_per_1000_messages"])])
    experiment.print_table(header, body)
    calls = freq["benign"]["ai_calls_per_1000_messages"]
    minutes = "-" if calls is None else format(calls * freq["assumed_ai_ms"] / 1000 / 60, ".0f")
    print(f"  Cost of the AI, if one call takes {freq['assumed_ai_ms'] / 1000:.1f} s ({"the time you gave with --ai-ms" if AI_MS_OVERRIDE else "assumed, from routing.json; measure yours and give it with --ai-ms"}): {minutes} minutes of model time per 1000 benign messages.")
    print(f"  The sandbox opens at most {freq['sandbox_max_per_message']} links per message and {freq['sandbox_budget_per_hour']} per hour.")


# ---------- the report ----------

def report_text(name: str, urls: list[str], assurance: bool, point: str | None, reps: int | None) -> str:
    """One Markdown page with every table of the final evaluation, from the stored runs."""
    meta, records = load(name)
    result = analyse(meta, records, point, reps)
    freq = result["frequency"]
    lines = [f"# Final evaluation: {name}", "", f"Created {meta['created']}. {meta['used']} messages ({result['phishing']} phishing, {result['benign']} benign) used of {meta['read']} read; skipped: {meta['skipped']}.",
             f"Operating point `{result['point']}`: a detection is a verdict in {', '.join(result['actions'])}.", ""]
    lines += ["## Data", "", "| Source | Class | Messages |", "|---|---|---|"]
    lines += [f"| {source} | {entry['label']} | {entry['messages']} |" for source, entry in meta["by_source"].items()]
    lines += ["", f"Text model: {('`' + meta['model']['name'] + '` (' + meta['model']['digest'] + '), trained on `' + meta['model']['corpus'] + '`; its training messages are excluded') if meta.get('model') else 'none'}. "
              f"Threat feeds: {'on' if meta.get('feeds') else 'off'}.", "", "Notes:", ""]
    lines += [f"- {note}" for note in warnings_for(meta, result)]
    lines += ["", "## Ablation by layer", "", "| Configuration | Recall (95% CI) | False positive rate (95% CI) | Benign flagged per 1000 |", "|---|---|---|---|"]
    for key, item in result["configs"].items():
        lines.append(f"| {key} | {experiment.pct_ci(item['recall'], item['recall_ci'])} | {experiment.pct_ci(item['false_positive_rate'], item['false_positive_rate_ci'])} | "
                     f"{'-' if item['false_positive_rate'] is None else format(item['false_positive_rate'] * 1000, '.1f')} |")
    lines += ["", "Paired differences (first minus second, percentage points, with a 95% bootstrap interval):", "", "| Comparison | Recall | False positive rate | McNemar p |", "|---|---|---|---|"]
    for key, item in result["compare"].items():
        cells = []
        for field in ("recall_difference", "false_positive_rate_difference"):
            d = item[field]
            cells.append("-" if d["value"] is None else f"{d['value'] * 100:+.1f}" + ("" if not d["ci"] else f" [{d['ci'][0] * 100:+.1f}, {d['ci'][1] * 100:+.1f}]"))
        lines.append(f"| {key} | {cells[0]} | {cells[1]} | {item['mcnemar_all']['p_value']} |")
    lines += ["", "## False positives by source", "", "| Source | Class | Messages | Flagged, all layers (95% CI) | Flagged, links only (95% CI) |", "|---|---|---|---|---|"]
    for source, entry in result["by_source"].items():
        alone = result["by_source_links_only"][source]
        lines.append(f"| {source} | {entry['label']} | {entry['messages']} | {experiment.pct_ci(entry['rate'], entry['ci'])} | {experiment.pct_ci(alone['rate'], alone['ci'])} |")
    lines += ["", "## Cost and frequency", "", "Time per message on the machine that collected (milliseconds):", "", "| Part | Mean | Median | 95th percentile |", "|---|---|---|---|"]
    lines += [f"| {key} | {item['mean']} | {item['median']} | {item['p95']} |" for key, item in result["timing"].items()]
    lines += ["", "| Class | Messages | Links sent to the AI | AI calls per 1000 messages | Messages with an AI call | Already QUARANTINE or more | Messages for the sandbox | Sandbox visits per 1000 messages |", "|---|---|---|---|---|---|---|---|"]
    for label in ("phishing", "benign"):
        item = freq[label]
        lines.append(f"| {label} | {item['messages']} | {experiment.pct(item['ai_event_share'])} | {item['ai_calls_per_1000_messages']} | {experiment.pct(item['messages_with_ai_share'])} | "
                     f"{item['already_decided']} | {experiment.pct(item['sandbox_message_share'])} | {item['sandbox_visits_per_1000_messages']} |")
    lines += ["", f"The AI call counts come from the routing rules (`routing.json`) applied to each link; the model was not called. One call is taken to last {freq['assumed_ai_ms'] / 1000:.1f} s ({'measured, given with --ai-ms' if AI_MS_OVERRIDE else 'an assumption of routing.json'}). "
              f"The sandbox opens at most {freq['sandbox_max_per_message']} links per message and {freq['sandbox_budget_per_hour']} per hour; whether a page is dangerous cannot be replayed from stored mail."]
    for run in urls:
        lines += ["", f"## URL-level run `{run}`", ""]
        meta_run, rows = experiment.load_run(run)
        url_settings = experiment.settings()
        summary = experiment.summarize_run(meta_run, rows, url_settings["default_operating_point"], url_settings, reps)
        m = summary["metrics"]
        lines += [f"Config `{summary['config']}`, {m['events']} events ({m['phishing']} phishing, {m['benign']} benign), operating point `{summary['point']}`.", "",
                  "| Recall (95% CI) | False positive rate (95% CI) | AUC | AI calls | Mean ms |", "|---|---|---|---|---|",
                  f"| {experiment.pct_ci(m['recall'], m['recall_ci'])} | {experiment.pct_ci(m['false_positive_rate'], m['false_positive_rate_ci'])} | {experiment.num(m['auc'])} | {m['cost']['ai_calls']} ({experiment.pct(m['cost']['ai_call_rate'])}) | {experiment.num(m['cost']['mean_ms'], 1)} |"]
    if assurance:
        path = final_dir() / "assurance.json"
        if not path.exists():
            lines += ["", "## Assurance", "", "Not run: `python -m app.assurance` has not been run in this folder."]
        else:
            from app import assurance as assurance_module
            lines += ["", "## Assurance (privacy, audit, human override)", ""] + assurance_module.markdown(json.loads(path.read_text(encoding="utf-8")))
    return "\n".join(lines) + "\n"


# ---------- command line ----------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.finaleval", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    collect_parser = commands.add_parser("collect")
    collect_parser.add_argument("name")
    collect_parser.add_argument("--source", action="append", required=True)
    collect_parser.add_argument("--model")
    collect_parser.add_argument("--feeds", choices=("on", "off"), default="off")
    show_parser = commands.add_parser("show")
    show_parser.add_argument("name")
    show_parser.add_argument("--point")
    show_parser.add_argument("--reps", type=int)
    show_parser.add_argument("--ai-ms", type=float, help="milliseconds of one AI call that you measured (default: the assumption in routing.json)")
    show_parser.add_argument("--json", action="store_true")
    commands.add_parser("runs")
    report_parser = commands.add_parser("report")
    report_parser.add_argument("name")
    report_parser.add_argument("--urls", nargs="*", default=[])
    report_parser.add_argument("--assurance", action="store_true")
    report_parser.add_argument("--point")
    report_parser.add_argument("--reps", type=int)
    report_parser.add_argument("--ai-ms", type=float, help="milliseconds of one AI call that you measured")
    report_parser.add_argument("--out")
    args = parser.parse_args(argv)
    global AI_MS_OVERRIDE
    AI_MS_OVERRIDE = getattr(args, "ai_ms", None)
    try:
        if args.command == "collect":
            meta = collect(args.name, args.source, args.model, args.feeds == "on")
            print(f"Saved {meta['used']} records ({meta['read']} read; skipped {meta['skipped']}) to {final_dir()}")
            for source, entry in meta["by_source"].items():
                print(f"  {source:<28} {entry['label']:<9} {entry['messages']:>6}")
            print(f"Next:  python -m app.finaleval show {args.name}")
        elif args.command == "show":
            meta, records = load(args.name)
            result = analyse(meta, records, args.point, args.reps)
            print(json.dumps(result, indent=2)) if args.json else print_show(meta, result)
        elif args.command == "runs":
            for path in sorted(final_dir().glob("*.meta.json")) if final_dir().exists() else []:
                meta = json.loads(path.read_text(encoding="utf-8"))
                print(f"{meta['name']:<30} {meta['used']:>6} messages  feeds {'on' if meta.get('feeds') else 'off'}  model {meta['model']['name'] if meta.get('model') else '-'}")
        else:
            text = report_text(args.name, args.urls, args.assurance, args.point, args.reps)
            if args.out:
                Path(args.out).parent.mkdir(parents=True, exist_ok=True)
                Path(args.out).write_text(text, encoding="utf-8")
                print(f"Wrote {args.out} ({len(text.splitlines())} lines)")
            else:
                print(text)
    except (ValueError, OSError, textclf.TextError, KeyError) as error:
        print(f"ERROR: {error}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
