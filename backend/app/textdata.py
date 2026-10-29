"""Corpora and judging for the text classifier: read mail from files, build a labelled corpus, and measure a model honestly.

Used through  python -m app.textclf  (see its help). A corpus is a file app/data/eval/text/NAME.jsonl with one message per line:
its label, its source, its split (train or test), a digest of its words, its text (the subject and what a reader sees) and its first links.

A source SPEC is  kind:path?option=value&option=value  (put it in quotes). Kinds:
    mbox    one file holding many messages:               mbox:app/data/eval/raw/phishing3.mbox?label=phishing&source=nazario
                                                          a Gmail Takeout file: add &include=Inbox&exclude=Spam,Trash (labels; see 'labels')
    folder  a folder of message files (any depth):        folder:app/data/eval/raw/easy_ham?label=benign&source=spamassassin[&limit=3000]
    csv     a table with the text and a label per row:    csv:app/data/eval/raw/mails.csv?text=Email Text&label=Email Type&phish=phishing email&benign=safe email[&subject=COL][&source=NAME]
"""
import csv
import hashlib
import html
import json
import mailbox
import os
import random
import re
from collections import Counter, defaultdict
from pathlib import Path
from email.parser import BytesHeaderParser
from email.policy import default as default_policy
from urllib.parse import parse_qsl

from app import experiment, stats, textclf, textsynth
from app.decision import decide_baseline
from app.fusion import fuse
from app.ingest import IngestError, IngestRequest, load_config as ingest_config, parse_message, parse_request
from app.intel.paths import DATA_DIR
from app.mailsignals import Facts, judge, text_signals
from app.runner import run_modules
from app.schemas import SecurityEvent
from app.security_modules.utils import confusable_table

MAX_LINKS = 3
MAX_FILE_BYTES = 5_000_000
SKIPPED_NAMES = {"cmds", "index", ".ds_store", "thumbs.db"}
PHISH_WORDS = "phishing,phish,phishing email,1,bad,malicious,yes,true"
BENIGN_WORDS = "benign,legitimate,legit,safe,safe email,ham,0,good,no,false"
LOOKS_LIKE_HTML = re.compile(r"</?(?:html|body|div|p|br|a|table|span|font)\b", re.IGNORECASE)


def corpora_dir() -> Path:
    return Path(os.getenv("EVAL_DIR") or DATA_DIR / "eval") / "text"


def corpus_path(name: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", name or ""):
        raise ValueError("a corpus name may only hold letters, digits, dot, dash and underscore")
    return corpora_dir() / f"{name}.jsonl"


# ---------- reading mail ----------

def parse_spec(spec: str) -> tuple[str, str, dict]:
    if ":" not in spec:
        raise ValueError(f"source '{spec}': use kind:path?option=value")
    kind, rest = spec.split(":", 1)
    path, _, query = rest.partition("?")
    return kind.strip().lower(), path.strip(), dict(parse_qsl(query))


def gmail_labels(raw: bytes) -> set[str]:
    """The labels Gmail wrote into a message of a Takeout export (header X-Gmail-Labels), in lower case. Empty if there is none."""
    try:
        value = BytesHeaderParser(policy=default_policy).parsebytes(raw[:100_000]).get("X-Gmail-Labels")
    except Exception:
        return set()
    return {part.strip().strip('"').lower() for part in str(value or "").replace("\n", " ").split(",") if part.strip()}


def print_labels(path: str, limit: int | None = None) -> None:
    """Which labels a Takeout mbox holds and how many messages carry each (one message can carry several)."""
    counts, total, none = Counter(), 0, 0
    for _, raw in iter_messages(path, limit, 1, True):
        total += 1
        found = gmail_labels(raw)
        counts.update(found)
        none += not found
    print(f"{total} messages" + (f" (a sample of {limit})" if limit else ""))
    for label, count in counts.most_common():
        print(f"  {count:>7}  {label}")
    if none:
        print(f"  {none:>7}  (no X-Gmail-Labels header)")


def label_words(value: str) -> set[str]:
    return {word.strip().lower() for word in value.split(",") if word.strip()}


def looks_like_mbox(path: Path) -> bool:
    """An mbox file starts with the separator line 'From '. A single message (.eml) starts with a header."""
    with path.open("rb") as handle:
        return handle.read(5) == b"From "


def iter_messages(path: str, limit: int | None = None, seed: int = 1, mbox: bool | None = None):
    """(name, raw bytes) of every message in a folder, an .eml file or an mbox file. A limit takes a seeded random sample."""
    target = Path(path)
    if target.is_dir():
        files = sorted(item for item in target.rglob("*") if item.is_file() and item.name.lower() not in SKIPPED_NAMES and not item.name.startswith("."))
        if limit and len(files) > limit:
            files = sorted(random.Random(seed).sample(files, limit))
        for item in files:
            if item.stat().st_size <= MAX_FILE_BYTES:
                yield item.name, item.read_bytes()
    elif target.is_file():
        if mbox or (mbox is None and looks_like_mbox(target)):
            box = mailbox.mbox(str(target))
            keys = list(box.iterkeys())
            if limit and len(keys) > limit:
                keys = sorted(random.Random(seed).sample(keys, limit))
            for key in keys:
                try:
                    yield f"{target.name}#{key}", box.get_bytes(key)
                except Exception:
                    continue
        else:
            yield target.name, target.read_bytes()
    else:
        raise ValueError(f"'{path}' is not a file or a folder")


def links_of_raw(raw: bytes) -> list[str]:
    try:
        return parse_message(raw).links[:MAX_LINKS]
    except IngestError:
        return []


def make_row(extracted: textclf.Extracted, links: list[str], label: str, source: str, config: dict) -> tuple[dict | None, str]:
    """A corpus row, or why the message cannot be used."""
    if len(textclf.words(extracted.text, config["features"]["max_token_length"])) < config["text"]["min_tokens"]:
        return None, "too short"
    return {"label": label, "source": source, "digest": textclf.text_digest(extracted.text), "text": extracted.text, "links": links}, ""


def read_messages(path: str, options: dict, config: dict, mbox: bool | None = None) -> tuple[list[dict], dict]:
    label, source = options.get("label", ""), options.get("source", Path(path).name)
    if label not in ("phishing", "benign"):
        raise ValueError("this source needs label=phishing or label=benign")
    rows, skipped = [], Counter()
    include, exclude = label_words(options.get("include", "")), label_words(options.get("exclude", ""))  # Gmail labels, e.g. include=Inbox&exclude=Spam,Trash
    for _, raw in iter_messages(path, int(options["limit"]) if options.get("limit") else None, int(options.get("seed", 1)), mbox):
        if include or exclude:
            found = gmail_labels(raw)
            if (include and not found & include) or found & exclude:
                skipped["label filter"] += 1
                continue
        try:
            extracted = textclf.message_text(raw, config)
        except Exception:
            skipped["unreadable"] += 1
            continue
        row, reason = make_row(extracted, links_of_raw(raw), label, source, config)
        if row is None:
            skipped[reason] += 1
        else:
            rows.append(row)
    return rows, dict(skipped)


def read_csv(path: str, options: dict, config: dict) -> tuple[list[dict], dict]:
    text_column, label_column = options.get("text", "text"), options.get("label", "label")
    subject_column, source = options.get("subject"), options.get("source", Path(path).stem)
    phish, benign = label_words(options.get("phish", PHISH_WORDS)), label_words(options.get("benign", BENIGN_WORDS))
    csv.field_size_limit(20_000_000)
    rows, skipped = [], Counter()
    limit = int(options["limit"]) if options.get("limit") else None
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as handle:
        reader = csv.DictReader(handle, delimiter=options.get("delimiter", ","))
        for column in (text_column, label_column) + ((subject_column,) if subject_column else ()):
            if column not in (reader.fieldnames or []):
                raise ValueError(f"column '{column}' not found; the file has {reader.fieldnames}. Use 'inspect' and set text=... and label=...")
        for record in reader:
            raw_label, body = (record.get(label_column) or "").strip().lower(), record.get(text_column) or ""
            if raw_label in phish:
                label = "phishing"
            elif raw_label in benign:
                label = "benign"
            else:
                skipped[f"unknown label '{raw_label[:30]}'"] += 1
                continue
            subject = record.get(subject_column) or "" if subject_column else ""
            markup = bool(LOOKS_LIKE_HTML.search(body))
            extracted = textclf.compose(subject, [] if markup else [body], [body] if markup else [], config)
            try:
                links = parse_request(IngestRequest(text=None if markup else body, html=body if markup else None)).links[:MAX_LINKS]
            except IngestError:
                links = []
            row, reason = make_row(extracted, links, label, source, config)
            if row is None:
                skipped[reason] += 1
            else:
                rows.append(row)
            if limit and len(rows) >= limit:
                break
    return rows, dict(skipped)


def load_source(spec: str, config: dict) -> tuple[list[dict], dict]:
    kind, path, options = parse_spec(spec)
    if kind in ("mbox", "folder"):
        return read_messages(path, options, config, mbox=True if kind == "mbox" else None)
    if kind == "csv":
        return read_csv(path, options, config)
    raise ValueError(f"unknown source kind '{kind}'; use mbox, folder or csv")


def inspect_csv(path: str) -> None:
    csv.field_size_limit(20_000_000)
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as handle:
        reader = csv.DictReader(handle)
        columns, counts, lengths, total = reader.fieldnames or [], defaultdict(Counter), defaultdict(list), 0
        for record in reader:
            total += 1
            for column in columns:
                value = (record.get(column) or "").strip()
                if len(value) <= 40:
                    counts[column][value.lower()] += 1
                lengths[column].append(len(value))
    print(f"{path}: {total} rows, {len(columns)} columns")
    for column in columns:
        typical = sorted(lengths[column])[len(lengths[column]) // 2] if lengths[column] else 0
        few = counts[column] and len(counts[column]) <= 8
        print(f"  {column!r}: median length {typical}" + (f", values: {dict(counts[column])}" if few else ""))
    print("Use text=<the column with the message> and label=<the column with the class>; phish=... and benign=... name the label values.")


# ---------- building a corpus ----------

def assemble(rows: list[dict], test_fraction: float, seed: int, max_per_label: int | None) -> tuple[list[dict], dict]:
    """Remove copies and contradictions, optionally cap each class, give an id and a split (decided by the digest of the words)."""
    by_digest: dict[str, list[dict]] = {}
    for row in rows:
        by_digest.setdefault(row["digest"], []).append(row)
    unique, duplicates, conflicts = [], 0, 0
    for digest in sorted(by_digest):
        group = by_digest[digest]
        duplicates += len(group) - 1
        if len({row["label"] for row in group}) > 1:
            conflicts += 1
            continue
        unique.append(group[0])
    random.Random(seed).shuffle(unique)
    if max_per_label:
        kept, seen = [], Counter()
        for row in unique:
            if seen[row["label"]] < max_per_label:
                kept.append(row)
                seen[row["label"]] += 1
        unique = kept
    final = []
    for number, row in enumerate(unique, start=1):
        share = int(hashlib.sha256(f"{seed}:{row['digest']}".encode()).hexdigest()[:8], 16) / 0x100000000
        final.append({"id": f"T{number:06d}", **row, "split": "test" if share < test_fraction else "train"})
    return final, {"duplicates_removed": duplicates, "conflicting_messages_dropped": conflicts}


def write_corpus(name: str, rows: list[dict], meta: dict) -> Path:
    path = corpus_path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8")
    path.with_suffix(".meta.json").write_text(json.dumps(meta, indent=2, sort_keys=True), encoding="utf-8")
    return path


def read_corpus(name: str) -> list[dict]:
    path = corpus_path(name)
    if not path.exists():
        raise ValueError(f"corpus '{name}' not found at {path}. Build it with 'synth' or 'build'")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def read_meta(name: str) -> dict:
    path = corpus_path(name).with_suffix(".meta.json")
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def corpus_digest(name: str) -> str:
    return hashlib.sha256(corpus_path(name).read_bytes()).hexdigest()[:16]


def synthetic_rows(count: int, seed: int, phishing_share: float = 0.5) -> list[dict]:
    rows = []
    for item in textsynth.synthetic_items(count, seed, phishing_share):
        text = textsynth.as_text(item)
        rows.append({"label": item["label"], "source": "synthetic", "digest": textclf.text_digest(text), "text": text, "links": item["links"][:MAX_LINKS]})
    return rows


def describe(rows: list[dict]) -> dict:
    sizes = sorted(len(row["text"]) for row in rows)
    per_source = defaultdict(Counter)
    for row in rows:
        per_source[row["source"]][row["label"]] += 1
    mixed = [source for source, counts in per_source.items() if len(counts) > 1]
    return {
        "messages": len(rows), "median_chars": sizes[len(sizes) // 2] if sizes else 0,
        "with_links": sum(1 for row in rows if row["links"]),
        "by_label_split": {f"{label}/{split}": sum(1 for r in rows if r["label"] == label and r["split"] == split)
                           for label in ("phishing", "benign") for split in ("train", "test")},
        "by_source": {source: dict(counts) for source, counts in sorted(per_source.items())},
        "source_equals_label": not mixed,
    }


def print_stats(name: str, rows: list[dict]) -> None:
    info = describe(rows)
    print(f"corpus {name}: {info['messages']} messages, median {info['median_chars']} characters, {info['with_links']} with at least one link")
    for key, value in info["by_label_split"].items():
        print(f"  {key:<18}{value}")
    for source, counts in info["by_source"].items():
        print(f"  source {source:<20}{dict(counts)}")
    if info["source_equals_label"] and len({row["label"] for row in rows}) > 1:
        print("WARNING: no source holds both classes (every source is all phishing or all legitimate). A model can then learn the source "
              "(its era, its formatting, its footers) instead of phishing. Check with 'show' (the strongest terms), test on another corpus "
              "(evaluate --other) and on your own mail (score).")
    small = min((info["by_label_split"]["phishing/test"], info["by_label_split"]["benign/test"]), default=0)
    if small < 200:
        print(f"WARNING: the test split holds only {small} messages of one class; rates measured on it carry wide intervals.")


# ---------- judging a model ----------

def percent(value) -> str:
    return "n/a" if value is None else f"{100 * value:.1f}%"


def percent_ci(count: int, total: int) -> str:
    if not total:
        return "n/a"
    low, high = stats.wilson(count, total)
    return f"{100 * count / total:.1f}% ({100 * low:.1f}-{100 * high:.1f})"


def score_all(model: textclf.Model, rows: list[dict]) -> list[float]:
    return [model.probability(row["text"])[0] for row in rows]


def rates_at(scores: list[float], truth: list[bool], cut: float) -> dict:
    flagged = [score > cut for score in scores]
    found = sum(1 for f, t in zip(flagged, truth) if f and t)
    false = sum(1 for f, t in zip(flagged, truth) if f and not t)
    positives, negatives = sum(truth), len(truth) - sum(truth)
    return {"cut": cut, "recall": stats.ratio(found, positives), "recall_ci": stats.wilson(found, positives),
            "false_positive_rate": stats.ratio(false, negatives), "false_positive_rate_ci": stats.wilson(false, negatives),
            "found": found, "false": false, "phishing": positives, "benign": negatives}


def nearest_train_similarity(model: textclf.Model, train_rows: list[dict], test_rows: list[dict], novelty: dict) -> list[float]:
    """For each test message, the highest cosine similarity to any training message. The rarest words of the test message find the
    candidates among the training messages; the similarity of the best few is then computed on all words."""
    vectors = [dict(model.row(row["text"])[0]) for row in train_rows]
    postings = defaultdict(list)
    for number, vector in enumerate(vectors):
        for column, value in vector.items():
            postings[column].append((number, value))
    best = []
    for row in test_rows:
        vector = dict(model.row(row["text"])[0])
        partial = Counter()
        for column in sorted(vector, key=lambda found: len(postings.get(found, ())))[: novelty["candidate_terms"]]:
            for number, other in postings.get(column, ()):
                partial[number] += vector[column] * other
        top = [number for number, _ in partial.most_common(5)]
        best.append(max((sum(value * vectors[number].get(column, 0.0) for column, value in vector.items()) for number in top), default=0.0))
    return best


def sample_rows(rows: list[dict], count: int, seed: int = 1) -> list[dict]:
    if len(rows) <= count:
        return rows
    return sorted(rows, key=lambda row: hashlib.sha256(f"{seed}:{row['digest']}".encode()).hexdigest())[:count]


def evaluate(model_name: str, corpus: str, split: str = "test", other: bool = False, allow_train: bool = False) -> dict:
    model, config = textclf.load_model(model_name), textclf.settings()
    trained = model.data["training"]
    same = corpus == trained["corpus"]
    if same and corpus_digest(corpus) != trained["corpus_sha256"]:
        raise textclf.TextError(f"corpus '{corpus}' has changed since '{model_name}' was trained. Retrain, or pass --other to judge it anyway "
                                "(its test messages may then have been seen in training)")
    if not same and not other:
        raise textclf.TextError(f"'{model_name}' was trained on '{trained['corpus']}'. To judge it on '{corpus}' pass --other (right for an outside test set)")
    if same and split != "test" and not allow_train:
        raise textclf.TextError("only the test split is an honest measure. Use --allow-train to see the (optimistic) result on training messages")
    everything = read_corpus(corpus)
    rows = [row for row in everything if row["split"] == split] if same else everything
    notes = []
    training_rows = []
    if not same and corpus_path(trained["corpus"]).exists():
        training_rows = [row for row in read_corpus(trained["corpus"]) if row["split"] == "train"]
        known = {row["digest"] for row in training_rows}
        before = len(rows)
        rows = [row for row in rows if row["digest"] not in known]
        if before != len(rows):
            notes.append(f"{before - len(rows)} messages that also occur in the training corpus were left out")
    elif same:
        training_rows = [row for row in everything if row["split"] == "train"]
    if not rows:
        raise textclf.TextError("no messages to judge")
    scores, truth = score_all(model, rows), [row["label"] == "phishing" for row in rows]
    result = {"model": model_name, "corpus": corpus, "split": split if same else "all (outside corpus)", "messages": len(rows),
              "phishing": sum(truth), "benign": len(truth) - sum(truth), "notes": notes,
              "optimistic": bool(same and split != "test"), "digest": model.digest()}
    result["auc"] = stats.auc(scores, truth)
    result["auc_ci"] = stats.bootstrap_ci(len(rows), lambda picked: stats.auc([scores[i] for i in picked], [truth[i] for i in picked]), reps=500, seed=1)
    result["average_precision"] = stats.average_precision(scores, truth)
    result["bands"] = {band: {**rates_at(scores, truth, model.thresholds[band]), "target_false_positive_rate": model.data["targets"][band]} for band in textclf.BANDS}
    benign_scores = [score for score, t in zip(scores, truth) if not t]
    result["operating_points"] = {str(target): rates_at(scores, truth, textclf.threshold_for(benign_scores, target)) for target in (0.01, 0.02, 0.05)} if benign_scores else {}
    by_source = defaultdict(lambda: {"messages": 0, "phishing": 0, "flagged_like": 0})
    for row, score, t in zip(rows, scores, truth):
        entry = by_source[row["source"]]
        entry["messages"] += 1
        entry["phishing"] += int(t)
        entry["flagged_like"] += int(score > model.thresholds["like"])
    result["by_source"] = dict(by_source)
    if training_rows:
        novelty = config["novelty"]
        chosen = sample_rows(rows, novelty["max_test_docs"])
        picked_scores = score_all(model, chosen)
        picked_truth = [row["label"] == "phishing" for row in chosen]
        similarity = nearest_train_similarity(model, training_rows, chosen, novelty)
        novel = [i for i, value in enumerate(similarity) if value < novelty["novel_below"]]
        near = sum(1 for value in similarity if value >= novelty["similar_at"])
        novel_truth = [picked_truth[i] for i in novel]
        novel_scores = [picked_scores[i] for i in novel]
        result["novelty"] = {
            "sampled": len(chosen), "near_copies": near, "near_copy_share": stats.ratio(near, len(chosen)), "similar_at": novelty["similar_at"],
            "novel": len(novel), "novel_below": novelty["novel_below"], "novel_phishing": sum(novel_truth),
            "novel_auc": stats.auc(novel_scores, novel_truth) if 0 < sum(novel_truth) < len(novel_truth) else None,
            "novel_bands": {band: rates_at(novel_scores, novel_truth, model.thresholds[band]) for band in textclf.BANDS} if novel else {},
        }
    return result


def print_evaluation(result: dict) -> None:
    print(f"model {result['model']} on corpus {result['corpus']} ({result['split']}): {result['messages']} messages, "
          f"{result['phishing']} phishing, {result['benign']} legitimate")
    for note in result["notes"]:
        print(f"note: {note}")
    if result["optimistic"]:
        print("WARNING: these are training messages. The result is optimistic and says nothing about unseen mail.")
    low, high = result["auc_ci"] or (None, None)
    print(f"AUC {result['auc']}  (95% interval {low}-{high})    average precision {result['average_precision']}")
    print(f"{'band':<8}{'cut-off':>9}{'target FPR':>12}{'found phishing':>26}{'flagged legitimate':>26}")
    for band, item in result["bands"].items():
        print(f"{band:<8}{item['cut']:>9.4f}{percent(item['target_false_positive_rate']):>12}"
              f"{percent_ci(item['found'], item['phishing']):>26}{percent_ci(item['false'], item['benign']):>26}")
    if result["operating_points"]:
        print("Recall at a false-positive rate chosen on THIS test set (optimistic, for comparing models at equal cost):")
        for target, item in result["operating_points"].items():
            print(f"  FPR {percent(float(target)):>6}: recall {percent(item['recall'])}")
    if len(result["by_source"]) > 1:
        print("By source:")
        for source, item in result["by_source"].items():
            print(f"  {source:<22}{item['messages']:>7} messages ({item['phishing']} phishing), {percent(item['flagged_like'] / item['messages'])} flagged at 'like'")
    if "novelty" in result:
        info = result["novelty"]
        print(f"Near copies of training mail (similarity >= {info['similar_at']}): {info['near_copies']} of {info['sampled']} sampled test messages ({percent(info['near_copy_share'])})")
        print(f"Messages unlike anything in training (similarity < {info['novel_below']}): {info['novel']} ({info['novel_phishing']} phishing)")
        if info["novel_auc"] is not None:
            for band, item in info["novel_bands"].items():
                print(f"  on those only, band {band}: found {percent_ci(item['found'], item['phishing'])}, flagged legitimate {percent_ci(item['false'], item['benign'])}")
            print(f"  AUC on those only: {info['novel_auc']}   (a large drop from the AUC above means the first number leaned on near copies)")
        else:
            print("  too few novel messages of both classes to measure")


def control(corpus: str, seed: int = 1, repeats: int = 3, rows_limit: int | None = None) -> dict:
    """Train on shuffled labels, several times. Nothing real can be learned, so the out-of-fold AUC (against the shuffled labels) must sit
    near 0.5. The AUC on the true test labels scatters on both sides of 0.5 and is shown only so that this is seen."""
    config = textclf.settings()
    if rows_limit:
        config = {**config, "training": {**config["training"], "max_rows": rows_limit}}
    everything = read_corpus(corpus)
    train_rows = [row for row in everything if row["split"] == "train"]
    test_rows = [row for row in everything if row["split"] == "test"]
    truth = [row["label"] == "phishing" for row in test_rows]
    rounds = []
    for number in range(repeats):
        model = textclf.Model(textclf.train(train_rows, corpus, shuffle_seed=seed + number, config=config), "control")
        rounds.append({"seed": seed + number, "out_of_fold_auc": model.data["training"]["out_of_fold_auc"], "test_auc": stats.auc(score_all(model, test_rows), truth)})
    return {"test_messages": len(test_rows), "rounds": rounds, "mean_out_of_fold_auc": round(sum(r["out_of_fold_auc"] for r in rounds) / len(rounds), 4)}


# ---------- attacks on the wording ----------

def inverse_confusables() -> dict[str, str]:
    inverse = {}
    for source, target in confusable_table().items():
        if len(target) == 1 and target.isalpha() and target not in inverse:
            inverse[target] = source
    return inverse


def swap_homoglyphs(text: str, rng: random.Random, share: float = 0.4) -> str:
    inverse = inverse_confusables()
    return "".join(inverse[ch] if ch in inverse and rng.random() < share else ch for ch in text)


def insert_zero_width(text: str, rng: random.Random, share: float = 0.3) -> str:
    def spread(match):
        word = match.group(0)
        return "\u200b".join(word) if len(word) > 3 and rng.random() < share else word
    return re.sub(r"[A-Za-z]+", spread, text)


def add_typos(text: str, rng: random.Random, share: float = 0.2) -> str:
    def slip(match):
        word = match.group(0)
        if len(word) < 5 or rng.random() >= share:
            return word
        spot = rng.randint(1, len(word) - 3)
        return word[:spot] + word[spot + 1] + word[spot] + word[spot + 2:]
    return re.sub(r"[A-Za-z]+", slip, text)


def probe(model_name: str, corpus: str, limit: int = 400) -> dict:
    """How far the score of known phishing falls when its wording is disguised in ways spammers use. Measured, not claimed."""
    model, config = textclf.load_model(model_name), textclf.settings()
    trained = model.data["training"]
    rows = read_corpus(corpus)
    if corpus == trained["corpus"]:
        rows = [row for row in rows if row["split"] == "test"]
    phishing = sample_rows([row for row in rows if row["label"] == "phishing"], limit)
    benign = [row for row in read_corpus(trained["corpus"]) if row["label"] == "benign" and row["split"] == "train"] if corpus_path(trained["corpus"]).exists() else []
    if not phishing:
        raise textclf.TextError("no phishing messages to probe")
    rng = random.Random(1)
    padding = lambda count: "\n\n".join(rng.choice(benign)["text"] for _ in range(count)) if benign else ""

    def through_html(text: str, hidden: str = "") -> str:
        page = f"<html><body><div>{html.escape(text).replace(chr(10), '<br>')}</div><div style=\"display:none\">{html.escape(hidden)}</div></body></html>"
        return textclf.compose("", [], [page], config).text

    cases = {
        "unchanged": lambda text: text,
        "same text sent as HTML": lambda text: through_html(text),
        "hidden padding (invisible to the reader)": lambda text: through_html(text, padding(3)),
        "look-alike letters (Cyrillic)": lambda text: swap_homoglyphs(text, rng),
        "zero-width characters inside words": lambda text: insert_zero_width(text, rng),
        "typos in 20% of the long words": lambda text: add_typos(text, rng),
        "visible legitimate text added (1 message)": lambda text: text + "\n\n" + padding(1),
        "visible legitimate text added (3 messages)": lambda text: text + "\n\n" + padding(3),
    }
    if not benign:
        cases = {name: build for name, build in cases.items() if "padding" not in name and "added" not in name}
    table = {}
    for name, build in cases.items():
        scores = [model.probability(build(row["text"]))[0] for row in phishing]
        table[name] = {band: rates_at(scores, [True] * len(scores), model.thresholds[band]) for band in textclf.BANDS}
    return {"model": model_name, "corpus": corpus, "phishing": len(phishing), "cases": table}


def print_probe(result: dict) -> None:
    print(f"{result['phishing']} phishing messages from {result['corpus']}, disguised, scored by {result['model']}")
    print(f"{'what was done to the text':<48}{'found at like':>16}{'found at strong':>18}")
    for name, item in result["cases"].items():
        print(f"{name:<48}{percent(item['like']['recall']):>16}{percent(item['strong']['recall']):>18}")


# ---------- text against links ----------

FLAG_LEVELS = {"ALERT or higher": {"ALERT", "REVIEW", "QUARANTINE", "BLOCK"}, "REVIEW or higher": {"REVIEW", "QUARANTINE", "BLOCK"}}


def link_verdict(links: list[str], order: list[str]) -> str:
    """The strongest rule decision (Phase 6) over the links, as the baseline would give it. Offline: no feeds, no domain age."""
    verdict = order[0]
    for number, link in enumerate(links, start=1):
        event = SecurityEvent(event_id=f"c-{number}", payload={"url": link})
        action = decide_baseline(fuse(event.event_id, run_modules(event))).recommended_action.value
        if order.index(action) > order.index(verdict):
            verdict = action
    return verdict


def complement(model_name: str, corpus: str, split: str = "test", other: bool = False) -> dict:
    """The same messages judged three ways: by their links alone, by their words alone, and by both through the mail rules."""
    model = textclf.load_model(model_name)
    trained = model.data["training"]
    same = corpus == trained["corpus"]
    if not same and not other:
        raise textclf.TextError(f"'{model_name}' was trained on '{trained['corpus']}'. Pass --other to judge it on '{corpus}'")
    if same and split != "test":
        raise textclf.TextError("only the test split is an honest measure")
    rows = [row for row in read_corpus(corpus) if not same or row["split"] == split]
    order = ingest_config()["verdict_order"]
    verdicts = {"links only": [], "words only": [], "links and words": []}
    with experiment.environment(ENABLE_RDAP_LOOKUP="false", INTEL_ENABLED="false"):
        for row in rows:
            from_links = link_verdict(row["links"], order)
            facts = Facts()
            text_signals(textclf.score_text(model, row["text"]), facts)
            verdicts["links only"].append(from_links)
            verdicts["words only"].append(judge(order[0], facts)["verdict"])
            verdicts["links and words"].append(judge(from_links, facts)["verdict"])
    truth = [row["label"] == "phishing" for row in rows]
    table = {}
    for level, flagged_set in FLAG_LEVELS.items():
        table[level] = {}
        for name, found in verdicts.items():
            marks = [verdict in flagged_set for verdict in found]
            table[level][name] = {"found": sum(m and t for m, t in zip(marks, truth)), "phishing": sum(truth),
                                  "false": sum(m and not t for m, t in zip(marks, truth)), "benign": len(truth) - sum(truth)}
    level = "ALERT or higher"
    by_links = [verdict in FLAG_LEVELS[level] for verdict in verdicts["links only"]]
    by_words = [verdict in FLAG_LEVELS[level] for verdict in verdicts["words only"]]
    overlap = {name: sum(1 for t, a, b in zip(truth, by_links, by_words) if t and a == want_links and b == want_words)
               for name, (want_links, want_words) in {"both": (True, True), "links only": (True, False), "words only": (False, True), "neither": (False, False)}.items()}
    return {"model": model_name, "corpus": corpus, "messages": len(rows), "phishing": sum(truth), "benign": len(truth) - sum(truth),
            "levels": table, "phishing_found_by": overlap, "with_links": sum(1 for row in rows if row["links"])}


def print_complement(result: dict) -> None:
    print(f"{result['messages']} messages of {result['corpus']} ({result['phishing']} phishing, {result['benign']} legitimate; {result['with_links']} have a link)")
    print("Links are judged by the offline rules (no feeds, no domain age), words by the model, both through the mail rules.")
    for level, table in result["levels"].items():
        print(f"\nFlagged at {level}:")
        print(f"  {'judged by':<18}{'phishing found':>26}{'legitimate flagged':>26}")
        for name, item in table.items():
            print(f"  {name:<18}{percent_ci(item['found'], item['phishing']):>26}{percent_ci(item['false'], item['benign']):>26}")
    print("\nPhishing messages, who found them (at ALERT or higher):")
    for name, count in result["phishing_found_by"].items():
        print(f"  {name:<14}{count:>6}  ({percent(count / result['phishing'] if result['phishing'] else None)})")
