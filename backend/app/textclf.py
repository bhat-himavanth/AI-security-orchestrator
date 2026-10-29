"""Message-text classifier (Layer 3): does the wording of a mail message read like phishing?

    python -m app.textclf models
    python -m app.textclf show NAME [--top 25]
    python -m app.textclf train CORPUS [--name NAME] [--drop-terms word,word,...]
    python -m app.textclf labels FILE.mbox [--limit N]                           (the Gmail labels in a Takeout export, with counts)
    python -m app.textclf score PATH [PATH ...] [--model NAME] [--each] [--list-flagged]
                                    (PATH: a .eml file, a folder of messages or an mbox file; prints scores and bands, never the text)
    python -m app.textclf inspect FILE.csv                                      (columns and label values of a text table)
    python -m app.textclf synth CORPUS [--n 600] [--seed 1] [--test-fraction 0.3]
    python -m app.textclf build CORPUS --source SPEC [--source SPEC ...] [--test-fraction 0.3] [--seed 1] [--max-per-label N]
    python -m app.textclf stats CORPUS
    python -m app.textclf list
    python -m app.textclf evaluate NAME CORPUS [--split test] [--other] [--allow-train]
    python -m app.textclf control CORPUS [--seed N] [--repeats 3]
    python -m app.textclf probe NAME CORPUS
    python -m app.textclf complement NAME CORPUS [--split test] [--mode baseline_only]

The link checks (Phases 1 to 13) cannot see a message that has no link, or a link that looks harmless. This layer reads the words: the
subject and the text a reader sees. It is a TF-IDF model (single words and word pairs, weighted by how rare they are) with a logistic
regression on top, written in plain Python like the aggregator of Phase 16, so it needs no new package and no GPU.

The model does not decide. It reports a score and one of two bands, "like" and "strong". Each band is a cut-off chosen so that only a
fixed share of the legitimate training messages (2 % and 0.2 % by default) would be flagged, measured on messages the model had not
seen while it was being fitted. Mail rules (data/mailrules.json) turn a band into a verdict that can only raise, never lower, and never gives BLOCK.

Privacy: the text is read in memory, scored, and dropped. Only the score and the band leave this module. A model file holds words and
numbers, so train it on public corpora; if you train on your own mail, keep the model file private (it is not committed).
"""
import argparse
import hashlib
import json
import math
import os
import random
import re
import sys
import time
import unicodedata
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from email import policy
from email import message_from_bytes
from html.parser import HTMLParser
from pathlib import Path

from app import stats
from app.ingest import _part_text as part_text
from app.intel.paths import DATA_DIR
from app.security_modules.utils import load_data, skeleton

MODEL_FORMAT = 1
TOKENIZER = "words-v1"  # changes whenever the cleaning or the splitting into words changes, so an old model is refused
BANDS = ("like", "strong")
MAX_MODEL_BYTES = 60_000_000
NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")


class TextError(Exception):
    def __init__(self, message: str, status: int = 422):
        super().__init__(message)
        self.message, self.status = message, status


# ---------- settings ----------

def settings() -> dict:
    found = load_data("textclf.json")
    validate_settings(found)
    return found


def validate_settings(found: dict) -> None:
    """Fail loudly on a broken settings file instead of training or scoring the wrong way."""
    live = found["live"]
    if not isinstance(live["enabled"], bool) or not NAME_PATTERN.match(str(live["model"])):
        raise ValueError("live.enabled must be true or false and live.model a model name (letters, digits, dot, dash, underscore)")
    text = found["text"]
    if not 500 <= text["max_chars"] <= 200_000 or text["max_html_chars"] < text["max_chars"] or text["min_tokens"] < 1:
        raise ValueError("text.max_chars must be 500 to 200000, max_html_chars at least max_chars, min_tokens at least 1")
    if not isinstance(text["drop_quoted_lines"], bool):
        raise ValueError("text.drop_quoted_lines must be true or false")
    features = found["features"]
    if features["ngrams"] not in ([1], [1, 2]):
        raise ValueError("features.ngrams must be [1] or [1, 2]")
    if features["min_df"] < 1 or not 0 < features["max_df_share"] <= 1 or not 100 <= features["max_features"] <= 200_000 or not 3 <= features["max_token_length"] <= 80:
        raise ValueError("features: min_df at least 1, max_df_share in (0, 1], max_features 100 to 200000, max_token_length 3 to 80")
    drop = features.get("drop_terms", [])
    if not isinstance(drop, list) or len(drop) > 500 or not all(isinstance(word, str) and word == word.lower() and word.strip() and " " not in word for word in drop):
        raise ValueError("features.drop_terms must be a list of at most 500 single words in lower case")
    training = found["training"]
    if training["folds"] < 2 or not training["l2_grid"] or min(training["l2_grid"]) <= 0:
        raise ValueError("training needs at least 2 folds and a list of positive l2 values")
    if training["epochs"] < 1 or training["learning_rate"] <= 0 or not isinstance(training["balanced"], bool):
        raise ValueError("training.epochs must be at least 1, learning_rate positive, balanced true or false")
    if training["min_rows_per_class"] < 2 or training["max_rows"] < 2 * training["min_rows_per_class"]:
        raise ValueError("training.max_rows must hold at least 2 x min_rows_per_class rows")
    bands = found["bands"]
    if not 0 < bands["strong"] <= bands["like"] < 1:
        raise ValueError("bands must satisfy 0 < strong <= like < 1 (false-positive targets for legitimate mail)")
    novelty = found["novelty"]
    if not 0 < novelty["novel_below"] <= novelty["similar_at"] <= 1 or novelty["candidate_terms"] < 1 or novelty["max_test_docs"] < 1:
        raise ValueError("novelty: 0 < novel_below <= similar_at <= 1, candidate_terms and max_test_docs at least 1")


# ---------- the text of a message ----------

VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"}
BREAK_TAGS = {"br", "p", "div", "tr", "li", "table", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "hr"}
SKIPPED_TAGS = {"script", "style", "head", "title", "noscript", "template"}
HIDDEN_STYLE = re.compile(r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?![\d.])|opacity\s*:\s*0(?![\d.])|max-height\s*:\s*0(?![\d.])", re.IGNORECASE)


class _VisibleText(HTMLParser):
    """The text a reader sees. Scripts, styles and anything the page itself hides are left out, so padding hidden from the reader does not count."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.open: list[tuple[str, bool]] = []  # every open element and whether it hides its content
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in BREAK_TAGS:
            self.parts.append("\n")
        if tag in VOID_TAGS:
            return
        given = dict(attrs)
        hides = tag in SKIPPED_TAGS or "hidden" in given or bool(HIDDEN_STYLE.search(given.get("style") or ""))
        self.open.append((tag, hides))
        self.hidden += hides

    def handle_endtag(self, tag):
        for position in range(len(self.open) - 1, -1, -1):
            if self.open[position][0] == tag:
                for _, hides in self.open[position:]:
                    self.hidden -= hides
                del self.open[position:]
                return

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def html_text(html: str, limit: int) -> str:
    parser = _VisibleText()
    try:
        parser.feed(html[:limit])
        parser.close()
    except Exception:
        pass  # broken markup must not stop the message; what was read so far is used
    return "".join(parser.parts)


def drop_quotes(text: str) -> str:
    """Lines starting with > are an earlier message that is being answered, not the wording of this one."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(">"))


def words_in(text: str) -> int:
    return len(re.findall(r"[^\W\d_]{2,}", text))


@dataclass
class Extracted:
    text: str
    truncated: bool = False


def compose(subject: str, plains: list[str], htmls: list[str], config: dict | None = None) -> Extracted:
    """Subject plus body. A message with a plain part and an HTML part is read from whichever part says more."""
    text_config = (config or settings())["text"]
    plain = "\n".join(drop_quotes(item) if text_config["drop_quoted_lines"] else item for item in plains)
    markup = "\n".join(html_text(item, text_config["max_html_chars"]) for item in htmls)
    markup = drop_quotes(markup) if text_config["drop_quoted_lines"] else markup
    body = markup if words_in(markup) > words_in(plain) else plain
    combined = (subject.strip() + "\n\n" + body.strip()).strip()
    return Extracted(combined[: text_config["max_chars"]], len(combined) > text_config["max_chars"])


def text_of_message(message, config: dict | None = None) -> Extracted:
    """Read an already parsed message. Attachments are skipped; only text parts are read."""
    plains, htmls = [], []
    for part in message.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        kind = part.get_content_type()
        if kind == "text/plain":
            plains.append(part_text(part))
        elif kind == "text/html":
            htmls.append(part_text(part))
    try:
        subject = str(message.get("Subject") or "")
    except Exception:
        subject = ""
    return compose(subject, plains, htmls, config)


def message_text(raw: bytes, config: dict | None = None) -> Extracted:
    """Read one RFC 822 message."""
    return text_of_message(message_from_bytes(raw, policy=policy.default), config)


def parts_text(text: str | None, html: str | None, config: dict | None = None) -> Extracted:
    """For a message a workflow tool has already split into text and HTML (it gives no subject)."""
    return compose("", [text] if text else [], [html] if html else [], config)


# ---------- words ----------

URL_TEXT = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)
ADDRESS_TEXT = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
MONEY_TEXT = re.compile(r"[$\u20ac\u00a3]\s?\d[\d,.]*")
NUMBER_TEXT = re.compile(r"\d+")
WORD_TEXT = re.compile(r"[a-z]+(?:'[a-z]+)?|__[a-z]+__")
INVISIBLE = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\ufeff\u00ad\u034f\u180e"), None)


def clean(text: str) -> str:
    """Lower case, look-alike letters read as Latin ones, invisible characters removed; links, addresses, money and numbers become placeholders.
    The link checks judge links; here a link is only the fact that there is one."""
    text = text.translate(INVISIBLE)
    text = text.lower() if text.isascii() else skeleton(text)
    text = URL_TEXT.sub(" __url__ ", text)
    text = ADDRESS_TEXT.sub(" __address__ ", text)
    text = MONEY_TEXT.sub(" __money__ ", text)
    return NUMBER_TEXT.sub(" __number__ ", text)


def words(text: str, max_length: int) -> list[str]:
    return [word for word in WORD_TEXT.findall(clean(text)) if len(word) <= max_length]


def terms(word_list: list[str], ngrams: list[int]) -> list[str]:
    found = list(word_list)
    if 2 in ngrams:
        found.extend(f"{first} {second}" for first, second in zip(word_list, word_list[1:]))
    return found


def text_digest(text: str) -> str:
    """Identity of a message for removing copies: the same words in the same order, whatever the spacing or the links."""
    return hashlib.sha256(" ".join(WORD_TEXT.findall(clean(text))).encode()).hexdigest()[:20]


# ---------- the vectors ----------

Row = list[tuple[int, float]]


def build_vocabulary(documents: list[list[str]], features: dict) -> tuple[list[str], list[float]]:
    """The terms worth a column (not too rare, not in half of all messages) and how rare each one is."""
    total = len(documents)
    single = Counter()
    for document in documents:
        single.update(set(document))
    frequent = {word for word, count in single.items() if count >= features["min_df"]}
    counts = Counter({word: count for word, count in single.items() if word in frequent})
    if 2 in features["ngrams"]:
        pairs = Counter()
        for document in documents:
            pairs.update({f"{first} {second}" for first, second in zip(document, document[1:]) if first in frequent and second in frequent})
        counts.update(pairs)
    ceiling = features["max_df_share"] * total
    kept = [(term, count) for term, count in counts.items() if features["min_df"] <= count <= ceiling]
    dropped = set(features.get("drop_terms", []))  # words that name a corpus rather than phishing (a domain, a first name, a list footer)
    kept = [(term, count) for term, count in kept if not dropped & set(term.split())]
    kept.sort(key=lambda item: (-item[1], item[0]))
    kept = kept[: features["max_features"]]
    vocabulary = [term for term, _ in kept]
    inverse = [round(math.log((1 + total) / (1 + count)) + 1, 6) for _, count in kept]
    return vocabulary, inverse


def vectorize(document: list[str], index: dict[str, int], inverse: list[float], ngrams: list[int]) -> Row:
    counts = Counter(term for term in terms(document, ngrams) if term in index)
    values = {index[term]: (1 + math.log(count)) * inverse[index[term]] for term, count in counts.items()}
    norm = math.sqrt(sum(value * value for value in values.values()))
    return [(column, value / norm) for column, value in sorted(values.items())] if norm else []


# ---------- the logistic regression ----------

def sigmoid(value: float) -> float:
    if value >= 0:
        return 1 / (1 + math.exp(-value))
    exp = math.exp(value)
    return exp / (1 + exp)


def fit(rows: list[Row], labels: list[int], size: int, l2: float, training: dict, seed: int) -> list[float]:
    """Regularised logistic regression by stochastic gradient descent. Returns one weight per column and the bias last.
    The shrinking caused by the penalty is kept in one scale factor, so a step costs only as much as the message has terms."""
    weights, scale, bias, step_count = [0.0] * size, 1.0, 0.0, 0
    ones = sum(labels)
    balance = {1: len(labels) / (2 * ones), 0: len(labels) / (2 * (len(labels) - ones))} if training["balanced"] and 0 < ones < len(labels) else {1: 1.0, 0: 1.0}
    rate, order = training["learning_rate"], list(range(len(rows)))
    generator = random.Random(seed)
    for _ in range(training["epochs"]):
        generator.shuffle(order)
        for position in order:
            row, label = rows[position], labels[position]
            step = rate / (1 + rate * l2 * step_count)
            step_count += 1
            margin = scale * sum(weights[column] * value for column, value in row) + bias
            gradient = (sigmoid(margin) - label) * balance[label]
            scale *= 1 - step * l2
            if scale < 1e-8:
                weights, scale = [value * scale for value in weights], 1.0
            move = step * gradient / scale
            for column, value in row:
                weights[column] -= move * value
            bias -= step * gradient
    return [round(value * scale, 6) for value in weights] + [round(bias, 6)]


def predict(row: Row, weights: list[float]) -> float:
    return sigmoid(sum(weights[column] * value for column, value in row) + weights[-1])


def log_loss(probabilities: list[float], labels: list[int]) -> float:
    return -sum(math.log(max(1e-12, p if label else 1 - p)) for p, label in zip(probabilities, labels)) / len(labels)


def fold_of(digest: str, folds: int, seed: int) -> int:
    return int(hashlib.sha256(f"{seed}:{digest}".encode()).hexdigest()[:8], 16) % folds


def cross_validate(rows: list[Row], labels: list[int], digests: list[str], size: int, l2: float, training: dict) -> list[float]:
    """Out-of-fold probabilities: every message is scored by a model that never saw it."""
    assignment = [fold_of(digest, training["folds"], training["seed"]) for digest in digests]
    probabilities = [0.0] * len(rows)
    for fold in range(training["folds"]):
        inside = [i for i, value in enumerate(assignment) if value != fold]
        outside = [i for i, value in enumerate(assignment) if value == fold]
        if not outside or len({labels[i] for i in inside}) < 2:
            raise TextError("a cross-validation fold has only one class; the corpus is too small or too lopsided for this many folds")
        weights = fit([rows[i] for i in inside], [labels[i] for i in inside], size, l2, training, training["seed"] + fold)
        for i in outside:
            probabilities[i] = predict(rows[i], weights)
    return probabilities


def threshold_for(benign: list[float], target: float) -> float:
    """The score above which at most `target` of the legitimate messages lie."""
    ordered = sorted(benign, reverse=True)
    allowed = int(target * len(ordered))
    return ordered[allowed] if allowed < len(ordered) else -1.0


# ---------- model files ----------

def models_dir() -> Path:
    return Path(os.getenv("EVAL_DIR") or DATA_DIR / "eval") / "textmodels"


def model_path(name: str) -> Path:
    if not NAME_PATTERN.match(name or ""):
        raise TextError("a model name may only hold letters, digits, dot, dash and underscore", 422)
    return models_dir() / f"{name}.json"


def save_model(name: str, data: dict) -> Path:
    path = model_path(name)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
    return path


def list_models() -> list[str]:
    return sorted(path.stem for path in models_dir().glob("*.json")) if models_dir().exists() else []


def model_problem(data) -> str | None:
    """A model file must fit this code exactly, or its weights would be applied to the wrong columns."""
    if not isinstance(data, dict) or data.get("format") != MODEL_FORMAT:
        return f"format is not {MODEL_FORMAT}"
    if data.get("tokenizer") != TOKENIZER:
        return f"it was trained with tokenizer {data.get('tokenizer')}, this code uses {TOKENIZER} (retrain)"
    vocabulary, inverse, weights = data.get("vocabulary"), data.get("idf"), data.get("weights")
    if not isinstance(vocabulary, list) or not vocabulary or not all(isinstance(item, str) and item for item in vocabulary):
        return "the vocabulary is missing"
    if len(set(vocabulary)) != len(vocabulary):
        return "the vocabulary lists a term twice"
    if not isinstance(inverse, list) or len(inverse) != len(vocabulary) or not isinstance(weights, list) or len(weights) != len(vocabulary) + 1:
        return "the weights or the idf values do not fit the vocabulary"
    if not all(isinstance(value, (int, float)) and math.isfinite(value) for value in inverse + weights):
        return "a weight or idf value is not a finite number"
    if not all(value > 0 for value in inverse):
        return "an idf value is not positive"
    if data.get("ngrams") not in ([1], [1, 2]) or not isinstance(data.get("max_token_length"), int):
        return "the term settings are missing"
    cuts = data.get("thresholds")
    if not isinstance(cuts, dict) or set(cuts) != set(BANDS) or not all(isinstance(value, (int, float)) for value in cuts.values()):
        return "the thresholds are missing"
    if cuts["strong"] < cuts["like"]:
        return "the 'strong' cut-off is below the 'like' cut-off"
    return None


class Model:
    def __init__(self, data: dict, name: str = ""):
        self.data, self.name = data, name
        self.index = {term: number for number, term in enumerate(data["vocabulary"])}
        self.thresholds = data["thresholds"]

    def row(self, text: str) -> tuple[Row, int]:
        document = words(text, self.data["max_token_length"])
        return vectorize(document, self.index, self.data["idf"], self.data["ngrams"]), len(document)

    def probability(self, text: str) -> tuple[float, int]:
        row, length = self.row(text)
        return predict(row, self.data["weights"]), length

    def band(self, probability: float) -> str | None:
        if probability > self.thresholds["strong"]:
            return "strong"
        return "like" if probability > self.thresholds["like"] else None

    def digest(self) -> str:
        return hashlib.sha256(json.dumps(self.data, sort_keys=True).encode()).hexdigest()[:16]


def load_model(name: str) -> Model:
    path = model_path(name)
    if not path.exists():
        raise TextError(f"text model '{name}' not found in {path.parent}. Train one with 'train'", 404)
    if path.stat().st_size > MAX_MODEL_BYTES:
        raise TextError(f"text model '{name}' is larger than {MAX_MODEL_BYTES} bytes", 422)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise TextError(f"text model '{name}' is not readable", 422)
    problem = model_problem(data)
    if problem:
        raise TextError(f"text model '{name}' is not usable: {problem}", 422)
    return Model(data, name)


_loaded: dict = {"key": None, "model": None, "problem": None}


def live_model() -> tuple[Model | None, str | None]:
    """The model the mail rules use: (model, None), or (None, why not). Read again only when the file changes."""
    live = settings()["live"]
    if not live["enabled"]:
        return None, "disabled"
    path = model_path(live["model"])
    stamp = (str(path), path.stat().st_mtime_ns) if path.exists() else (str(path), None)
    if _loaded["key"] != stamp:
        _loaded.update(key=stamp, model=None, problem=None)
        if stamp[1] is None:
            _loaded["problem"] = "no_model"
        else:
            try:
                _loaded["model"] = load_model(live["model"])
            except TextError:
                _loaded["problem"] = "model_unusable"
    return _loaded["model"], _loaded["problem"]


# ---------- scoring ----------

def score_text(model: Model, text: str, config: dict | None = None) -> dict:
    """What the model says about one text. No word of the text is returned."""
    config = config or settings()
    probability, length = model.probability(text)
    if length < config["text"]["min_tokens"]:
        return {"scored": False, "reason": "too_short", "score": None, "band": None, "tokens": length}
    return {"scored": True, "reason": None, "score": round(probability, 4), "band": model.band(probability), "tokens": length}


def score_extracted(extracted: Extracted, model: Model | None = None) -> dict:
    """The answer for a message: scored, or why not (no model, an unusable model, too short). Used by the mail rules and the endpoint."""
    problem = None
    if model is None:
        model, problem = live_model()
    if model is None:
        return {"scored": False, "reason": problem, "score": None, "band": None, "tokens": 0, "model": None, "truncated": extracted.truncated}
    return {**score_text(model, extracted.text), "model": model.name, "truncated": extracted.truncated}


def status() -> dict:
    live = settings()["live"]
    model, problem = live_model()
    return {"enabled": live["enabled"], "model_name": live["model"], "available": model is not None, "problem": problem,
            "digest": model.digest() if model else None, "bands": model.data["targets"] if model else None,
            "trained_on": model.data["training"]["corpus"] if model else None, "installed": list_models()}


# ---------- training ----------

def pick_rows(rows: list[dict], training: dict) -> list[dict]:
    """At most max_rows messages, chosen by a seeded hash so the choice does not depend on the order of the file."""
    if len(rows) <= training["max_rows"]:
        return rows
    return sorted(rows, key=lambda row: hashlib.sha256(f"{training['seed']}:{row['digest']}".encode()).hexdigest())[: training["max_rows"]]


def train(rows: list[dict], corpus: str, corpus_digest: str = "", shuffle_seed: int | None = None, config: dict | None = None) -> dict:
    """Fit a model on messages with a 'label' (phishing or benign), a 'text' and a 'digest'. With shuffle_seed the labels are shuffled first:
    a control that must not learn anything."""
    config = config or settings()
    training, features = config["training"], config["features"]
    chosen = sorted(pick_rows(rows, training), key=lambda row: row["digest"])  # a fixed order, so the same messages always give the same model
    labels = [1 if row["label"] == "phishing" else 0 for row in chosen]
    for name, wanted in (("phishing", 1), ("benign", 0)):
        if labels.count(wanted) < training["min_rows_per_class"]:
            raise TextError(f"the training messages hold {labels.count(wanted)} {name} messages; at least {training['min_rows_per_class']} are needed")
    if shuffle_seed is not None:
        random.Random(shuffle_seed).shuffle(labels)
    started = time.perf_counter()
    documents = [words(row["text"], features["max_token_length"]) for row in chosen]
    vocabulary, inverse = build_vocabulary(documents, features)
    if len(vocabulary) < 20:
        raise TextError(f"only {len(vocabulary)} terms occur in at least {features['min_df']} messages; the corpus is too small or too uniform")
    index = {term: number for number, term in enumerate(vocabulary)}
    matrix = [vectorize(document, index, inverse, features["ngrams"]) for document in documents]
    digests = [row["digest"] for row in chosen]
    truth = [bool(label) for label in labels]
    table, best = [], None
    for l2 in training["l2_grid"]:
        out_of_fold = cross_validate(matrix, labels, digests, len(vocabulary), l2, training)
        entry = {"l2": l2, "log_loss": round(log_loss(out_of_fold, labels), 4), "auc": stats.auc(out_of_fold, truth)}
        table.append(entry)
        if best is None or entry["log_loss"] < best[0]["log_loss"]:
            best = (entry, out_of_fold)
    chosen_entry, out_of_fold = best
    benign = [p for p, label in zip(out_of_fold, labels) if not label]
    cuts = {band: round(threshold_for(benign, config["bands"][band]), 6) for band in BANDS}
    weights = fit(matrix, labels, len(vocabulary), chosen_entry["l2"], training, training["seed"])
    phishing = [p for p, label in zip(out_of_fold, labels) if label]
    return {
        "format": MODEL_FORMAT, "tokenizer": TOKENIZER, "ngrams": features["ngrams"], "max_token_length": features["max_token_length"],
        "vocabulary": vocabulary, "idf": inverse, "weights": weights, "thresholds": cuts, "targets": config["bands"],
        "training": {
            "corpus": corpus, "corpus_sha256": corpus_digest, "rows": len(chosen), "phishing": sum(labels), "benign": len(labels) - sum(labels),
            "terms": len(vocabulary), "l2": chosen_entry["l2"], "by_l2": table, "folds": training["folds"], "epochs": training["epochs"],
            "balanced": training["balanced"], "seed": training["seed"], "labels_shuffled": shuffle_seed is not None,
            "drop_terms": sorted(features.get("drop_terms", [])),
            "out_of_fold_auc": chosen_entry["auc"],
            "out_of_fold_recall": {band: round(sum(p > cuts[band] for p in phishing) / len(phishing), 4) if phishing else None for band in BANDS},
            "seconds": round(time.perf_counter() - started, 2), "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        },
    }


def top_terms(model: Model, count: int) -> dict:
    """The terms that push a message most strongly towards each side. Words from the training corpus, so judge a model by reading them."""
    weights = model.data["weights"][:-1]
    order = sorted(range(len(weights)), key=lambda number: weights[number])
    vocabulary = model.data["vocabulary"]
    return {"phishing": [(vocabulary[n], weights[n]) for n in reversed(order[-count:])], "benign": [(vocabulary[n], weights[n]) for n in order[:count]]}


# ---------- command line ----------

def print_model(name: str, data: dict, top: int = 0) -> None:
    info = data["training"]
    print(f"text model {name}  (fingerprint {Model(data, name).digest()})")
    print(f"  trained on corpus {info['corpus']} ({info['rows']} messages: {info['phishing']} phishing, {info['benign']} legitimate), {info['terms']} terms, {info['seconds']} s")
    if info["labels_shuffled"]:
        print("  CONTROL MODEL: the labels were shuffled before training. It must not be used.")
    print(f"  regularisation {info['l2']} chosen by {info['folds']}-fold cross-validation:")
    for entry in info["by_l2"]:
        print(f"    l2 {entry['l2']:<9} log-loss {entry['log_loss']:<8} AUC {entry['auc']}")
    print(f"  out-of-fold AUC {info['out_of_fold_auc']}")
    for band in BANDS:
        print(f"  band {band:<7} cut-off {data['thresholds'][band]:<10} target: {100 * data['targets'][band]:.1f}% of legitimate messages flagged;"
              f" found {100 * info['out_of_fold_recall'][band]:.1f}% of phishing (out of fold)")
    if top:
        terms_found = top_terms(Model(data, name), top)
        print("  terms pushing towards phishing: " + ", ".join(f"{term} ({weight:+.2f})" for term, weight in terms_found["phishing"]))
        print("  terms pushing towards legitimate: " + ", ".join(f"{term} ({weight:+.2f})" for term, weight in terms_found["benign"]))


def score_command(paths: list[str], model_name: str | None, each: bool, list_flagged: bool, textdata) -> None:
    config = settings()
    if model_name:
        model = load_model(model_name)
    else:
        model, problem = live_model()
        if model is None:
            raise TextError(f"no live text model ({problem}). Train one, or pass --model NAME")
    counts, flagged_names, total = Counter(), [], 0
    for path in paths:
        for name, raw in textdata.iter_messages(path):
            total += 1
            result = score_text(model, message_text(raw, config).text, config)
            label = result["band"] or ("unscored (too short)" if not result["scored"] else "below")
            counts[label] += 1
            if result["band"]:
                flagged_names.append(name)
            if each or (len(paths) == 1 and total == 1 and Path(path).is_file() and not textdata.looks_like_mbox(Path(path))):
                shown = f"score {result['score']}  band {result['band'] or '-'}" if result["scored"] else f"not scored ({result['reason']})"
                print(f"{name}: {shown}  ({result['tokens']} words)")
    if total == 0:
        raise TextError("no messages found")
    scored = total - counts["unscored (too short)"]
    print(f"{total} messages read with model {model.name} ({model.digest()}), {scored} scored")
    for band in ("strong", "like", "below", "unscored (too short)"):
        if counts[band] or band in BANDS:
            share = f"  {textdata.percent_ci(counts[band], scored)}" if band != "unscored (too short)" and scored else ""
            print(f"  {band:<22}{counts[band]:>6}{share}")
    if list_flagged and flagged_names:
        print("flagged: " + ", ".join(flagged_names[:50]) + (" ..." if len(flagged_names) > 50 else ""))


def main(argv: list[str] | None = None) -> int:
    from app import textdata
    parser = argparse.ArgumentParser(prog="python -m app.textclf", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("models")
    commands.add_parser("list")
    sub = commands.add_parser("show")
    sub.add_argument("name")
    sub.add_argument("--top", type=int, default=0)
    sub = commands.add_parser("train")
    sub.add_argument("corpus")
    sub.add_argument("--name")
    sub.add_argument("--drop-terms", default="", help="comma-separated words kept out of the vocabulary (a name, a domain, a list footer)")
    sub = commands.add_parser("labels")
    sub.add_argument("file")
    sub.add_argument("--limit", type=int)
    sub = commands.add_parser("score")
    sub.add_argument("paths", nargs="+")
    sub.add_argument("--model")
    sub.add_argument("--each", action="store_true")
    sub.add_argument("--list-flagged", action="store_true")
    sub = commands.add_parser("inspect")
    sub.add_argument("file")
    sub = commands.add_parser("synth")
    sub.add_argument("corpus")
    sub.add_argument("--n", type=int, default=600)
    sub.add_argument("--seed", type=int, default=1)
    sub.add_argument("--test-fraction", type=float, default=0.3)
    sub = commands.add_parser("build")
    sub.add_argument("corpus")
    sub.add_argument("--source", action="append", required=True)
    sub.add_argument("--test-fraction", type=float, default=0.3)
    sub.add_argument("--seed", type=int, default=1)
    sub.add_argument("--max-per-label", type=int)
    sub = commands.add_parser("stats")
    sub.add_argument("corpus")
    sub = commands.add_parser("evaluate")
    sub.add_argument("name")
    sub.add_argument("corpus")
    sub.add_argument("--split", default="test")
    sub.add_argument("--other", action="store_true")
    sub.add_argument("--allow-train", action="store_true")
    sub.add_argument("--json", action="store_true")
    sub = commands.add_parser("control")
    sub.add_argument("corpus")
    sub.add_argument("--seed", type=int, default=1)
    sub.add_argument("--repeats", type=int, default=3)
    sub.add_argument("--rows", type=int)
    sub = commands.add_parser("probe")
    sub.add_argument("name")
    sub.add_argument("corpus")
    sub.add_argument("--limit", type=int, default=400)
    sub.add_argument("--json", action="store_true")
    sub = commands.add_parser("complement")
    sub.add_argument("name")
    sub.add_argument("corpus")
    sub.add_argument("--split", default="test")
    sub.add_argument("--other", action="store_true")
    sub.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        config = settings()
        if args.command == "models":
            for name in list_models():
                print(name)
        elif args.command == "list":
            folder = textdata.corpora_dir()
            for path in sorted(folder.glob("*.jsonl")) if folder.exists() else []:
                print(f"{path.stem}  ({sum(1 for _ in path.open(encoding='utf-8'))} messages)")
        elif args.command == "show":
            print_model(args.name, load_model(args.name).data, args.top)
        elif args.command == "train":
            rows = [row for row in textdata.read_corpus(args.corpus) if row["split"] == "train"]
            dropped = sorted({word.strip().lower() for word in args.drop_terms.split(",") if word.strip()})
            if dropped:
                config = {**config, "features": {**config["features"], "drop_terms": dropped}}
                validate_settings(config)
            data = train(rows, args.corpus, textdata.corpus_digest(args.corpus), config=config)
            name = args.name or f"{args.corpus}.text"
            path = save_model(name, data)
            print(f"Saved {path.name}")
            print_model(name, data)
        elif args.command == "score":
            score_command(args.paths, args.model, args.each, args.list_flagged, textdata)
        elif args.command == "inspect":
            textdata.inspect_csv(args.file)
        elif args.command == "labels":
            textdata.print_labels(args.file, args.limit)
        elif args.command == "synth":
            if not 0 < args.test_fraction < 1:
                raise ValueError("--test-fraction must be between 0 and 1")
            rows, extra = textdata.assemble(textdata.synthetic_rows(args.n, args.seed), args.test_fraction, args.seed, None)
            textdata.write_corpus(args.corpus, rows, {"synthetic": True, "seed": args.seed, "test_fraction": args.test_fraction, **extra, "skipped": {}})
            textdata.print_stats(args.corpus, rows)
        elif args.command == "build":
            collected, skipped = [], {}
            for spec in args.source:
                rows, problems = textdata.load_source(spec, config)
                print(f"read {len(rows)} messages from {spec.split('?')[0]}" + (f" (skipped: {problems})" if problems else ""))
                if not rows:
                    raise ValueError(f"{spec.split('?')[0]} gave no messages. Check the file name and the folder; for an mbox file, 'head -c 300 FILE' must start with a line 'From '")
                collected.extend(rows)
                skipped[spec.split("?")[0]] = problems
            rows, extra = textdata.assemble(collected, args.test_fraction, args.seed, args.max_per_label)
            if not rows:
                raise ValueError("no usable messages were read")
            textdata.write_corpus(args.corpus, rows, {"synthetic": False, "seed": args.seed, "test_fraction": args.test_fraction, "sources": args.source, **extra, "skipped": skipped})
            print(f"removed {extra['duplicates_removed']} copies and {extra['conflicting_messages_dropped']} messages with conflicting labels")
            textdata.print_stats(args.corpus, rows)
        elif args.command == "stats":
            textdata.print_stats(args.corpus, textdata.read_corpus(args.corpus))
        elif args.command == "evaluate":
            result = textdata.evaluate(args.name, args.corpus, args.split, args.other, args.allow_train)
            print(json.dumps(result, indent=2)) if args.json else textdata.print_evaluation(result)
        elif args.command == "control":
            result = textdata.control(args.corpus, args.seed, args.repeats, args.rows)
            print(f"Control: {len(result['rounds'])} models trained on shuffled labels, judged on {result['test_messages']} test messages")
            for item in result["rounds"]:
                print(f"  seed {item['seed']}: out-of-fold AUC {item['out_of_fold_auc']} (against the shuffled labels), AUC on the true test labels {item['test_auc']}")
            print(f"Mean out-of-fold AUC {result['mean_out_of_fold_auc']}: it must sit near 0.5, because nothing real can be learned from shuffled labels.")
        elif args.command == "probe":
            result = textdata.probe(args.name, args.corpus, args.limit)
            print(json.dumps(result, indent=2)) if args.json else textdata.print_probe(result)
        elif args.command == "complement":
            result = textdata.complement(args.name, args.corpus, args.split, args.other)
            print(json.dumps(result, indent=2)) if args.json else textdata.print_complement(result)
    except (TextError, ValueError, OSError) as error:
        print(f"ERROR: {getattr(error, 'message', str(error))}")
        return 2
    return 0


if __name__ == "__main__":
    from app.textclf import main as run  # the module under its real name, so the errors that app.textdata raises are the ones caught here

    sys.exit(run())
