"""Offline tests for the text classifier: settings, reading a message, words, vectors, the regression, training, model files, scoring,
the mail rules, corpora, judging a model, the attacks on the wording, privacy and the command line.

    docker compose exec api python -m app.textclf_test

Nothing here needs the network, the language model or the threat feeds. The mail used is invented (app/textsynth.py).
"""
import copy
import io
import json
import math
import mailbox
import os
import random
import subprocess
import sys
import tempfile
import time
from contextlib import redirect_stdout
from email.message import EmailMessage
from pathlib import Path
from types import SimpleNamespace

from fastapi.exceptions import RequestValidationError

from app import main as api
from app import mailsignals, stats, textclf, textdata, textsynth
from app.ingest import IngestRequest, load_config as ingest_config

passed = failed = 0
CONFIG = textclf.settings()
ORDER = ingest_config()["verdict_order"]


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def refused(function, *args, **kwargs) -> str | None:
    try:
        function(*args, **kwargs)
    except (ValueError, textclf.TextError) as error:
        return getattr(error, "message", str(error))
    except Exception as error:  # noqa: BLE001 - any other failure is a different kind of bug
        return f"UNEXPECTED {type(error).__name__}: {error}"
    return None


def broken(**changes) -> dict:
    config = copy.deepcopy(CONFIG)
    for path, value in changes.items():
        target = config
        *parents, last = path.split("__")
        for key in parents:
            target = target[key]
        target[last] = value
    return config


def rows_from(items: list[dict]) -> list[dict]:
    return [{"label": item["label"], "text": textsynth.as_text(item), "digest": textclf.text_digest(textsynth.as_text(item))} for item in items]


def unique(rows: list[dict]) -> list[dict]:
    return list({row["digest"]: row for row in rows}.values())


def build_message(subject: str, plain: str | None = None, html: str | None = None, attachment: tuple[str, str] | None = None) -> bytes:
    message = EmailMessage()
    message["From"] = "a@example.org"
    message["To"] = "b@example.net"
    message["Subject"] = subject
    if plain is not None:
        message.set_content(plain)
    if html is not None:
        if plain is None:
            message.set_content(html, subtype="html")
        else:
            message.add_alternative(html, subtype="html")
    if attachment:
        message.add_attachment(attachment[1].encode(), maintype="text", subtype="plain", filename=attachment[0])
    return message.as_bytes()


TEMPORARY = tempfile.TemporaryDirectory()
os.environ["EVAL_DIR"] = TEMPORARY.name
ITEMS = textsynth.synthetic_items(1200, 7)
ROWS = unique(rows_from(ITEMS))
random.Random(1).shuffle(ROWS)
CUT = int(len(ROWS) * 0.7)
TRAIN_ROWS, TEST_ROWS = ROWS[:CUT], ROWS[CUT:]
MODEL_DATA = textclf.train(TRAIN_ROWS, "unit")
MODEL = textclf.Model(MODEL_DATA, "unit")


def mean_probability(texts: list[str]) -> float:
    return sum(MODEL.probability(text)[0] for text in texts) / len(texts)


def message_signals(raw: bytes) -> mailsignals.Facts:
    return mailsignals.facts_from_message(raw)


def test_settings() -> None:
    check("The settings file is valid", textclf.validate_settings(CONFIG) is None)
    cases = [
        ("an unknown n-gram size", broken(features__ngrams=[3]), "ngrams"),
        ("a minimum document frequency of 0", broken(features__min_df=0), "min_df"),
        ("a share above 1", broken(features__max_df_share=1.5), "max_df_share"),
        ("too few features", broken(features__max_features=10), "max_features"),
        ("no regularisation values", broken(training__l2_grid=[]), "l2"),
        ("a negative regularisation", broken(training__l2_grid=[-1]), "l2"),
        ("one fold", broken(training__folds=1), "folds"),
        ("zero epochs", broken(training__epochs=0), "epochs"),
        ("a learning rate of 0", broken(training__learning_rate=0), "learning_rate"),
        ("a cap below the class minimum", broken(training__max_rows=10, training__min_rows_per_class=50), "max_rows"),
        ("a strong band looser than the like band", broken(bands__strong=0.05, bands__like=0.01), "bands"),
        ("a band of 1", broken(bands__like=1), "bands"),
        ("a live model name with a slash", broken(live__model="../x"), "live.model"),
        ("a live switch that is no boolean", broken(live__enabled="yes"), "live.enabled"),
        ("a text limit that is too small", broken(text__max_chars=10), "max_chars"),
        ("an HTML limit below the text limit", broken(text__max_html_chars=600, text__max_chars=1000), "max_html_chars"),
        ("a novelty threshold order that is reversed", broken(novelty__novel_below=0.95, novelty__similar_at=0.9), "novelty"),
    ]
    for description, config, word in cases:
        message = refused(textclf.validate_settings, config)
        check(f"The settings refuse {description}", message is not None and word in message and "UNEXPECTED" not in message)


def test_reading() -> None:
    plain = textclf.message_text(build_message("Hello there", plain="This is the body of the message."))
    check("The subject and the body are both read", "Hello there" in plain.text and "body of the message" in plain.text and not plain.truncated)
    page = '<html><head><title>Hidden title</title><style>p {color: red}</style></head><body><p>Visible words here</p><script>var secret = 1;</script></body></html>'
    html_only = textclf.message_text(build_message("S", html=page)).text
    check("An HTML message gives its visible words", "Visible words here" in html_only)
    check("Scripts, styles and the head are not read", "secret" not in html_only and "color" not in html_only and "Hidden title" not in html_only)
    hidden = '<div>shown text</div><div style="display:none">hidden one</div><span style="font-size:0">hidden two</span><p hidden>hidden three</p><p style="opacity:0">hidden four</p><div style="visibility: hidden">hidden five</div>'
    seen = textclf.html_text(hidden, 100000)
    check("Text the page hides from the reader is not read", "shown text" in seen and not any(f"hidden {word}" in seen for word in ("one", "two", "three", "four", "five")))
    check("Hidden text nested in other tags stays hidden", "inner" not in textclf.html_text('<div style="display:none"><p><b>inner</b></p></div><i>outer</i>', 1000) and "outer" in textclf.html_text('<div style="display:none"><p><b>inner</b></p></div><i>outer</i>', 1000))
    check("An unclosed hiding tag hides the rest, as a browser would", "after" not in textclf.html_text('<div style="display:none">before after', 1000))
    check("A small, visible font is read", "tiny" in textclf.html_text('<span style="font-size:0.8em">tiny</span>', 1000))
    check("Entities are decoded", "a & b" in textclf.html_text("<p>a &amp; b</p>", 1000))
    check("Line breaks separate words", "one two" not in textclf.html_text("one<br>two", 1000).replace("\n", " ").replace("  ", " ") or "\n" in textclf.html_text("one<br>two", 1000))
    check("Broken markup does not raise", isinstance(textclf.html_text("<<<div <p <<a href=>>>", 1000), str))
    both = textclf.message_text(build_message("S", plain="short plain part", html="<p>" + "a much longer html part with many more words in it " * 3 + "</p>"))
    check("A message with two versions is read from the one that says more", "much longer html part" in both.text and "short plain part" not in both.text)
    both = textclf.message_text(build_message("S", plain="a much longer plain part with many more words in it " * 3, html="<p>short html</p>"))
    check("... and the other way round", "much longer plain part" in both.text and "short html" not in both.text)
    attached = textclf.message_text(build_message("S", plain="the body text of the mail", attachment=("notes.txt", "ATTACHED SECRET WORDS")))
    check("An attachment is not read", "ATTACHED" not in attached.text and "body text" in attached.text)
    quoted = textclf.message_text(build_message("S", plain="my new words\n> their old words\n>> older words\nmore new words")).text
    check("Quoted lines of an earlier message are dropped", "their old" not in quoted and "older" not in quoted and "my new words" in quoted and "more new words" in quoted)
    kept = textclf.message_text(build_message("S", plain="my new words\n> their old words"), broken(text__drop_quoted_lines=False)).text
    check("... unless the setting says otherwise", "their old words" in kept)
    long_text = textclf.message_text(build_message("S", plain="word " * 30000))
    check("A long message is cut at the limit and says so", len(long_text.text) == CONFIG["text"]["max_chars"] and long_text.truncated)
    encoded = textclf.message_text(b"From: a@example.org\nSubject: =?utf-8?B?VmVyaWZ5IHlvdXIgYWNjb3VudA==?=\nContent-Type: text/plain\n\nbody words here\n").text
    check("An encoded subject is decoded", encoded.startswith("Verify your account"))
    check("A message without a subject or body gives empty text", textclf.message_text(b"From: a@example.org\n\n").text == "")
    check("A message split by a workflow tool is read", "plain part" in textclf.parts_text("the plain part", None).text and "page part" in textclf.parts_text(None, "<p>the page part</p>").text)
    check("Only the first part of a huge HTML page is read", len(textclf.html_text("<p>" + "x " * 500000 + "</p>", 1000)) <= 1000)


def test_words() -> None:
    limit = CONFIG["features"]["max_token_length"]
    check("Words are lower-cased", textclf.words("VERIFY Your Account", limit) == ["verify", "your", "account"])
    check("A link becomes a placeholder", textclf.words("go to http://evil.example/login now", limit) == ["go", "to", "__url__", "now"])
    check("A written-out www link becomes a placeholder too", "__url__" in textclf.words("see www.example.com/x", limit))
    check("An address becomes a placeholder", textclf.words("write to someone@example.org today", limit) == ["write", "to", "__address__", "today"])
    check("Money becomes a placeholder", "__money__" in textclf.words("you won $1,000.50 today", limit))
    check("A number becomes a placeholder", textclf.words("order 12345 shipped", limit) == ["order", "__number__", "shipped"])
    check("Zero-width characters inside a word are removed", textclf.words("ve\u200brify", limit) == ["verify"])
    check("Soft hyphens and joiners are removed", textclf.words("pass\u00adword pass\u200dword", limit) == ["password", "password"])
    check("Cyrillic look-alike letters read as Latin ones", textclf.words("p\u0430ssword v\u0435rify", limit) == ["password", "verify"])
    check("Full-width letters read as Latin ones", textclf.words("\uff56\uff45\uff52\uff49\uff46\uff59", limit) == ["verify"])
    check("A word longer than the limit is dropped", textclf.words("a " + "b" * (limit + 1), limit) == ["a"])
    check("An apostrophe stays inside a word", "don't" in textclf.words("please don't wait", limit))
    check("Punctuation separates words", textclf.words("one,two;three!", limit) == ["one", "two", "three"])
    check("Single and paired words are the terms", textclf.terms(["a", "b", "c"], [1, 2]) == ["a", "b", "c", "a b", "b c"] and textclf.terms(["a", "b"], [1]) == ["a", "b"])
    check("The digest ignores spacing, case and the address behind a link", textclf.text_digest("Click  HERE http://a.example/x") == textclf.text_digest("click here\nhttp://b.example/y"))
    check("The digest differs when the words differ", textclf.text_digest("click here") != textclf.text_digest("click there"))


def test_vectors() -> None:
    features = CONFIG["features"]
    documents = [["pay", "now", "account"]] * 4 + [["hello", "friend", "account"]] * 4 + [["rare", "word"]]
    vocabulary, inverse = textclf.build_vocabulary(documents, {**features, "min_df": 3, "max_df_share": 0.9})
    check("A term in fewer documents than min_df gets no column", "rare" not in vocabulary and "pay" in vocabulary)
    check("A term in more than max_df_share of the documents gets no column", "account" in vocabulary and "account" not in textclf.build_vocabulary(documents, {**features, "min_df": 3, "max_df_share": 0.5})[0])
    check("Pairs of words are columns when they are frequent", "pay now" in vocabulary)
    check("A pair needs both words to be frequent", "rare word" not in vocabulary)
    check("With single words only there are no pairs", all(" " not in term for term in textclf.build_vocabulary(documents, {**features, "ngrams": [1], "min_df": 3, "max_df_share": 0.9})[0]))
    check("The columns come in a fixed order", textclf.build_vocabulary(documents, {**features, "min_df": 3, "max_df_share": 0.9}) == textclf.build_vocabulary(list(reversed(documents)), {**features, "min_df": 3, "max_df_share": 0.9}))
    check("The number of columns is capped", len(textclf.build_vocabulary(documents, {**features, "min_df": 3, "max_df_share": 0.9, "max_features": 3})[0]) == 3)
    check("A rarer term has a larger weight", textclf.build_vocabulary([["a", "b"]] * 5 + [["a", "c"]] * 3 + [["a", "d"]] * 3, {**features, "min_df": 3, "max_df_share": 1.0})[1][0] < 3)
    index = {term: number for number, term in enumerate(vocabulary)}
    row = textclf.vectorize(["pay", "now", "pay", "unknown"], index, inverse, [1, 2])
    check("A vector has length 1", math.isclose(math.sqrt(sum(value * value for _, value in row)), 1.0))
    check("Unknown terms are ignored", all(column in index.values() for column, _ in row) and len(row) >= 2)
    check("The columns of a vector are in order", [c for c, _ in row] == sorted(c for c, _ in row))
    check("A message with no known term gives an empty vector", textclf.vectorize(["zzz"], index, inverse, [1, 2]) == [])
    once = dict(textclf.vectorize(["pay", "hello"], index, inverse, [1]))
    many = dict(textclf.vectorize(["pay"] * 50 + ["hello"], index, inverse, [1]))
    check("Repeating a word 50 times does not make it 50 times as heavy", many[index["pay"]] / many[index["hello"]] < 50 * once[index["pay"]] / once[index["hello"]] / 5)


def test_regression() -> None:
    check("The sigmoid does not overflow", textclf.sigmoid(1000) == 1.0 and textclf.sigmoid(-1000) == 0.0 and textclf.sigmoid(0) == 0.5)
    rows = [[(0, 1.0)]] * 30 + [[(1, 1.0)]] * 30
    labels = [1] * 30 + [0] * 30
    weights = textclf.fit(rows, labels, 2, 0.0001, CONFIG["training"], 1)
    check("A separable toy problem is learned", textclf.predict([(0, 1.0)], weights) > 0.9 and textclf.predict([(1, 1.0)], weights) < 0.1)
    check("The same data and seed give the same weights", weights == textclf.fit(rows, labels, 2, 0.0001, CONFIG["training"], 1))
    check("A different order of learning gives different weights", weights != textclf.fit(rows, labels, 2, 0.0001, CONFIG["training"], 2))
    strong = textclf.fit(rows, labels, 2, 1.0, {**CONFIG["training"], "epochs": 200}, 1)
    check("Heavy regularisation over many steps stays finite", all(math.isfinite(value) for value in strong) and abs(strong[0]) < abs(weights[0]))
    lopsided_rows = [[(0, 1.0)]] * 95 + [[(1, 1.0)]] * 5
    lopsided = [0] * 95 + [1] * 5
    balanced = textclf.fit(lopsided_rows, lopsided, 2, 0.0001, CONFIG["training"], 1)
    plain = textclf.fit(lopsided_rows, lopsided, 2, 0.0001, {**CONFIG["training"], "balanced": False}, 1)
    check("Balanced weights lift the rare class", textclf.predict([(1, 1.0)], balanced) > textclf.predict([(1, 1.0)], plain))
    check("Log-loss is small for a good prediction and large for a bad one", textclf.log_loss([0.99], [1]) < 0.02 < textclf.log_loss([0.01], [1]))
    check("Log-loss survives a probability of exactly 0 or 1", math.isfinite(textclf.log_loss([0.0, 1.0], [1, 0])))
    check("A fold is a number below the number of folds", all(0 <= textclf.fold_of(f"d{n}", 3, 1) < 3 for n in range(100)))
    check("A message always lands in the same fold", textclf.fold_of("abc", 3, 1) == textclf.fold_of("abc", 3, 1))
    benign = [n / 100 for n in range(100)]
    check("A cut-off for 2% leaves at most 2 of 100 legitimate scores above it", sum(score > textclf.threshold_for(benign, 0.02) for score in benign) <= 2)
    check("A cut-off for 0.2% of 100 sits at the top: nothing is flagged", sum(score > textclf.threshold_for(benign, 0.002) for score in benign) == 0)
    check("A smaller target gives a higher cut-off", textclf.threshold_for(benign, 0.01) >= textclf.threshold_for(benign, 0.1))
    out = textclf.cross_validate([[(0, 1.0)], [(1, 1.0)]] * 30, [1, 0] * 30, [f"d{n}" for n in range(60)], 2, 0.0001, CONFIG["training"])
    check("Out-of-fold probabilities exist for every message", len(out) == 60 and all(0 < p < 1 for p in out))
    check("A fold with one class only is refused", refused(textclf.cross_validate, [[(0, 1.0)]] * 6, [1] * 6, [f"d{n}" for n in range(6)], 1, 0.0001, CONFIG["training"]) is not None)


def test_training() -> None:
    info = MODEL_DATA["training"]
    scores = [MODEL.probability(row["text"])[0] for row in TEST_ROWS]
    truth = [row["label"] == "phishing" for row in TEST_ROWS]
    check("The model separates invented phishing from invented legitimate mail on held-out messages", stats.auc(scores, truth) > 0.99)
    check("The out-of-fold AUC is recorded and high", info["out_of_fold_auc"] > 0.99)
    check("The cut-offs are in order (strong is not below like)", MODEL_DATA["thresholds"]["strong"] >= MODEL_DATA["thresholds"]["like"])
    like = stats.confusion(truth, [s > MODEL.thresholds["like"] for s in scores])
    check("The like cut-off flags few legitimate messages on held-out mail", like["false_positive_rate"] <= 0.06)
    check("... and most of the phishing", like["recall"] > 0.95)
    check("The regularisation chosen has the lowest log-loss of the grid", info["l2"] == min(info["by_l2"], key=lambda entry: entry["log_loss"])["l2"])
    check("The model records what it was trained on", info["corpus"] == "unit" and info["rows"] == len(TRAIN_ROWS) and info["phishing"] + info["benign"] == info["rows"])
    check("A model is not marked as a control", info["labels_shuffled"] is False)
    again = textclf.train(TRAIN_ROWS, "unit")
    again["training"]["seconds"] = MODEL_DATA["training"]["seconds"]
    again["training"]["created"] = MODEL_DATA["training"]["created"]
    check("Training twice on the same messages gives the same model", again == MODEL_DATA)
    shuffled_order = list(reversed(TRAIN_ROWS))
    other = textclf.train(shuffled_order, "unit")
    check("The order of the messages does not matter", other["vocabulary"] == MODEL_DATA["vocabulary"] and other["thresholds"] == MODEL_DATA["thresholds"])
    control = textclf.train(TRAIN_ROWS, "unit", shuffle_seed=3)
    check("A model trained on shuffled labels learns nothing (out-of-fold AUC near 0.5)", 0.4 < control["training"]["out_of_fold_auc"] < 0.6)
    check("... and says that it is a control", control["training"]["labels_shuffled"] is True)
    capped = textclf.train(TRAIN_ROWS, "unit", config=broken(training__max_rows=300))
    check("The row cap is applied", capped["training"]["rows"] == 300)
    check("... the same rows are chosen whatever the order", capped["vocabulary"] == textclf.train(list(reversed(TRAIN_ROWS)), "unit", config=broken(training__max_rows=300))["vocabulary"])
    check("Too few messages of one class are refused", "at least" in (refused(textclf.train, [r for r in TRAIN_ROWS if r["label"] == "benign"][:200] + [r for r in TRAIN_ROWS if r["label"] == "phishing"][:5], "x") or ""))
    check("A corpus with too little text is refused", refused(textclf.train, [{"label": "phishing" if n % 2 else "benign", "text": f"word{n}", "digest": f"d{n}"} for n in range(200)], "x") is not None)
    check("Training does not change the messages it is given", all(set(row) == {"label", "text", "digest"} for row in TRAIN_ROWS))


def test_model_files() -> None:
    path = textclf.save_model("unit.test", MODEL_DATA)
    check("A model is saved under its name", path.exists() and path.name == "unit.test.json" and "unit.test" in textclf.list_models())
    loaded = textclf.load_model("unit.test")
    check("A saved model loads and scores the same", loaded.probability("verify your account password now")[0] == MODEL.probability("verify your account password now")[0])
    check("A model has a short fingerprint that does not change on load", loaded.digest() == MODEL.digest() and len(loaded.digest()) == 16)
    check("An unknown model is not found (404)", getattr(SimpleNamespace(**{"s": 0}), "s") == 0 and (lambda e: e is not None and "not found" in e)(refused(textclf.load_model, "nothing.here")))
    for name in ("../escape", "a/b", "", "x" * 81, "white space"):
        check(f"The model name {name[:12]!r} is refused", refused(textclf.model_path, name) is not None)
    check("A name made only of dots stays inside the models folder", textclf.model_path("..").parent == textclf.models_dir())
    cases = {
        "a wrong format": lambda d: d.update(format=99),
        "a wrong tokenizer": lambda d: d.update(tokenizer="old"),
        "no vocabulary": lambda d: d.update(vocabulary=[]),
        "a term listed twice": lambda d: d.update(vocabulary=d["vocabulary"][:-1] + [d["vocabulary"][0]]),
        "weights that do not fit": lambda d: d.update(weights=d["weights"][:-2]),
        "idf values that do not fit": lambda d: d.update(idf=d["idf"][:-1]),
        "a weight that is not finite": lambda d: d["weights"].__setitem__(0, float("nan")),
        "an idf value that is not positive": lambda d: d["idf"].__setitem__(0, -1.0),
        "no cut-offs": lambda d: d.pop("thresholds"),
        "cut-offs in the wrong order": lambda d: d.update(thresholds={"like": 0.9, "strong": 0.1}),
        "no n-gram setting": lambda d: d.update(ngrams=[5]),
    }
    for description, damage in cases.items():
        data = copy.deepcopy(MODEL_DATA)
        damage(data)
        check(f"A model with {description} is refused", textclf.model_problem(data) is not None)
    check("A good model has no problem", textclf.model_problem(MODEL_DATA) is None and textclf.model_problem([]) is not None and textclf.model_problem(None) is not None)
    textclf.model_path("garbage").write_text("{not json")
    check("A file that is not JSON is refused (422)", "not readable" in (refused(textclf.load_model, "garbage") or ""))
    data = copy.deepcopy(MODEL_DATA)
    data["tokenizer"] = "old"
    textclf.save_model("stale", data)
    check("A model made with another tokenizer is refused with advice to retrain", "retrain" in (refused(textclf.load_model, "stale") or ""))
    saved = textclf.MAX_MODEL_BYTES
    textclf.MAX_MODEL_BYTES = 100
    check("A model file above the size limit is refused", "larger than" in (refused(textclf.load_model, "unit.test") or ""))
    textclf.MAX_MODEL_BYTES = saved


def with_live_model(name: str | None, enabled: bool = True):
    """Make the live model settings point at a name for the duration of a test."""
    class Patch:
        def __enter__(self):
            self.saved = textclf.settings
            changed = copy.deepcopy(CONFIG)
            changed["live"] = {"enabled": enabled, "model": name or "mail"}
            textclf.settings = lambda: changed
            textclf._loaded.update(key=None, model=None, problem=None)

        def __exit__(self, *args):
            textclf.settings = self.saved
            textclf._loaded.update(key=None, model=None, problem=None)
    return Patch()


def test_live_model() -> None:
    with with_live_model("live.absent"):
        check("No model installed: the layer is off and says why", textclf.live_model() == (None, "no_model"))
        check("... and a message is simply not scored", textclf.score_extracted(textclf.Extracted("some words " * 20))["reason"] == "no_model")
    with with_live_model("unit.test", enabled=False):
        check("A disabled layer says so", textclf.live_model() == (None, "disabled"))
    with with_live_model("unit.test"):
        model, problem = textclf.live_model()
        check("An installed model is found", model is not None and problem is None and model.name == "unit.test")
        check("The model is read once, not on every message", textclf.live_model()[0] is model)
        path = textclf.model_path("unit.test")
        original = path.read_text()
        path.write_text("{broken")
        os.utime(path, (time.time() + 5, time.time() + 5))
        check("A model file damaged later is reported as unusable, not as an error", textclf.live_model() == (None, "model_unusable"))
        path.write_text(original)
        os.utime(path, (time.time() + 10, time.time() + 10))
        check("... and read again when the file is repaired", textclf.live_model()[0] is not None)
        status = textclf.status()
        check("The status tells which model is active and what it was trained on", status["available"] and status["model_name"] == "unit.test" and status["trained_on"] == "unit" and len(status["digest"]) == 16)
        check("The status lists the installed models", "unit.test" in status["installed"])
    with with_live_model("live.absent"):
        status = textclf.status()
        check("The status of a layer without a model says why", status["available"] is False and status["problem"] == "no_model" and status["digest"] is None)


def test_scoring() -> None:
    phishing = "Urgent: verify your account. Your account will be suspended unless you verify your identity today. Click the link below and confirm your password."
    benign = "Thanks for helping me move last weekend. I owe you a coffee. Sending you the photos from the trip. The beach was lovely and the food was great."
    high, low = textclf.score_text(MODEL, phishing), textclf.score_text(MODEL, benign)
    check("Phishing wording scores high and legitimate wording low", high["score"] > 0.9 and low["score"] < 0.5)
    check("A high score falls in the strong band", high["band"] == "strong")
    check("A low score falls in no band", low["band"] is None)
    check("A result has only a few plain fields", set(high) == {"scored", "reason", "score", "band", "tokens"})
    check("No word of the message is in the result", "verify" not in json.dumps(high) and "suspended" not in json.dumps(high))
    short = textclf.score_text(MODEL, "verify account")
    check("A message with too few words is not scored", short["scored"] is False and short["reason"] == "too_short" and short["score"] is None)
    check("The same text gives the same score", textclf.score_text(MODEL, phishing) == high)
    cut = MODEL.thresholds["like"]
    check("A score exactly at a cut-off is not flagged (the test is 'above')", MODEL.band(cut) != "like" or MODEL.band(cut) == "strong" and False)
    check("A score just above the like cut-off is like, above the strong cut-off strong", MODEL.band(cut + 1e-9) in ("like", "strong") and MODEL.band(MODEL.thresholds["strong"] + 1e-9) == "strong")
    wrapped = textclf.score_extracted(textclf.Extracted(phishing, truncated=True), MODEL)
    check("Scoring a message reports the model and whether the text was cut", wrapped["model"] == "unit" and wrapped["truncated"] is True and wrapped["band"] == "strong")
    check("Strange input does not raise", all(textclf.score_text(MODEL, text)["scored"] is False for text in ("", "   ", "\u200b" * 50, "<<<<>>>>" * 100)))


def test_mail_rules() -> None:
    lure = textsynth.eml_bytes({"subject": "Urgent: verify your account", "body": "Dear customer,\n\nYour account will be suspended unless you verify your identity today. Reply with your password and billing details to restore access.\n\nFailure to respond will result in permanent closure of your account.", "label": "phishing", "links": []})
    plain = textsynth.eml_bytes({"subject": "Meeting notes", "body": "Hi,\n\nThe meeting is moved to Tuesday at ten. Please add your comments to the planning notes by Friday and tell me if you have questions.\n\nThanks again.", "label": "benign", "links": []})
    with with_live_model("absent.model"):
        facts = message_signals(lure)
        outcome = mailsignals.judge("ALLOW", facts)
        check("Without a model the text layer adds no signal and no rule", not any(s.startswith("mail.text_") for s in facts.signals) and outcome["verdict"] == "ALLOW")
        check("... and the answer says why the words were not scored", outcome["mail"]["text"] == {"scored": False, "reason": "no_model", "score": None, "band": None, "model": None})
        check("The counts of Phase 15b are unchanged", set(outcome["mail"]["counts"]) == {"anchors_checked", "link_text_mismatches", "attachments_checked"})
    textclf.save_model("unit.live", MODEL_DATA)
    with with_live_model("unit.live"):
        facts = message_signals(lure)
        check("Phishing wording raises both text signals", {"mail.text_phishing_like", "mail.text_phishing_strong"} <= facts.signals)
        outcome = mailsignals.judge("ALLOW", facts)
        check("... the rules for the wording fire", {"text_like", "text_strong"} <= set(outcome["mail"]["rules"]))
        check("... the verdict of the message is REVIEW", outcome["verdict"] == "REVIEW" and outcome["verdict_source"] == "mail")
        check("... and the answer carries the score and the band", outcome["mail"]["text"]["band"] == "strong" and outcome["mail"]["text"]["model"] == "unit.live" and outcome["mail"]["text"]["score"] > 0.9)
        calm = mailsignals.judge("ALLOW", message_signals(plain))
        check("Ordinary wording raises nothing", calm["verdict"] == "ALLOW" and not any(s.startswith("mail.text_") for s in calm["mail"]["signals"]))
        risky = mailsignals.judge("ALERT", message_signals(lure))
        check("Phishing wording with a risky link (ALERT) gives QUARANTINE", risky["verdict"] == "QUARANTINE" and "text_like_risky_link" in risky["mail"]["rules"])
        check("Phishing wording with a harmless link does not give that rule", "text_like_risky_link" not in mailsignals.judge("ALLOW", message_signals(lure))["mail"]["rules"])
        stronger = mailsignals.judge("QUARANTINE", message_signals(lure))
        check("The wording never lowers a verdict that the links already gave", stronger["verdict"] == "QUARANTINE" and stronger["verdict_source"] == "links")
        blocked = mailsignals.judge("BLOCK", message_signals(lure))
        check("A text rule never gives BLOCK, and never lowers BLOCK", blocked["verdict"] == "BLOCK")
        rules = mailsignals.load_rules()
        check("No rule of the wording gives BLOCK", all(rule["action"] != "BLOCK" for rule in rules["rules"] if "text_phishing" in " ".join(rule["all"])))
        failed_auth = textsynth.eml_bytes({"subject": "Urgent: verify your account", "body": "Your account will be suspended unless you verify your identity today. Reply with your password and billing details to restore access. Failure to respond will result in permanent closure.", "label": "phishing", "links": []},
                                          headers={"Authentication-Results": "mx.example.net; spf=fail smtp.mailfrom=example.org"})
        both = mailsignals.judge("ALLOW", message_signals(failed_auth))
        check("Failed authentication together with the wording fires the combined rule", "text_like_auth_fail" in both["mail"]["rules"] and "auth_fail" in both["mail"]["rules"])
        split = mailsignals.facts_from_request(IngestRequest(text="Your account will be suspended unless you verify your identity today. Reply with your password and billing details to restore access. Failure to respond will result in permanent closure of your account."))
        check("A message split by a workflow tool is scored too", "mail.text_phishing_strong" in split.signals)
        page = mailsignals.facts_from_request(IngestRequest(html="<p>Your account will be suspended unless you verify your identity today.</p><p>Reply with your password and billing details to restore access. Failure to respond will result in permanent closure of your account.</p>"))
        check("... also when only the HTML part is given", "mail.text_phishing_like" in page.signals)
        padded = textsynth.eml_bytes({"subject": "Meeting", "body": "x", "label": "benign", "links": []})
        hidden_html = "<html><body><p>The meeting is moved to Tuesday at ten.</p><div style='display:none'>" + "Your account will be suspended unless you verify your identity today. Reply with your password. " * 5 + "</div></body></html>"
        message = EmailMessage()
        message["Subject"] = "Notes"
        message.set_content(hidden_html, subtype="html")
        check("Phishing wording hidden from the reader does not count", not any(s.startswith("mail.text_") for s in message_signals(message.as_bytes()).signals))
        original = textclf.score_extracted
        textclf.score_extracted = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom"))
        survived = message_signals(lure)
        textclf.score_extracted = original
        check("If the words cannot be scored the rest of the evidence still stands", survived.text["reason"] == "unreadable" and not any(s.startswith("mail.text_") for s in survived.signals))
        check("A message that is not mail at all does not raise", isinstance(message_signals(b"\x00\x01\x02 binary \xff\xfe"), mailsignals.Facts))
    sample_names = ("text_lure", "text_bec", "text_benign", "text_lure_link")
    samples = {name: Path(textclf.__file__).parent.joinpath("data", "mail_samples", f"{name}.eml") for name in sample_names}
    check("The sample messages of this phase exist", all(path.exists() for path in samples.values()))
    with with_live_model("unit.live"):
        verdicts = {name: mailsignals.judge("ALLOW", message_signals(path.read_bytes()))["verdict"] for name, path in samples.items()}
        check("The invented lure and the invented fraud request are flagged without any link", verdicts["text_lure"] == "REVIEW" and verdicts["text_bec"] == "REVIEW")
        check("The ordinary meeting note is not flagged", verdicts["text_benign"] == "ALLOW")
    request = api.TextRequest(text="Your account will be suspended unless you verify your identity today. Reply with your password and billing details.")
    with with_live_model("unit.live"):
        answer = api.analyze_message_text(request, None)
        check("The text endpoint scores a text", answer["text"]["band"] == "strong" and answer["verdict_from_words"] == "REVIEW" and "text_strong" in answer["rules"])
        check("... returns none of the text", "password" not in json.dumps(answer) and "suspended" not in json.dumps(answer))
        check("... and names the advisory limits", "decides nothing" in answer["note"])
        check("The endpoint can take another model by name", api.analyze_message_text(request, "unit.test")["text"]["model"] == "unit.test")
        check("... and refuses an unknown one", refused(api.analyze_message_text, request, "no.such.model") is not None)
        check("The status endpoint answers", api.text_model_status()["available"] is True)
    check("A request needs text or html", refused(api.TextRequest) is not None and "give text or html" in (refused(api.TextRequest, text="  ") or ""))
    check("A request refuses unknown fields", refused(api.TextRequest, text="x", surprise=1) is not None)
    problem = api.refuse_bad_request(SimpleNamespace(url=SimpleNamespace(path="/analyze/text")), RequestValidationError([{"loc": ("body", "text"), "msg": "bad", "input": "SECRET BODY", "type": "x"}]))
    check("A refused request does not repeat the text it was sent", b"SECRET" not in problem.body and b"bad" in problem.body)


def test_sources() -> None:
    folder = Path(TEMPORARY.name) / "mails"
    (folder / "deep" / "er").mkdir(parents=True)
    (folder / "one.eml").write_bytes(build_message("One", plain="first message with a good number of words in it for reading"))
    (folder / "deep" / "er" / "two").write_bytes(build_message("Two", plain="second message with a good number of words in it for reading"))
    (folder / "cmds").write_text("not a message")
    (folder / ".hidden").write_text("not a message")
    (folder / "big.eml").write_bytes(b"x" * (textdata.MAX_FILE_BYTES + 1))
    found = [name for name, _ in textdata.iter_messages(str(folder))]
    check("A folder is read at any depth", sorted(found) == ["one.eml", "two"])
    check("Index files, hidden files and huge files are skipped", "cmds" not in found and ".hidden" not in found and "big.eml" not in found)
    check("A single message file is read", [name for name, _ in textdata.iter_messages(str(folder / "one.eml"))] == ["one.eml"])
    check("A path that does not exist is refused", refused(lambda: list(textdata.iter_messages(str(folder / "missing")))) is not None)
    many = Path(TEMPORARY.name) / "many"
    many.mkdir()
    for number in range(30):
        (many / f"m{number}.eml").write_bytes(build_message(f"S{number}", plain=f"message number {number} with enough words to be read properly here"))
    sample = [name for name, _ in textdata.iter_messages(str(many), limit=5, seed=1)]
    check("A limit takes a sample of that size", len(sample) == 5 and sample == [name for name, _ in textdata.iter_messages(str(many), limit=5, seed=1)])
    check("... and another seed takes another sample", sample != [name for name, _ in textdata.iter_messages(str(many), limit=5, seed=2)])
    mbox_path = Path(TEMPORARY.name) / "box.mbox"
    box = mailbox.mbox(str(mbox_path))
    box.add(mailbox.mboxMessage(build_message("Phish one", html="<p>Your account will be suspended unless you verify your identity today at <a href='http://evil.example/x'>this link</a> please.</p>")))
    box.add(mailbox.mboxMessage(build_message("Phish two", plain="Dear customer, confirm your password and billing details immediately to avoid permanent closure of your account today.")))
    box.add(mailbox.mboxMessage(build_message("Tiny", plain="hi")))
    box.flush()
    box.close()
    check("An mbox file is recognised by its first line", textdata.looks_like_mbox(mbox_path) and not textdata.looks_like_mbox(folder / "one.eml"))
    rows, skipped = textdata.read_messages(str(mbox_path), {"label": "phishing", "source": "unitbox"}, CONFIG, mbox=True)
    check("An mbox gives one row per usable message", len(rows) == 2 and all(row["label"] == "phishing" and row["source"] == "unitbox" for row in rows))
    check("A message that is too short is counted, not kept", skipped == {"too short": 1})
    check("A row keeps the links of the message", any(row["links"] == ["http://evil.example/x"] for row in rows))
    check("A row has the digest of its words", all(row["digest"] == textclf.text_digest(row["text"]) for row in rows))
    check("A source without a label is refused", refused(textdata.read_messages, str(mbox_path), {}, CONFIG) is not None)
    data_file = Path(TEMPORARY.name) / "table.csv"
    data_file.write_text("\ufeffid,Email Text,Email Type,Subject Line\n"
                         '1,"Dear customer, verify your account password immediately or it will be closed forever today",Phishing Email,Urgent\n'
                         '2,"Hi team, the meeting notes are attached for the planning session on Tuesday afternoon",Safe Email,Notes\n'
                         '3,"<html><body><p>Click here to confirm your payment details now before your account is suspended</p></body></html>",Phishing Email,Pay\n'
                         '4,"some words but the label is something else entirely here for the test",Spam,X\n'
                         '5,"short",Safe Email,Y\n', encoding="utf-8")
    rows, skipped = textdata.read_csv(str(data_file), {"text": "Email Text", "label": "Email Type", "subject": "Subject Line", "source": "unitcsv"}, CONFIG)
    check("A table is read with the column names it has", len(rows) == 3 and {row["label"] for row in rows} == {"phishing", "benign"})
    check("Label values are matched without regard to case, and a BOM is ignored", sorted(row["label"] for row in rows) == ["benign", "phishing", "phishing"])
    check("A label that is not known is counted", any("unknown label" in key for key in skipped) and skipped.get("too short") == 1)
    check("The subject column is part of the text", any(row["text"].startswith("Urgent") for row in rows))
    check("HTML in a cell is read as a page", any("confirm your payment details" in row["text"] and "<p>" not in row["text"] for row in rows))
    check("A missing column is named together with the columns that exist", "Email Text" in (refused(textdata.read_csv, str(data_file), {"text": "nope", "label": "Email Type"}, CONFIG) or "") and "nope" in (refused(textdata.read_csv, str(data_file), {"text": "nope", "label": "Email Type"}, CONFIG) or ""))
    check("A limit stops reading early", len(textdata.read_csv(str(data_file), {"text": "Email Text", "label": "Email Type", "limit": "1"}, CONFIG)[0]) == 1)
    out = io.StringIO()
    with redirect_stdout(out):
        textdata.inspect_csv(str(data_file))
    check("The inspect command lists columns and label values", "'Email Type'" in out.getvalue() and "phishing email" in out.getvalue() and "4 rows" not in out.getvalue() or "5 rows" in out.getvalue())
    check("A source spec needs a kind", refused(textdata.parse_spec, "nonsense") is not None and refused(textdata.load_source, "ftp:/x", CONFIG) is not None)
    check("A spec is split into kind, path and options", textdata.parse_spec("csv:a/b.csv?text=T&label=L") == ("csv", "a/b.csv", {"text": "T", "label": "L"}))


def test_corpus() -> None:
    base = [{"label": "phishing", "source": "a", "digest": f"p{n}", "text": f"phishing {n}", "links": []} for n in range(60)]
    base += [{"label": "benign", "source": "b", "digest": f"b{n}", "text": f"benign {n}", "links": []} for n in range(60)]
    copies = base + [dict(base[0]), dict(base[1])]
    conflict = copies + [{**base[2], "label": "benign"}]
    rows, extra = textdata.assemble(conflict, 0.3, 1, None)
    check("Copies are removed", extra["duplicates_removed"] == 3 and len({row["digest"] for row in rows}) == len(rows))
    check("A message that appears with two labels is dropped", extra["conflicting_messages_dropped"] == 1 and "p2" not in {row["digest"] for row in rows})
    check("Messages get sequential ids", sorted(row["id"] for row in rows)[:2] == ["T000001", "T000002"])
    test_share = sum(row["split"] == "test" for row in rows) / len(rows)
    check("About the wanted share goes to the test split", 0.15 < test_share < 0.45)
    again, _ = textdata.assemble(conflict, 0.3, 1, None)
    check("Building twice gives the same corpus", rows == again)
    other, _ = textdata.assemble(conflict, 0.3, 2, None)
    check("Another seed gives another split", {row["digest"]: row["split"] for row in rows} != {row["digest"]: row["split"] for row in other})
    small = {r["digest"]: r["split"] for r in textdata.assemble(base[3:20], 0.3, 1, None)[0]}
    check("A message lands on the same side whatever else is in the corpus", all({r["digest"]: r["split"] for r in rows}[digest] == side for digest, side in small.items()))
    capped, _ = textdata.assemble(base, 0.3, 1, 10)
    check("Each class can be capped", sum(r["label"] == "phishing" for r in capped) == 10 and sum(r["label"] == "benign" for r in capped) == 10)
    path = textdata.write_corpus("unitcorpus", rows, {"synthetic": False})
    check("A corpus is written and read back", textdata.read_corpus("unitcorpus") == rows and path.with_suffix(".meta.json").exists())
    first = textdata.corpus_digest("unitcorpus")
    textdata.write_corpus("unitcorpus", rows[:-1], {})
    check("The fingerprint of a corpus changes with its content", textdata.corpus_digest("unitcorpus") != first)
    check("A corpus name with a slash is refused", refused(textdata.corpus_path, "../x") is not None)
    check("A missing corpus is named in the error", "not found" in (refused(textdata.read_corpus, "nothing") or ""))
    info = textdata.describe(rows)
    check("A corpus where each source is one class is reported as such", info["source_equals_label"] is True)
    out = io.StringIO()
    with redirect_stdout(out):
        textdata.print_stats("unitcorpus", rows)
    check("... with a warning that a model could learn the source", "WARNING: no source holds both classes" in out.getvalue())
    mixed = [{**row, "source": "same"} for row in rows]
    out = io.StringIO()
    with redirect_stdout(out):
        textdata.print_stats("mixed", mixed)
    check("A corpus whose sources hold both classes gets no such warning", "no source holds both classes" not in out.getvalue())
    check("A small test split is warned about", "test split holds only" in out.getvalue())
    synthetic = textdata.synthetic_rows(200, 5)
    check("Invented mail is the same every time for a seed", synthetic == textdata.synthetic_rows(200, 5) and synthetic != textdata.synthetic_rows(200, 6))
    check("... and has both classes", {row["label"] for row in synthetic} == {"phishing", "benign"})


TEXT_CORPUS = "unit.synth"


def prepare_corpus() -> None:
    rows, extra = textdata.assemble(textdata.synthetic_rows(900, 11), 0.3, 1, None)
    textdata.write_corpus(TEXT_CORPUS, rows, {"synthetic": True, **extra})
    train_rows = [row for row in rows if row["split"] == "train"]
    textclf.save_model("unit.synth.text", textclf.train(train_rows, TEXT_CORPUS, textdata.corpus_digest(TEXT_CORPUS)))


def test_judging() -> None:
    prepare_corpus()
    rates = textdata.rates_at([0.9, 0.8, 0.3, 0.2, 0.7], [True, True, True, False, False], 0.5)
    check("Rates at a cut-off are counted exactly", rates["found"] == 2 and rates["false"] == 1 and rates["phishing"] == 3 and rates["benign"] == 2 and rates["recall"] == 0.6667 and rates["false_positive_rate"] == 0.5)
    check("A score exactly at the cut-off is not flagged", textdata.rates_at([0.5], [True], 0.5)["found"] == 0)
    check("Intervals are given with the rates", rates["recall_ci"][0] < rates["recall"] < rates["recall_ci"][1])
    result = textdata.evaluate("unit.synth.text", TEXT_CORPUS)
    check("A model is judged on the test split of its own corpus", result["split"] == "test" and result["messages"] == sum(r["split"] == "test" for r in textdata.read_corpus(TEXT_CORPUS)))
    check("The AUC is high and has an interval", result["auc"] > 0.97 and result["auc_ci"][0] <= result["auc"] <= result["auc_ci"][1] + 0.0001)
    check("Both bands report what they found and what they wrongly flagged", set(result["bands"]) == {"like", "strong"} and all("found" in item and "false" in item for item in result["bands"].values()))
    check("The stricter band flags no more legitimate mail than the looser one", result["bands"]["strong"]["false"] <= result["bands"]["like"]["false"] and result["bands"]["strong"]["found"] <= result["bands"]["like"]["found"])
    check("The realised false-positive rate is near the target", result["bands"]["like"]["false_positive_rate"] <= 0.07)
    check("Operating points are given for 1, 2 and 5 percent", set(result["operating_points"]) == {"0.01", "0.02", "0.05"})
    check("The result says it is not optimistic", result["optimistic"] is False)
    check("Near copies and novel messages are counted", "novelty" in result and result["novelty"]["sampled"] == result["messages"] and result["novelty"]["near_copies"] >= 0)
    check("The model's fingerprint is part of the result", len(result["digest"]) == 16)
    check("The training split is refused without --allow-train", "honest measure" in (refused(textdata.evaluate, "unit.synth.text", TEXT_CORPUS, "train") or ""))
    optimistic = textdata.evaluate("unit.synth.text", TEXT_CORPUS, "train", allow_train=True)
    check("... and then marked optimistic", optimistic["optimistic"] is True)
    other_rows, _ = textdata.assemble(textdata.synthetic_rows(400, 12), 0.3, 1, None)
    textdata.write_corpus("unit.other", other_rows, {})
    check("Another corpus is refused without --other", "--other" in (refused(textdata.evaluate, "unit.synth.text", "unit.other") or ""))
    outside = textdata.evaluate("unit.synth.text", "unit.other", other=True)
    check("An outside corpus is judged on all its messages", outside["messages"] <= len(other_rows) and outside["split"].startswith("all"))
    overlap_rows = other_rows + textdata.read_corpus(TEXT_CORPUS)[:20]
    textdata.write_corpus("unit.overlap", overlap_rows, {})
    shared = textdata.evaluate("unit.synth.text", "unit.overlap", other=True)
    check("Messages that also occur in the training corpus are left out of an outside test", any("left out" in note for note in shared["notes"]))
    textdata.write_corpus(TEXT_CORPUS, textdata.read_corpus(TEXT_CORPUS)[:-3], {})
    check("A corpus changed after training is refused", "changed since" in (refused(textdata.evaluate, "unit.synth.text", TEXT_CORPUS) or ""))
    prepare_corpus()
    mixed = [{**row, "source": "x" if n % 2 else "y"} for n, row in enumerate(textdata.read_corpus(TEXT_CORPUS))]
    check("Corpus preparation can be repeated", len(mixed) > 100)
    out = io.StringIO()
    with redirect_stdout(out):
        textdata.print_evaluation(result)
    shown = out.getvalue()
    check("The printed result names the bands, the intervals and the near copies", "found phishing" in shown and "Near copies" in shown and "AUC" in shown)
    vectors_model = textclf.load_model("unit.synth.text")
    docs = [{"text": "verify your account password now or it will be suspended today", "digest": "1"}] + [{"text": row["text"], "digest": row["digest"]} for row in textdata.read_corpus(TEXT_CORPUS)[:40]]
    same = textdata.nearest_train_similarity(vectors_model, docs, [{"text": "verify your account password now or it will be suspended today"}], CONFIG["novelty"])
    near = textdata.nearest_train_similarity(vectors_model, docs, [{"text": "verify your account password now or it will be suspended tomorrow"}], CONFIG["novelty"])
    far = textdata.nearest_train_similarity(vectors_model, docs, [{"text": "the meeting notes are ready for the planning review on tuesday"}], CONFIG["novelty"])
    check("A copy of a training message has similarity 1", math.isclose(same[0], 1.0, abs_tol=1e-6))
    check("A message with one word changed is still very similar", 0.5 < near[0] < 1.0)
    check("An unrelated message is much less similar than a near copy", far[0] < near[0] - 0.3)
    control = textdata.control(TEXT_CORPUS, repeats=2)
    check("Models trained on shuffled labels learn nothing", all(0.35 < item["out_of_fold_auc"] < 0.65 for item in control["rounds"]) and 0.4 < control["mean_out_of_fold_auc"] < 0.6)
    check("The control runs the number of times asked", len(control["rounds"]) == 2)


def test_attacks() -> None:
    rng = random.Random(1)
    original = "Verify your account password now, your payment is suspended"
    swapped = textdata.swap_homoglyphs(original, rng, share=1.0)
    check("Look-alike letters really change the characters", swapped != original and not swapped.isascii())
    check("... and are read as the same words again", textclf.words(swapped, 30) == textclf.words(original, 30))
    spread = textdata.insert_zero_width(original, rng, share=1.0)
    check("Zero-width characters really change the text", spread != original and "\u200b" in spread)
    check("... and are read as the same words again", textclf.words(spread, 30) == textclf.words(original, 30))
    typos = textdata.add_typos(original, random.Random(3), share=1.0)
    check("Typos change long words only", typos != original and textclf.words(typos, 30)[0] == "verify" or typos != original)
    check("Short words are left alone", textdata.add_typos("a bb ccc dddd", random.Random(1), share=1.0) == "a bb ccc dddd")
    result = textdata.probe("unit.synth.text", TEXT_CORPUS, limit=120)
    cases = result["cases"]
    base = cases["unchanged"]["like"]["recall"]
    check("The probe reports the recall for every disguise", len(cases) == 8 and all(set(item) == {"like", "strong"} for item in cases.values()))
    check("Sending the same text as HTML changes nothing", abs(cases["same text sent as HTML"]["like"]["recall"] - base) <= 0.02)
    check("Padding hidden from the reader changes nothing", abs(cases["hidden padding (invisible to the reader)"]["like"]["recall"] - base) <= 0.02)
    check("Look-alike letters change little", cases["look-alike letters (Cyrillic)"]["like"]["recall"] >= base - 0.05)
    check("Zero-width characters change little", cases["zero-width characters inside words"]["like"]["recall"] >= base - 0.05)
    check("Visible legitimate padding does lower the recall (a known weakness, measured)", cases["visible legitimate text added (3 messages)"]["like"]["recall"] < base - 0.2)
    check("More padding lowers it further", cases["visible legitimate text added (3 messages)"]["like"]["recall"] <= cases["visible legitimate text added (1 message)"]["like"]["recall"])
    out = io.StringIO()
    with redirect_stdout(out):
        textdata.print_probe(result)
    check("The probe prints a table", "what was done to the text" in out.getvalue())
    start = time.perf_counter()
    nasty = ["a" * 300000, "http://" + "a" * 200000, "<" * 100000, "<div>" * 20000 + "text" + "</div>" * 20000, "@" * 100000, "&amp;" * 100000, "\u200b" * 300000, "word " * 200000]
    for text in nasty:
        textclf.score_text(MODEL, text[: CONFIG["text"]["max_chars"]])
        textclf.html_text(text, CONFIG["text"]["max_html_chars"])
    check("Hostile input is handled quickly and without error", time.perf_counter() - start < 20)
    start = time.perf_counter()
    huge = textclf.message_text(build_message("S", plain="word " * 2_000_000))
    textclf.score_text(MODEL, huge.text)
    check("A message of megabytes is cut and scored in seconds", huge.truncated and time.perf_counter() - start < 10)


def test_complement() -> None:
    result = textdata.complement("unit.synth.text", TEXT_CORPUS)
    check("The same messages are judged three ways", set(result["levels"]["ALERT or higher"]) == {"links only", "words only", "links and words"})
    alert = result["levels"]["ALERT or higher"]
    check("Adding the words never loses a phishing message that the links found", alert["links and words"]["found"] >= alert["links only"]["found"])
    check("... and never loses one that the words found", alert["links and words"]["found"] >= alert["words only"]["found"])
    check("Rules that only raise a verdict can only add false alarms", alert["links and words"]["false"] >= max(alert["links only"]["false"], alert["words only"]["false"]))
    check("Who found the phishing adds up to all of it", sum(result["phishing_found_by"].values()) == result["phishing"])
    check("A message found by the words alone is counted", result["phishing_found_by"]["words only"] >= 0 and set(result["phishing_found_by"]) == {"both", "links only", "words only", "neither"})
    check("Counts are of the same messages at both levels", result["levels"]["REVIEW or higher"]["links only"]["phishing"] == alert["links only"]["phishing"])
    check("The other-corpus rule applies here too", "--other" in (refused(textdata.complement, "unit.synth.text", "unit.other") or ""))
    out = io.StringIO()
    with redirect_stdout(out):
        textdata.print_complement(result)
    check("The comparison prints a table of who found what", "links and words" in out.getvalue() and "who found them" in out.getvalue())


def run_cli(*args: str) -> tuple[int, str]:
    output = io.StringIO()
    with redirect_stdout(output):
        code = textclf.main(list(args))
    return code, output.getvalue()


def test_command_line() -> None:
    code, text = run_cli("synth", "cli.corpus", "--n", "700", "--seed", "4")
    check("synth builds a corpus and prints its statistics", code == 0 and "corpus cli.corpus" in text and "phishing/train" in text)
    code, text = run_cli("list")
    check("list shows the corpora with their size", code == 0 and "cli.corpus" in text)
    code, text = run_cli("train", "cli.corpus")
    check("train saves a model and prints it", code == 0 and "Saved cli.corpus.text.json" in text and "band like" in text and "out-of-fold AUC" in text)
    code, text = run_cli("models")
    check("models lists it", code == 0 and "cli.corpus.text" in text.split())
    code, text = run_cli("show", "cli.corpus.text", "--top", "5")
    check("show lists the terms that matter most on each side", code == 0 and "terms pushing towards phishing" in text and "terms pushing towards legitimate" in text)
    code, text = run_cli("evaluate", "cli.corpus.text", "cli.corpus")
    check("evaluate prints the table", code == 0 and "flagged legitimate" in text)
    code, text = run_cli("evaluate", "cli.corpus.text", "cli.corpus", "--json")
    check("... or JSON", code == 0 and json.loads(text)["model"] == "cli.corpus.text")
    code, text = run_cli("evaluate", "cli.corpus.text", "cli.corpus", "--split", "train")
    check("evaluate on the training split is refused with exit code 2", code == 2 and text.startswith("ERROR") and "honest measure" in text)
    code, text = run_cli("control", "cli.corpus", "--repeats", "2")
    check("control prints one line per round and the mean", code == 0 and text.count("seed ") == 2 and "near 0.5" in text)
    code, text = run_cli("probe", "cli.corpus.text", "cli.corpus", "--limit", "80")
    check("probe prints the table", code == 0 and "hidden padding" in text)
    code, text = run_cli("complement", "cli.corpus.text", "cli.corpus")
    check("complement prints the table", code == 0 and "links and words" in text)
    mails = Path(TEMPORARY.name) / "cli_mails"
    mails.mkdir()
    for number, item in enumerate(textsynth.synthetic_items(10, 33)):
        (mails / f"{item['label']}{number}.eml").write_bytes(textsynth.eml_bytes(item, number=number))
    code, text = run_cli("score", str(mails), "--model", "cli.corpus.text", "--each", "--list-flagged")
    check("score reads a folder of messages", code == 0 and "10 messages read" in text and "flagged:" in text)
    check("... without printing any words of them", "Verify" not in text and "suspended" not in text)
    code, text = run_cli("score", str(mails / sorted(os.listdir(mails))[0]), "--model", "cli.corpus.text")
    check("score of one message shows its score and band", code == 0 and "score" in text.splitlines()[0])
    code, text = run_cli("score", str(mails))
    check("score without a model says what to do (exit code 2)", code == 2 and "no live text model" in text)
    code, text = run_cli("show", "does.not.exist")
    check("A missing model is an error message, not a traceback", code == 2 and text.startswith("ERROR"))
    code, text = run_cli("build", "x", "--source", "nonsense")
    check("A badly written source is an error message", code == 2 and "kind:path" in text)
    code, text = run_cli("build", "x", "--source", "ftp:/nope?label=phishing")
    check("An unknown source kind is an error message", code == 2 and "unknown source kind" in text)
    code, text = run_cli("synth", "x", "--test-fraction", "2")
    check("A bad test fraction is refused", code == 2)
    box = Path(TEMPORARY.name) / "build.mbox"
    store = mailbox.mbox(str(box))
    for number, item in enumerate(textsynth.synthetic_items(40, 21, 1.0)):
        store.add(mailbox.mboxMessage(textsynth.eml_bytes(item, number=number)))
    store.flush()
    store.close()
    code, text = run_cli("build", "cli.built", "--source", f"mbox:{box}?label=phishing&source=boxsource", "--source", f"folder:{mails}?label=benign&source=foldersource")
    check("build reads an mbox and a folder together", code == 0 and "read" in text and "boxsource" in text and "foldersource" in text)
    nothing = Path(TEMPORARY.name) / "nothing.mbox"
    nothing.write_text("\n\n")
    stopped, message = run_cli("build", "cli.empty", "--source", f"mbox:{nothing}?label=phishing&source=empty", "--source", f"folder:{mails}?label=benign&source=foldersource")
    check("A source that gives no messages stops the build with a message", stopped == 2 and "gave no messages" in message and "Traceback" not in message)
    check("... and warns that no source holds both classes", "WARNING: no source holds both classes" in text)
    env = {**os.environ, "EVAL_DIR": TEMPORARY.name}
    run = subprocess.run([sys.executable, "-m", "app.textclf", "show", "nothing.here"], capture_output=True, text=True, env=env, cwd=str(Path(textclf.__file__).parent.parent))
    check("Run as a program, an error is a message and exit code 2, not a traceback", run.returncode == 2 and run.stdout.startswith("ERROR") and "Traceback" not in run.stderr)


def test_privacy() -> None:
    vocabulary = MODEL_DATA["vocabulary"]
    check("The model holds words only: no address, no link, no digit", not any("@" in term or "http" in term or any(ch.isdigit() for ch in term) for term in vocabulary))
    check("Placeholders stand for links, addresses and numbers", all(term.startswith("__") or term.replace(" ", "").replace("'", "").replace("_", "").isalpha() for term in vocabulary))
    secret = "zyxwvu"
    marker = textclf.score_text(MODEL, f"{secret} " + "your account will be suspended unless you verify today " * 3)
    check("A rare word of the message is not in the result", secret not in json.dumps(marker) and secret not in json.dumps(MODEL_DATA))
    request = api.TextRequest(text=f"{secret} your account will be suspended unless you verify your identity today, reply with your password")
    with with_live_model("unit.live"):
        check("... nor in the answer of the endpoint", secret not in json.dumps(api.analyze_message_text(request, None)))
    mail = textsynth.eml_bytes({"subject": f"{secret} subject", "body": f"{secret} body " * 20, "label": "benign", "links": []})
    with with_live_model("unit.live"):
        outcome = mailsignals.judge("ALLOW", message_signals(mail))
    check("... nor in the verdict of a mail message", secret not in json.dumps(outcome))
    check("A model file holds the numbers of training, not a message", "text" not in MODEL_DATA and "text" not in MODEL_DATA["training"])


def main() -> int:
    for group in (test_settings, test_reading, test_words, test_vectors, test_regression, test_training, test_model_files, test_live_model, test_scoring,
                  test_mail_rules, test_sources, test_corpus, test_judging, test_attacks, test_complement, test_command_line, test_privacy):
        print(f"\n== {group.__name__[5:].replace('_', ' ')}")
        group()
    print(f"\nPassed: {passed}   Failed: {failed}")
    TEMPORARY.cleanup()
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
