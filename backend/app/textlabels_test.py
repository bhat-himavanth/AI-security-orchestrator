"""Offline tests for the two additions of Phase 19b to the text classifier: Gmail label filters on an mbox source, and terms left out of the vocabulary.

    docker compose exec api python -m app.textlabels_test

The mail is invented (app/textsynth.py); the labels are written into an mbox the way Google Takeout writes them (header X-Gmail-Labels).
"""
import copy
import io
import json
import mailbox
import os
import sys
import tempfile
from collections import Counter
from contextlib import redirect_stdout
from email import message_from_bytes
from pathlib import Path

from app import textclf, textdata, textsynth

passed = failed = 0
TEMPORARY = tempfile.TemporaryDirectory()
os.environ["EVAL_DIR"] = TEMPORARY.name
CONFIG = textclf.settings()


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def refused(function, *args) -> bool:
    try:
        function(*args)
    except ValueError:
        return True
    except Exception:  # noqa: BLE001 - a different failure is a different bug
        return False
    return False


def run_cli(*args: str) -> tuple[int, str]:
    output = io.StringIO()
    with redirect_stdout(output):
        code = textclf.main(list(args))
    return code, output.getvalue()


def write_mbox(name: str, items: list[tuple[dict, str | None]]) -> str:
    """An mbox file; each item is (message, labels as Gmail writes them, or None for a message with no label header)."""
    path = Path(TEMPORARY.name) / name
    path.unlink(missing_ok=True)  # an mbox is appended to, so start from nothing
    box = mailbox.mbox(str(path))
    for number, (item, labels) in enumerate(items):
        headers = {"X-Gmail-Labels": labels} if labels else None
        box.add(message_from_bytes(textsynth.eml_bytes(item, number=number, headers=headers)))
    box.flush()
    box.close()
    return str(path)


def benign(count: int, seed: int) -> list[dict]:
    return [item for item in textsynth.synthetic_items(count * 3, seed, phishing_share=0.0)][:count]


def phishing(count: int, seed: int) -> list[dict]:
    return [item for item in textsynth.synthetic_items(count * 3, seed, phishing_share=1.0)][:count]


COUNT = 360
LABELS = ["Inbox", 'Inbox,"Category Promotions"', "Spam", "Trash,Inbox", "Sent", None]


def labelled_mbox() -> tuple[str, Counter]:
    items = benign(COUNT, 5)
    plan = [(item, LABELS[number % len(LABELS)]) for number, item in enumerate(items)]
    return write_mbox("takeout.mbox", plan), Counter(label for _, label in plan)


def test_labels() -> None:
    raw = textsynth.eml_bytes(benign(1, 1)[0], headers={"X-Gmail-Labels": 'Inbox,"Category Promotions",Unread'})
    check("The labels of a message are read, lower case, quotes removed", textdata.gmail_labels(raw) == {"inbox", "category promotions", "unread"})
    check("A message without the header has no labels", textdata.gmail_labels(textsynth.eml_bytes(benign(1, 1)[0])) == set())
    check("Bytes that are not a message have no labels and raise nothing", textdata.gmail_labels(b"\xff\xfe not mail \x00") == set())
    folded = textsynth.eml_bytes(benign(1, 1)[0], headers={"X-Gmail-Labels": "Inbox," + "Label" * 30 + ",Starred"})
    check("A long header that Python folds over two lines is still read", {"inbox", "starred"} <= textdata.gmail_labels(folded))

    path, counts = labelled_mbox()
    output = io.StringIO()
    with redirect_stdout(output):
        textdata.print_labels(path)
    text = output.getvalue()
    check("The label counter says how many messages there are", text.startswith(f"{COUNT} messages"))
    check("... counts each label, with the unlabelled ones apart", "inbox" in text and "category promotions" in text and "spam" in text and "(no X-Gmail-Labels header)" in text)
    inbox = sum(1 for label in counts.elements() if label and "Inbox" in label)
    check("... and the count of Inbox is right", any(line.split()[-1] == "inbox" and int(line.split()[0]) == inbox for line in text.splitlines()[1:]))
    sampled = io.StringIO()
    with redirect_stdout(sampled):
        textdata.print_labels(path, 10)
    check("A sample limit is said", sampled.getvalue().startswith("10 messages (a sample of 10)"))


def test_filter() -> None:
    path, counts = labelled_mbox()
    config = CONFIG

    def read(**options):
        rows, skipped = textdata.read_messages(path, {"label": "benign", **options}, config, mbox=True)
        return len(rows), skipped

    total, _ = read()
    check("With no filter every readable message is read", total >= COUNT - 12)
    both, skipped = read(include="Inbox", exclude="Spam,Trash")
    wanted = sum(1 for label in counts.elements() if label and "Inbox" in label and "Trash" not in label)
    check("include=Inbox&exclude=Spam,Trash keeps the Inbox messages that are not in the Trash", 0 < both <= wanted and wanted - both <= 20)
    check("... and counts the others as 'label filter'", skipped.get("label filter") == COUNT - wanted)
    only_in, _ = read(include="inbox")
    check("Label names are not case sensitive", only_in >= both)
    only_out, skipped_out = read(exclude="Spam")
    check("exclude alone drops only those messages", skipped_out.get("label filter") == counts["Spam"])
    unlabelled, skipped_in = read(include="Inbox")
    check("A message with no label header does not pass an include filter", skipped_in.get("label filter", 0) >= counts[None])
    kind, found, options = textdata.parse_spec("mbox:x.mbox?label=benign&include=Inbox,Sent&exclude=Spam,Trash&source=me")
    check("A source spec carries the two options", kind == "mbox" and options["include"] == "Inbox,Sent" and options["exclude"] == "Spam,Trash")
    rows, _ = textdata.read_messages(path, {"label": "benign", "include": "Category Promotions"}, config, mbox=True)
    check("A label with a space in it works", len(rows) > 0)


def test_terms() -> None:
    documents = [["monkey", "org", "account", "verify", "now"], ["monkey", "account", "verify", "later"], ["org", "account", "verify", "monkey", "org"]] * 3
    features = {**CONFIG["features"], "min_df": 1, "max_df_share": 1.0}
    plain, _ = textclf.build_vocabulary(documents, features)
    check("Without drop_terms the words are in the vocabulary", "monkey" in plain and "monkey org" in plain and "org" in plain)
    dropped, inverse = textclf.build_vocabulary(documents, {**features, "drop_terms": ["monkey", "org"]})
    check("Dropped words are not in the vocabulary", "monkey" not in dropped and "org" not in dropped)
    check("... nor any pair that holds one", not any(term in ("monkey org", "org monkey", "monkey account") or "monkey" in term.split() or "org" in term.split() for term in dropped))
    check("... but the other words and pairs stay", "account" in dropped and "account verify" in dropped and len(inverse) == len(dropped))
    check("An empty list changes nothing", textclf.build_vocabulary(documents, {**features, "drop_terms": []})[0] == plain)

    def settings(value):
        config = copy.deepcopy(CONFIG)
        config["features"]["drop_terms"] = value
        return config

    textclf.validate_settings(settings(["monkey", "org"]))
    check("A list of lower-case words is accepted", True)
    check("A word in capitals is refused", refused(textclf.validate_settings, settings(["Monkey"])))
    check("Two words in one entry are refused", refused(textclf.validate_settings, settings(["monkey org"])))
    check("A text instead of a list is refused", refused(textclf.validate_settings, settings("monkey")))
    check("A number in the list is refused", refused(textclf.validate_settings, settings([5])))
    check("Too long a list is refused", refused(textclf.validate_settings, settings([f"w{n}" for n in range(501)])))


def test_training_and_cli() -> None:
    path, _ = labelled_mbox()
    bad = write_mbox("bad.mbox", [(item, None) for item in phishing(80, 9)])
    code, text = run_cli("build", "lab.corpus", "--source", f"mbox:{path}?label=benign&source=me&include=Inbox&exclude=Spam,Trash", "--source", f"mbox:{bad}?label=phishing&source=feed")
    check("A corpus is built from a filtered Takeout file and a phishing file", code == 0 and "label filter" in text)
    code, text = run_cli("train", "lab.corpus", "--name", "lab.plain")
    base = textclf.load_model("lab.plain").data
    check("A model trains on it", code == 0 and base["training"]["drop_terms"] == [])
    single = next(term for term in base["vocabulary"] if " " not in term)
    code, text = run_cli("train", "lab.corpus", "--name", "lab.dropped", "--drop-terms", f" {single.upper()} ,, other ")
    model = textclf.load_model("lab.dropped").data
    check("--drop-terms trains a model, ignoring case, spaces and empty entries", code == 0 and model["training"]["drop_terms"] == sorted({single, "other"}))
    check("The dropped word is not in its vocabulary, nor in a pair", all(single not in term.split() for term in model["vocabulary"]))
    check("It is in the vocabulary of the model trained without", single in base["vocabulary"])
    check("The terms in the file are the only difference of kind: the model still separates", model["training"]["out_of_fold_auc"] > 0.9)
    scored = textclf.score_text(textclf.load_model("lab.dropped"), f"{single} " * 20 + "please verify your account now and confirm the payment today")
    check("A message full of the dropped word is still scored", scored.get("scored") is True or "score" in scored)
    code, text = run_cli("train", "lab.corpus", "--drop-terms", "Monkey Org")
    check("A bad entry stops the training with exit code 2 and a message", code == 2 and text.startswith("ERROR"))
    code, text = run_cli("labels", path)
    check("The labels command prints the counts", code == 0 and text.startswith(f"{COUNT} messages") and "inbox" in text)
    code, text = run_cli("labels", str(Path(TEMPORARY.name) / "missing.mbox"))
    check("... and a missing file is an error with exit code 2", code == 2 and text.startswith("ERROR"))
    check("No message text reaches the label counter's output", "Subject" not in run_cli("labels", path)[1])


def main() -> int:
    for group in (test_labels, test_filter, test_terms, test_training_and_cli):
        print(f"\n== {group.__name__[5:].replace('_', ' ')}")
        group()
    print(f"\nPassed: {passed}   Failed: {failed}")
    TEMPORARY.cleanup()
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
