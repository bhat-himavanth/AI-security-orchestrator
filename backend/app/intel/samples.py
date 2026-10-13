"""Pick real entries from the local store for the live validation script. Prints JSON."""
import json

from app.intel import store
from app.security_modules.utils import load_data

# Digit swaps that the typosquatting normalizer reverses (0->o, 1->l, 3->e, 4->a, 5->s, 7->t)
SWAPS = {"o": "0", "l": "1", "e": "3", "a": "4", "s": "5", "t": "7"}


def sample_bad_url() -> dict | None:
    rows = store._rows("SELECT url, source FROM bad_urls ORDER BY source, url LIMIT 1")
    return {"url": rows[0][0], "source": rows[0][1]} if rows else None


def sample_brand(limit: int = 1000) -> dict | None:
    known = set(load_data("brands.json")) | set(load_data("protected.json"))
    for label, domain, rank in store.brand_labels(limit):
        if label in known or not (label.isascii() and label.isalpha() and len(label) >= 6):
            continue
        for letter in "oeas":
            if letter in label:
                return {"label": label, "domain": domain, "mutated": label.replace(letter, SWAPS[letter], 1)}
    return None


if __name__ == "__main__":
    print(json.dumps({"bad_url": sample_bad_url(), "brand": sample_brand()}))
