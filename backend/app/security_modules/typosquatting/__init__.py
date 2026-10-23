from difflib import SequenceMatcher

from app.intel import store
from app.schemas import Evidence, SecurityEvent, Severity
from app.security_modules.base import SecurityModule
from app.security_modules.utils import get_url, load_data, parse_url, skeleton

# Digits that attackers swap in for letters: micr0soft, paypa1, g00gle
LOOKALIKES = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})
SOURCE_PRIORITY = {"protected": 2, "curated": 1, "tranco": 0}


def normalize(text: str) -> str:
    """Undo common look-alike tricks so 'arnazon' and 'paypa1' compare as real brands."""
    return text.lower().translate(LOOKALIKES).replace("rn", "m").replace("vv", "w")


def candidate_words(host: str, min_length: int) -> set[str]:
    """Words in the host that might be imitating a brand (the final TLD label is ignored)."""
    words = set()
    for label in host.split(".")[:-1]:
        words.add(label.replace("-", ""))
        words.update(label.split("-"))
    return {word for word in words if len(word) >= min_length}


def build_brand_table(rules: dict) -> dict[str, dict]:
    """Map brand label -> details. Protected and curated brands win over popularity-derived ones."""
    table: dict[str, dict] = {}
    for source, filename in (("protected", "protected.json"), ("curated", "brands.json")):
        for label, domains in load_data(filename).items():
            table.setdefault(
                label,
                {"domains": set(domains), "reference": domains[0], "source": source, "rank": None},
            )

    for label, domain, rank in store.brand_labels(rules["brand_top_n"]):
        if label in table:
            table[label]["domains"].add(domain)
        elif label.isascii() and label.isalpha() and len(label) >= rules["min_brand_length"]:
            table[label] = {"domains": {domain}, "reference": domain, "source": "tranco", "rank": rank}
    return table


class TyposquattingDetector(SecurityModule):
    name = "typosquatting"
    description = "Detects domains that imitate trusted brands."
    cost = "cheap"

    def analyze(self, event: SecurityEvent) -> list[Evidence]:
        url = get_url(event)
        if url is None:
            return [self.no_target(event)]

        parsed = parse_url(url)
        if parsed is None:
            return [self.no_target(event, "The URL could not be parsed into a valid host.")]

        if parsed.is_ip:
            return [
                self.make_evidence(
                    event,
                    finding="No domain to analyze",
                    severity=Severity.INFO,
                    confidence=0.0,
                    data={"host": parsed.host},
                    explanation="The host is an IP address, so there is no domain name to compare.",
                )
            ]

        rules = load_data("heuristics.json")["typosquatting"]
        brands = build_brand_table(rules)
        domain = parsed.registered_domain

        for label, entry in brands.items():
            if domain in entry["domains"]:
                return [
                    self.make_evidence(
                        event,
                        finding="Trusted brand domain",
                        severity=Severity.INFO,
                        confidence=0.9,
                        data={"target": domain, "brand": label, "brand_source": entry["source"]},
                        explanation=f"{domain} is an official {label} domain.",
                    )
                ]

        rank = store.popular_rank(domain)
        if rank is not None:
            return [
                self.make_evidence(
                    event,
                    finding="Popular domain",
                    severity=Severity.INFO,
                    confidence=0.7,
                    data={"target": domain, "rank": rank},
                    explanation=f"{domain} is ranked #{rank} in the popularity list, so it is not treated as an imitation.",
                )
            ]

        best = None
        matcher = SequenceMatcher(autojunk=False)
        compared_host = skeleton(parsed.unicode_host) if parsed.unicode_host != parsed.host else parsed.host
        for word in candidate_words(compared_host, rules["min_word_length"]):
            normalized = normalize(word)
            matcher.set_seq2(normalized)
            for label, entry in brands.items():
                if word == label:
                    score, technique = 1.0, "brand name in unrelated domain"
                elif normalized == label:
                    score, technique = 1.0, "character substitution"
                elif len(label) < rules["min_fuzzy_brand_length"]:
                    continue
                else:
                    matcher.set_seq1(label)
                    if (
                        matcher.real_quick_ratio() < rules["medium_similarity"]
                        or matcher.quick_ratio() < rules["medium_similarity"]
                    ):
                        continue
                    score = matcher.ratio()
                    if score < rules["medium_similarity"]:
                        continue
                    technique = "similar spelling"

                strength = (score, SOURCE_PRIORITY[entry["source"]])
                if best is None or strength > best[0]:
                    best = (strength, label, word, technique)

        if best is None:
            return [
                self.make_evidence(
                    event,
                    finding="No brand impersonation detected",
                    severity=Severity.INFO,
                    confidence=0.7,
                    data={"target": domain, "brands_checked": len(brands)},
                    explanation="The domain does not resemble any monitored brand.",
                )
            ]

        (score, _), label, word, technique = best
        entry = brands[label]

        # A plain brand word in a domain is weak proof when the brand only came from popularity data
        # ('weather' in 'weather-station.org'), so it is capped at MEDIUM unless the brand is curated or protected.
        weak = technique == "brand name in unrelated domain" and entry["source"] == "tranco"
        severity = Severity.HIGH if score >= rules["high_similarity"] and not weak else Severity.MEDIUM

        return [
            self.make_evidence(
                event,
                finding="Possible brand impersonation",
                severity=severity,
                confidence=round(min(score, 0.95), 2),
                data={
                    "target": domain,
                    "matched_word": word,
                    "reference": entry["reference"],
                    "similarity": round(score, 2),
                    "technique": technique,
                    "brand_source": entry["source"],
                    "brand_rank": entry["rank"],
                },
                explanation=f"'{word}' closely resembles the brand '{label}' ({technique}).",
            )
        ]
