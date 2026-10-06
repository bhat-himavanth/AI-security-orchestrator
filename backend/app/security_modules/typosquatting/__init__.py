from difflib import SequenceMatcher

from app.schemas import Evidence, SecurityEvent, Severity
from app.security_modules.base import SecurityModule
from app.security_modules.utils import get_url, load_data, parse_url

# Digits that attackers swap in for letters: micr0soft, paypa1, g00gle
LOOKALIKES = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t"})
MIN_WORD_LENGTH = 4
HIGH_SIMILARITY = 0.9
MEDIUM_SIMILARITY = 0.8


def normalize(text: str) -> str:
    """Undo common look-alike tricks so 'arnazon' and 'paypa1' compare as real brands."""
    return text.lower().translate(LOOKALIKES).replace("rn", "m").replace("vv", "w")


def candidate_words(host: str) -> set[str]:
    """Words in the host that might be imitating a brand (the final TLD label is ignored)."""
    words = set()
    for label in host.split(".")[:-1]:
        words.add(label.replace("-", ""))
        words.update(label.split("-"))
    return {word for word in words if len(word) >= MIN_WORD_LENGTH}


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

        brands = load_data("brands.json")
        domain = parsed.registered_domain

        for brand, official_domains in brands.items():
            if domain in official_domains:
                return [
                    self.make_evidence(
                        event,
                        finding="Trusted brand domain",
                        severity=Severity.INFO,
                        confidence=0.9,
                        data={"target": domain, "brand": brand},
                        explanation=f"{domain} is an official {brand} domain.",
                    )
                ]

        best_brand, best_word, best_score = None, None, 0.0
        for word in candidate_words(parsed.host):
            normalized = normalize(word)
            for brand in brands:
                score = SequenceMatcher(None, normalized, brand).ratio()
                if score > best_score:
                    best_brand, best_word, best_score = brand, word, score

        if best_score < MEDIUM_SIMILARITY:
            return [
                self.make_evidence(
                    event,
                    finding="No brand impersonation detected",
                    severity=Severity.INFO,
                    confidence=0.7,
                    data={
                        "target": domain,
                        "closest_brand": best_brand,
                        "similarity": round(best_score, 2),
                    },
                    explanation="The domain does not resemble any monitored brand.",
                )
            ]

        if best_word == best_brand:
            technique = "brand name in unrelated domain"
        elif normalize(best_word) == best_brand:
            technique = "character substitution"
        else:
            technique = "similar spelling"

        return [
            self.make_evidence(
                event,
                finding="Possible brand impersonation",
                severity=Severity.HIGH if best_score >= HIGH_SIMILARITY else Severity.MEDIUM,
                confidence=round(min(best_score, 0.95), 2),
                data={
                    "target": domain,
                    "matched_word": best_word,
                    "reference": brands[best_brand][0],
                    "similarity": round(best_score, 2),
                    "technique": technique,
                },
                explanation=f"'{best_word}' closely resembles the brand '{best_brand}' ({technique}).",
            )
        ]
