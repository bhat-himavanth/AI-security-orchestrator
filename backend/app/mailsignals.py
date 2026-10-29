"""Evidence about a mail message as a whole, and the rules that may raise the verdict of the message.

The link checks of Phases 1 to 13 look at one link at a time. Some of the best signs of phishing are not in a link but around it:
the text of a link says one domain and leads to another, the receiving server says the sender is not who they claim to be, the
display name says "PayPal" and the address does not, a "PDF" is really an .exe. This module finds those signs. Only the signal
names leave it: no address, display name, file name or link text is returned, stored or logged.
"""
import base64
import binascii
import email
import re
from dataclasses import dataclass, field
from email import policy
from email.utils import parseaddr
from html.parser import HTMLParser

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app import textclf
from app.decision import Action
from app.ingest import IngestRequest, load_config as load_ingest_config, unwrap
from app.security_modules.utils import load_data, parse_url, split_host

AUTH_RESULT = re.compile(r"(?<![\w-])(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)
TEXT_CLAIM = re.compile(r"^(?:https?://)?(?:www\.)?((?:[a-z0-9-]{1,63}\.)+[a-z]{2,24})(?::\d+)?(?:[/?#]\S*)?$", re.IGNORECASE)
WEB_URL = re.compile(r"^\s*(?:https?:)?//", re.IGNORECASE)
RULE_ACTIONS = [action.value for action in Action if action is not Action.BLOCK]


def load_rules() -> dict:
    rules = load_data("mailrules.json")
    validate_rules(rules)
    return rules


def validate_rules(rules: dict) -> None:
    """Fail loudly on a broken rule file instead of judging mail wrongly."""
    names = list(rules["signals"])
    if not names or not all(name.startswith("mail.") for name in names):
        raise ValueError("signals must be named mail.<something>")
    seen = set()
    for rule in rules["rules"]:
        if rule["id"] in seen:
            raise ValueError(f"duplicate rule id '{rule['id']}'")
        seen.add(rule["id"])
        if not rule["all"] or not set(rule["all"]) <= set(names):
            raise ValueError(f"rule '{rule['id']}' needs signals from the catalog")
        if rule["action"] not in RULE_ACTIONS:
            raise ValueError(f"rule '{rule['id']}': action must be one of {RULE_ACTIONS} (a mail rule never gives BLOCK)")
        if rule.get("link_at_least") not in (None, *[action.value for action in Action]):
            raise ValueError(f"rule '{rule['id']}': link_at_least is not an action")
    auth = rules["authentication"]
    if not set(auth["mechanisms"]) <= {"spf", "dkim", "dmarc"} or not auth["fail_results"]:
        raise ValueError("authentication needs mechanisms from spf, dkim, dmarc and a list of failing results")
    if not all(item == item.lower() for item in auth["fail_results"] + auth["trusted_authserv_ids"]):
        raise ValueError("authentication values must be lower case")
    for group in ("executable", "html", "document"):
        if not all(item == item.lower() and not item.startswith(".") for item in rules["attachments"][group]):
            raise ValueError(f"attachments.{group} must be lower case extensions without a dot")
    if rules["attachments"]["executable"] and set(rules["attachments"]["executable"]) & set(rules["attachments"]["document"]):
        raise ValueError("an extension cannot be both active and a plain document")
    if not all(isinstance(value, int) and value > 0 for value in rules["limits"].values()):
        raise ValueError("limits must be positive whole numbers")


@dataclass
class Facts:
    """What was found. Names of signals and counts only."""
    signals: set = field(default_factory=set)
    counts: dict = field(default_factory=lambda: {"anchors_checked": 0, "link_text_mismatches": 0, "attachments_checked": 0})
    text: dict | None = None  # what the text model said (its score and band), or why it said nothing
    sandbox: dict | None = None  # how many links were opened in the sandbox and what came of it (counts only); None while the layer is off


# ---------- the text of links ----------

class _Anchors(HTMLParser):
    """Each link with the text a reader sees on it."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.pairs: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._text = dict(attrs).get("href"), []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.pairs.append((self._href, " ".join("".join(self._text).split())))
            self._href = None


def shown_domain(text: str, limit: int) -> str | None:
    """The domain a link's text claims, when the whole text is a web address or a domain."""
    cleaned = text.strip().rstrip(".,;:!?")
    if not cleaned or len(cleaned) > limit:
        return None
    found = TEXT_CLAIM.match(cleaned)
    return found.group(1).lower() if found else None


def registered(host: str) -> str:
    return split_host(host.lower().rstrip("."))[0]


def link_text_signals(htmls: list[str], rules: dict, ingest_config: dict, brands: dict, facts: Facts) -> None:
    limit = rules["limits"]["max_anchor_text"]
    for html_text in htmls:
        parser = _Anchors()
        try:
            parser.feed(html_text)
            parser.close()
        except Exception:
            continue  # broken markup must not stop the message
        for href, text in parser.pairs:
            claim = shown_domain(text, limit)
            if claim is None or not WEB_URL.match(href):
                continue  # a text that is no domain, or a target that is no web address
            target, _ = unwrap(href.strip(), ingest_config)
            parsed = parse_url(target)
            if parsed is None:
                continue
            facts.counts["anchors_checked"] += 1
            shown, real = registered(claim), parsed.registered_domain.lower()
            if shown == real:
                continue
            facts.counts["link_text_mismatches"] += 1
            facts.signals.add("mail.link_text_mismatch")
            if any(shown in domains and real not in domains for domains in brands.values()):
                facts.signals.add("mail.link_text_brand_mismatch")


# ---------- the sender and the servers' verdict on the sender ----------

def auth_signals(message, rules: dict, facts: Facts) -> None:
    """Only the topmost Authentication-Results header is read: the receiving server puts its own on top, and anything a sender
    adds lower down is theirs. With trusted_authserv_ids set, a header from any other server is ignored."""
    values = message.get_all("Authentication-Results") or []
    if not values:
        return
    header = str(values[0])
    trusted = rules["authentication"]["trusted_authserv_ids"]
    if trusted and header.split(";", 1)[0].strip().lower() not in trusted:
        return
    for mechanism, result in AUTH_RESULT.findall(header):
        if mechanism.lower() in rules["authentication"]["mechanisms"] and result.lower() in rules["authentication"]["fail_results"]:
            facts.signals.add("mail.auth_fail")
            return


def _domain_of(address: str) -> str | None:
    if "@" not in address:
        return None
    host = address.rsplit("@", 1)[1].strip().strip(">").lower()
    return registered(host) if re.fullmatch(r"[a-z0-9.-]+\.[a-z0-9-]{2,}", host) else None


def sender_signals(message, brands: dict, facts: Facts) -> None:
    try:
        name, sender = parseaddr(str(message.get("From") or ""))
        reply = parseaddr(str(message.get("Reply-To") or ""))[1]
    except Exception:
        return
    sender_domain, reply_domain = _domain_of(sender), _domain_of(reply)
    if sender_domain and reply_domain and sender_domain != reply_domain:
        facts.signals.add("mail.reply_to_differs")
    words = re.sub(r"[^a-z0-9]+", " ", name.lower())
    for brand, domains in brands.items():
        if sender_domain and sender_domain not in domains and re.search(rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])", words):
            facts.signals.add("mail.display_name_brand")
            return


# ---------- attachments ----------

def attachment_signals(message, rules: dict, facts: Facts) -> None:
    groups = rules["attachments"]
    for number, part in enumerate(message.walk()):
        if number >= rules["limits"]["max_attachments_checked"]:
            break
        try:
            name = part.get_filename()
            attached = part.get_content_disposition() == "attachment"
        except Exception:
            continue
        if not name and not attached:
            continue
        facts.counts["attachments_checked"] += 1
        pieces = (name or "").strip().lower().rsplit(".", 2)[::-1]  # last extension first
        last = pieces[0] if len(pieces) > 1 else ""
        before = pieces[1] if len(pieces) > 2 else ""
        if last in groups["executable"]:
            facts.signals.add("mail.attachment_executable")
        if last in groups["html"]:
            facts.signals.add("mail.attachment_html")
        if before in groups["document"] and (last in groups["executable"] or last in groups["html"]):
            facts.signals.add("mail.attachment_double_extension")


# ---------- the wording ----------

def text_signals(score: dict, facts: Facts) -> None:
    """The bands of the text model as signals. A strong band is a like band as well, so a rule for 'like' also fires on 'strong'."""
    facts.text = {key: score.get(key) for key in ("scored", "reason", "score", "band", "model")}
    if score.get("band") in ("like", "strong"):
        facts.signals.add("mail.text_phishing_like")
    if score.get("band") == "strong":
        facts.signals.add("mail.text_phishing_strong")


def text_facts(extract, facts: Facts) -> None:
    """Score the words of the message when a model is installed. Without a model, or when the words cannot be read, the other evidence still decides."""
    model, problem = textclf.live_model()
    if model is None:
        facts.text = {"scored": False, "reason": problem, "score": None, "band": None, "model": None}
        return
    try:
        text_signals(textclf.score_extracted(extract(), model), facts)
    except Exception:
        facts.text = {"scored": False, "reason": "unreadable", "score": None, "band": None, "model": model.name}


# ---------- putting it together ----------

def _brands() -> dict:
    return {brand: [domain.lower() for domain in domains] for brand, domains in load_data("brands.json").items()}


def facts_from_message(raw: bytes, rules: dict | None = None) -> Facts:
    rules, facts = rules or load_rules(), Facts()
    message = email.message_from_bytes(raw, policy=policy.default)
    brands, ingest_config = _brands(), load_ingest_config()
    htmls = []
    for part in message.walk():
        try:
            if part.get_content_type() == "text/html" and part.get_content_disposition() != "attachment":
                htmls.append(part.get_content())
        except Exception:
            continue
    link_text_signals(htmls, rules, ingest_config, brands, facts)
    auth_signals(message, rules, facts)
    sender_signals(message, brands, facts)
    attachment_signals(message, rules, facts)
    text_facts(lambda: textclf.text_of_message(message), facts)
    return facts


def facts_from_request(request: IngestRequest, rules: dict | None = None) -> Facts:
    """The request was already read once by the ingestion code, so a bad message has been refused before this runs."""
    rules = rules or load_rules()
    if request.raw is not None:
        return facts_from_message(request.raw.encode("utf-8", "surrogateescape"), rules)
    if request.raw_base64 is not None:
        try:
            return facts_from_message(base64.b64decode(request.raw_base64, validate=True), rules)
        except binascii.Error:
            return Facts()
    facts = Facts()  # a tool that split the message gives no headers and no attachments: only the links' text can be checked
    link_text_signals([request.html] if request.html else [], rules, load_ingest_config(), _brands(), facts)
    text_facts(lambda: textclf.parts_text(request.text, request.html), facts)
    return facts


def judge(link_verdict: str, facts: Facts, rules: dict | None = None) -> dict:
    """The verdict of the message: the strongest of the verdict of the links and of every rule that applies. Never lower."""
    rules = rules or load_rules()
    order = load_ingest_config()["verdict_order"]
    verdict, source, matched = link_verdict, "links", []
    for rule in rules["rules"]:
        if not set(rule["all"]) <= facts.signals:
            continue
        if rule.get("link_at_least") and order.index(link_verdict) < order.index(rule["link_at_least"]):
            continue
        matched.append(rule["id"])
        if order.index(rule["action"]) > order.index(verdict):
            verdict, source = rule["action"], "mail"
    return {"verdict": verdict, "verdict_source": source, "link_verdict": link_verdict,
            "mail": {"signals": sorted(facts.signals), "rules": matched, "counts": facts.counts, **({"text": facts.text} if facts.text is not None else {}),
                     **({"sandbox": facts.sandbox} if facts.sandbox is not None else {})}}


class TextRequest(BaseModel):
    """A subject and the text and/or HTML of a message, to be scored by the text model. Nothing of it is kept."""
    model_config = ConfigDict(extra="forbid")
    subject: str = Field(default="", max_length=2000)
    text: str | None = Field(default=None, max_length=2_000_000)
    html: str | None = Field(default=None, max_length=2_000_000)

    @model_validator(mode="after")
    def something_to_read(self):
        if not ((self.text or "").strip() or (self.html or "").strip()):
            raise ValueError("give text or html")
        return self


def analyze_text(request: TextRequest, model_name: str | None = None) -> dict:
    """Advisory: what the text model says about a message, and the verdict the mail rules would give from the words alone."""
    extracted = textclf.compose(request.subject, [request.text] if request.text else [], [request.html] if request.html else [])
    model = textclf.load_model(model_name) if model_name else None
    score = textclf.score_extracted(extracted, model)
    facts = Facts()
    text_signals(score, facts)
    outcome = judge(load_ingest_config()["verdict_order"][0], facts)
    return {"text": {key: score[key] for key in ("scored", "reason", "score", "band", "tokens", "model", "truncated")},
            "signals": sorted(facts.signals), "rules": outcome["mail"]["rules"], "verdict_from_words": outcome["verdict"],
            "note": "Advisory only: this endpoint decides nothing and stores nothing. The text is not returned."}


class MailboxOutcome(BaseModel):
    """What the poller did to a message, reported afterwards so that the audit log shows it."""
    message_ref: str = Field(pattern=r"^[0-9a-f]{16}$")
    verdict: str = Field(pattern=r"^(ALLOW|ALERT|REVIEW|QUARANTINE|BLOCK)$")
    action: str = Field(pattern=r"^(flag|move)$")
    done: bool
