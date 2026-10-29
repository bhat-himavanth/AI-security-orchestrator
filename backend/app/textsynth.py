"""Invented mail messages, for trying the text classifier without downloading anything.

These are made from phrase lists and random choices, so they are far easier than real mail. They prove that the code works (reading,
training, scoring, tests). They say nothing about how well the model works on real mail: for that use real corpora (see the guide).

    python -m app.textclf synth CORPUS [--n 600] [--seed 1]
"""
import random
from email.message import EmailMessage

BRANDS = ["PayPal", "Microsoft", "Apple", "Amazon", "DHL", "Netflix", "Chase", "Dropbox"]
FIRST_NAMES = ["Alex", "Priya", "Jordan", "Sam", "Maria", "Chen", "Ravi", "Taylor", "Noor", "Lena"]
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
SITES = ["northwind", "contososhop", "bluefield", "greenleaf", "riverbank", "opencal", "docuhub", "mapsy"]

NEUTRAL = [
    "Please let me know if you have any questions.", "Thank you for your time.", "See the details below.", "Have a good day.",
    "Let me know what you think.", "I will follow up later this week.", "Best regards", "Thanks again.",
]

PHISH_SUBJECTS = [
    "Urgent: verify your {brand} account", "Your {brand} password expires today", "Unusual sign-in attempt on your account",
    "Action required: confirm your payment details", "Final notice: your mailbox is almost full", "You have 1 undelivered parcel",
    "Security alert: your account will be suspended", "Invoice {number} is overdue", "Re: payment confirmation", "You have received a secure document",
]
PHISH_OPENERS = ["Dear customer,", "Dear {brand} user,", "Dear account holder,", "Hello,", "Attention:", "Dear valued member,"]
PHISH_LURES = [
    "We detected unusual activity on your {brand} account and have temporarily limited access.",
    "Your {brand} password will expire in 24 hours.",
    "A payment of {amount} is waiting for your confirmation.",
    "Your account will be suspended unless you verify your identity today.",
    "We were unable to deliver your parcel because the address is incomplete.",
    "Your mailbox storage is full and incoming messages are being held.",
    "You have been selected to receive a reward of {amount}.",
    "Someone tried to sign in to your account from a new device.",
    "Your invoice {number} is overdue and a late fee will be added.",
]
PHISH_ASKS = [
    "Click the link below to verify your account and avoid suspension.", "Confirm your password and billing details using the secure form.",
    "Sign in now to restore full access.", "Open the attached document and enter your email password to view it.",
    "Update your payment information immediately using the link below.", "Verify your identity within 24 hours to keep your account active.",
]
PHISH_THREATS = [
    "Failure to respond will result in permanent closure of your account.", "This is your final warning.",
    "Your account will be deleted if you do not act today.", "Act now to avoid losing access.",
]
PHISH_CLOSERS = ["Thank you,\n{brand} Security Team", "Customer Support", "Regards,\nAccount Services", "{brand} Support Team"]
BEC_LINES = [
    "Are you at your desk? I need you to handle something confidential for me.",
    "I need you to purchase gift cards for a client today and send me the codes. I will reimburse you.",
    "Please process the wire transfer to the new account details below before noon. It is urgent.",
    "I changed banks. Please update my direct deposit details before the next pay date.",
    "I am in a meeting and cannot talk. Reply as soon as you see this.",
    "Please keep this between us until the deal is announced.",
]

WORK = [
    "Hi {name}, the meeting is moved to {day} at {time}. Agenda: budget review and the hiring plan.",
    "Attached are the notes from yesterday's planning session. Please add your comments by Friday.",
    "The quarterly report is ready for review. Let me know if the numbers look right.",
    "Can you send me the latest version of the slides before the call?",
    "Reminder: the team lunch is on {day}. Please tell me if you have any dietary needs.",
    "The deadline for the design review is next {day}. I added the open questions to the shared document.",
]
NEWSLETTER = [
    "This week in our newsletter: three tips for better project planning, a customer story and upcoming events.",
    "To stop receiving these emails, use the unsubscribe link at the bottom of this message.",
    "You are receiving this because you subscribed to updates from us.",
    "Read the full article on our website and tell us what you think.",
]
ORDER = [
    "Thank you for your order {number}. It will ship within two business days.", "Your receipt is attached. Total: {amount}.",
    "Your package has been shipped. Track it with the number {number}.", "We hope you enjoy your purchase. Returns are free for 30 days.",
]
NOTICE = [  # genuine messages that use the same words a lure does
    "We received a request to reset your password. If you made this request, use the link below. If not, you can safely ignore this email.",
    "Your monthly statement is now available. Sign in to your account to view it.",
    "A new device signed in to your account. If this was you, no action is needed.",
    "Your payment of {amount} was received. Thank you.",
    "Your subscription renews on {day}. You can change your payment method in your account settings.",
]
LIST = [
    "I tried the patch on the latest build and the tests pass on my machine.", "Has anyone seen this error when compiling with the new compiler version?",
    "Thanks for the quick fix, I merged it.", "The benchmark shows a small regression in the parser. I will look into it.",
]
PERSONAL = [
    "Are we still on for dinner on {day}? I booked a table for {time}.", "Happy birthday! I hope you have a great day.",
    "Sending you the photos from the trip. The beach was lovely.", "Thanks for helping me move last weekend. I owe you a coffee.",
]


def fill(rng: random.Random, template: str, brand: str) -> str:
    return template.format(brand=brand, name=rng.choice(FIRST_NAMES), day=rng.choice(DAYS), time=f"{rng.randint(8, 17)}:00",
                           number=rng.randint(10000, 99999), amount=f"${rng.randint(20, 900)}.{rng.randint(10, 99)}")


def phishing_item(rng: random.Random, hardness: float, blur: float) -> dict:
    brand = rng.choice(BRANDS)
    kind = rng.choices(["link", "attachment", "bec", "short"], [0.5, 0.1, 0.25, 0.15])[0]
    links = []
    if kind == "bec":
        subject = rng.choice(["Quick question", "Are you available?", "Request", "Urgent task", "Confidential"])
        lines = rng.sample(BEC_LINES, 2)
    else:
        subject = fill(rng, rng.choice(PHISH_SUBJECTS), brand)
        lines = [fill(rng, rng.choice(PHISH_OPENERS), brand), fill(rng, rng.choice(PHISH_LURES), brand)]
        if kind != "short":
            lines.append(rng.choice(PHISH_ASKS if kind == "link" else PHISH_ASKS[3:4]))
            lines.append(rng.choice(PHISH_THREATS))
        if kind == "link":
            link = f"http://{brand.lower()}-secure-login.{rng.choice(['xyz', 'top', 'info', 'com'])}/verify?id={rng.randint(1000, 99999)}"
            lines.insert(-1, link)
            links.append(link)
    if rng.random() < hardness:  # a lure hidden in ordinary business wording
        lines = [fill(rng, rng.choice(WORK), brand), lines[1] if len(lines) > 1 else lines[0]]
    if rng.random() < blur:  # nothing in the words gives it away
        subject = rng.choice(["Meeting notes", "Hello", "Quick question", "Re: files"])
        lines = [fill(rng, rng.choice(WORK), brand), fill(rng, rng.choice(WORK), brand)] + links
    lines.extend(rng.sample(NEUTRAL, rng.randint(0, 2)))
    if kind != "bec":
        lines.append(fill(rng, rng.choice(PHISH_CLOSERS), brand))
    return {"label": "phishing", "kind": kind, "subject": subject, "body": "\n\n".join(lines), "links": links}


def benign_item(rng: random.Random, hardness: float, blur: float) -> dict:
    brand = rng.choice(BRANDS)
    kind = rng.choices(["work", "newsletter", "order", "notice", "list", "personal"], [0.3, 0.15, 0.15, 0.15, 0.15, 0.1])[0]
    pool = {"work": WORK, "newsletter": NEWSLETTER, "order": ORDER, "notice": NOTICE, "list": LIST, "personal": PERSONAL}[kind]
    lines = [fill(rng, line, brand) for line in rng.sample(pool, rng.randint(1, min(3, len(pool))))]
    links = []
    if kind in ("newsletter", "order", "notice") and rng.random() < 0.8:
        link = f"https://www.{rng.choice(SITES)}.com/{rng.choice(['account', 'orders', 'news', 'help'])}/{rng.randint(100, 9999)}"
        lines.append(link)
        links.append(link)
    if rng.random() < blur / 2:  # a real message that quotes a scam, as a security reminder does
        lines.append('Beware of messages like: "' + fill(rng, rng.choice(PHISH_LURES), brand) + '" Do not click such links.')
    if rng.random() < hardness:  # a real message that sounds urgent
        lines.insert(0, rng.choice(["Urgent: please review before Friday.", "Important: action needed on the open ticket.", "Final reminder about the budget deadline."]))
    lines.extend(rng.sample(NEUTRAL, rng.randint(0, 2)))
    subject = {"work": "Meeting notes", "newsletter": "Our newsletter", "order": f"Order {rng.randint(10000, 99999)}", "notice": "Account update",
               "list": "Re: build failure", "personal": "Hello"}[kind]
    return {"label": "benign", "kind": kind, "subject": subject, "body": "\n\n".join(lines), "links": links}


def synthetic_items(count: int, seed: int, phishing_share: float = 0.5, hardness: float = 0.15, blur: float = 0.08) -> list[dict]:
    rng = random.Random(seed)
    return [phishing_item(rng, hardness, blur) if rng.random() < phishing_share else benign_item(rng, hardness, blur) for _ in range(count)]


def as_text(item: dict) -> str:
    return f"{item['subject']}\n\n{item['body']}"


def eml_bytes(item: dict, html: bool = False, number: int = 1, headers: dict | None = None) -> bytes:
    """The message as a file, for tests and for the sample messages."""
    message = EmailMessage()
    message["From"] = "Sender <sender@example.org>"
    message["To"] = "reader@example.net"
    message["Subject"] = item["subject"]
    message["Message-ID"] = f"<synth-{number}@example.org>"
    for name, value in (headers or {}).items():
        message[name] = value
    message.set_content(item["body"])
    if html:
        paragraphs = "".join(f"<p>{part}</p>" for part in item["body"].split("\n\n"))
        message.add_alternative(f"<html><body>{paragraphs}</body></html>", subtype="html")
    return message.as_bytes()
