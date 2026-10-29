"""Phase 19 sandbox (Layer 4). Safe to run twice.

  main.py                 POST /sandbox/detonate (advisory, needs the audit token), GET /sandbox/status; the grey-zone links of a mail are
                          opened in the sandbox when it is on; version 0.19.0
  mailsignals.py          the facts can carry what the sandbox saw (Facts.sandbox) and the verdict answer shows it
  data/mailrules.json     four sandbox signals and four rules
  data/attack.json        the new findings mapped to ATT&CK
  attack_test.py          the coverage line (28 mapped, 7 without a technique, of 35)
  validate_phase17.sh     the same coverage line
  docker-compose.override.yml   the sandbox container, its own network, and the two settings of the API
  .gitignore              .env (where SANDBOX_ENABLED=true can be kept without being committed)
"""
import json
from pathlib import Path


def patch(path: str, pairs: list[tuple[str, str]], skip_if_present: str) -> None:
    file = Path(path)
    text = file.read_text()
    if skip_if_present in text:
        print(f"already patched: {path}")
        return
    for old, new in pairs:
        assert old in text, f"{path}: text not found: {old[:70]!r}"
        text = text.replace(old, new, 1)
    if path.endswith(".json"):
        json.loads(text)  # a patched data file must still be valid
    file.write_text(text)
    print(f"patched: {path}")


patch("backend/app/main.py", [
    ("from app.signals import SIGNALS\n", "from app.sandbox import DetonateRequest, SandboxError, analyze_url, sandbox_facts, status as sandbox_status\nfrom app.signals import SIGNALS\n"),
    ('version="0.18.0"', 'version="0.19.0"'),
    ('''@app.exception_handler(RequestValidationError)
def refuse_bad_request(''', '''@app.exception_handler(SandboxError)
def sandbox_error_handler(request: Request, error: SandboxError):
    return JSONResponse(status_code=error.status, content={"detail": error.message})


@app.post("/sandbox/detonate", dependencies=[Depends(require_audit_token)])
def sandbox_detonate(request: DetonateRequest):
    """Advisory: open one address in the sandbox and report the signals and the verdict from the page alone. It makes the server fetch an address, so it needs the audit token."""
    return analyze_url(request)


@app.get("/sandbox/status")
def sandbox_layer_status():
    """Whether the sandbox layer is on and reachable, which links it opens, and how much of the hourly budget is used."""
    return sandbox_status()


@app.exception_handler(RequestValidationError)
def refuse_bad_request('''),
    ('''    answer.update(judge(answer["verdict"], facts_from_request(request)))
''', '''    facts = facts_from_request(request)
    sandbox_facts(parsed.links, results, facts, judge(answer["verdict"], facts)["verdict"])  # grey-zone links only, and only when SANDBOX_ENABLED=true
    answer.update(judge(answer["verdict"], facts))
'''),
], "sandbox_facts")

patch("backend/app/mailsignals.py", [
    ('''    text: dict | None = None  # what the text model said (its score and band), or why it said nothing
''', '''    text: dict | None = None  # what the text model said (its score and band), or why it said nothing
    sandbox: dict | None = None  # how many links were opened in the sandbox and what came of it (counts only); None while the layer is off
'''),
    ('''**({"text": facts.text} if facts.text is not None else {})}}
''', '''**({"text": facts.text} if facts.text is not None else {}),
                     **({"sandbox": facts.sandbox} if facts.sandbox is not None else {})}}
'''),
], "facts.sandbox")

patch("backend/app/data/mailrules.json", [
    ('''    "mail.text_phishing_strong": "The wording reads strongly like phishing (a text model; about 2 in 1000 legitimate training messages score this high)"
  },''', '''    "mail.text_phishing_strong": "The wording reads strongly like phishing (a text model; about 2 in 1000 legitimate training messages score this high)",
    "mail.sandbox_credential_form": "A link rated in the grey zone leads to a page with a visible password field (seen in the sandbox)",
    "mail.sandbox_brand_login": "Such a page names a known brand and is not on that brand's domains (seen in the sandbox)",
    "mail.sandbox_cross_domain_form": "Such a page sends the password to another site than its own (seen in the sandbox)",
    "mail.sandbox_download_executable": "Opening a link rated in the grey zone starts the download of a program, script or disk image (seen in the sandbox)"
  },'''),
    ('''    {"id": "text_like_auth_fail", "all": ["mail.text_phishing_like", "mail.auth_fail"], "action": "REVIEW"}
  ],''', '''    {"id": "text_like_auth_fail", "all": ["mail.text_phishing_like", "mail.auth_fail"], "action": "REVIEW"},
    {"id": "sandbox_credential_form", "all": ["mail.sandbox_credential_form"], "action": "REVIEW"},
    {"id": "sandbox_brand_login", "all": ["mail.sandbox_brand_login"], "action": "QUARANTINE"},
    {"id": "sandbox_cross_domain_form", "all": ["mail.sandbox_credential_form", "mail.sandbox_cross_domain_form"], "action": "QUARANTINE"},
    {"id": "sandbox_download_executable", "all": ["mail.sandbox_download_executable"], "action": "QUARANTINE"}
  ],'''),
], "sandbox_credential_form")


def entries(*items: tuple[str, str, str]) -> str:
    return ",\n".join('      {"technique": "%s", "relation": "%s", "why": "%s"}' % item for item in items)


patch("backend/app/data/attack.json", [
    ("""      {"technique": "T1204.002", "relation": "supporting", "why": "It is made to be opened by the user."}
    ]
  },
  "correlations": {""", """      {"technique": "T1204.002", "relation": "supporting", "why": "It is made to be opened by the user."}
    ],
    "mail.sandbox_credential_form": [
""" + entries(("T1598.003", "supporting", "A link leads to a page that asks for a password. Harvesting credentials through a linked page is the technique, but harmless sign-in pages look the same.")) + """
    ],
    "mail.sandbox_brand_login": [
""" + entries(("T1598.003", "direct", "A sign-in page that names a brand and is not on the brand's domains is a credential-harvesting page."),
              ("T1684.001", "supporting", "It borrows the brand's name to look trustworthy.")) + """
    ],
    "mail.sandbox_cross_domain_form": [
""" + entries(("T1598.003", "direct", "A password form that hands the password to another site collects credentials for someone else.")) + """
    ],
    "mail.sandbox_download_executable": [
""" + entries(("T1204.002", "supporting", "The link delivers a program or script that the user would have to run."),
              ("T1566.002", "supporting", "The program is delivered through a link in a message.")) + """
    ]
  },
  "correlations": {"""),
    ("""      {"technique": "T1027.006", "relation": "supporting", "why": "An attached page can smuggle a payload."}
    ]
  },
  "unmapped": {""", """      {"technique": "T1027.006", "relation": "supporting", "why": "An attached page can smuggle a payload."}
    ],
    "sandbox_credential_form": [
""" + entries(("T1598.003", "supporting", "A grey-zone link leads to a page asking for a password.")) + """
    ],
    "sandbox_brand_login": [
""" + entries(("T1598.003", "direct", "A brand's sign-in page on a domain that is not the brand's."), ("T1684.001", "supporting", "It borrows the brand's name.")) + """
    ],
    "sandbox_cross_domain_form": [
""" + entries(("T1598.003", "direct", "The password is sent to another site.")) + """
    ],
    "sandbox_download_executable": [
""" + entries(("T1204.002", "supporting", "The link delivers a program or script."), ("T1566.002", "supporting", "Delivered through a link in a message.")) + """
    ]
  },
  "unmapped": {"""),
], "mail.sandbox_credential_form")
patch("backend/app/attack_test.py", [
    ('"signals: 24 mapped, 7 without a technique (of 31)" in text', '"signals: 28 mapped, 7 without a technique (of 35)" in text'),
    ('== ["mail.attachment_double_extension", "mail.display_name_brand", "rep.malicious_url"])',
     '== ["mail.attachment_double_extension", "mail.display_name_brand", "mail.sandbox_brand_login", "mail.sandbox_cross_domain_form", "rep.malicious_url"])'),
], "28 mapped")

patch("scripts/validate_phase17.sh", [
    ("24 mapped signals and 7 without a technique", "28 mapped signals and 7 without a technique"),
    (r"signals: 24 mapped, 7 without a technique \(of 31\)", r"signals: 28 mapped, 7 without a technique \(of 35\)"),
], "28 mapped signals")

SANDBOX_COMPOSE = '''
# Phase 19: the sandbox (Layer 4), a container with a browser that opens suspicious links.
# It sits on its own network (sandbox_net), which only the API also joins, so it cannot reach n8n or the mail server.
# The API asks it for a visit only when SANDBOX_ENABLED=true (put it in the .env file or set it in the shell before 'docker compose up').
  api:
    environment:
      - SANDBOX_ENABLED=${SANDBOX_ENABLED:-false}
      - SANDBOX_URL=http://sandbox:8090
    networks:
      - default
      - sandbox_net
  sandbox:
    build:
      context: ./backend
      dockerfile: sandboxd.Dockerfile
    init: true
    restart: unless-stopped
    networks:
      - sandbox_net
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 1g
    cpus: 1.5
    pids_limit: 300
    shm_size: 512m
networks:
  sandbox_net: {}
'''
compose = Path("docker-compose.override.yml")
text = compose.read_text()
if "sandbox_net" in text:
    print(f"already patched: {compose}")
else:
    compose.write_text(text.rstrip("\n") + "\n" + SANDBOX_COMPOSE)
    print(f"patched: {compose}")

ignore = Path(".gitignore")
lines = ignore.read_text().split("\n") if ignore.exists() else []
if ".env" in lines:
    print(f"already patched: {ignore}")
else:
    ignore.write_text("\n".join([line for line in lines if line] + [".env"]) + "\n")
    print(f"patched: {ignore}")
