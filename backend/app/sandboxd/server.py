"""The sandbox service: a small HTTP server that runs one visit at a time.

    POST /detonate   {"url": "...", "brands": ["paypal", ...]}   ->  the facts of probe.py (JSON)
    GET  /health     ->  {"ok": true}

One visit at a time (a second request waits a few seconds, then gets 503 'busy'), every visit in its own process with a hard
time limit, nothing written to disk, nothing logged about the address. The API is the only client and reaches it by name on a
network that n8n and the mail server are not on.
"""
import json
import os
import signal
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.sandboxd.guard import Refused, allowed_for_tests, check_url

PORT = int(os.environ.get("SANDBOX_PORT", "8090"))
WAIT_SECONDS = 5
VISIT_SECONDS = 45
MAX_BODY = 70000
MAX_ANSWER = 20000
BUSY = threading.Semaphore(1)


def visit(job: dict, seconds: int = VISIT_SECONDS) -> dict:
    """Run probe.py as a separate process and return its answer; a visit that takes too long is killed with everything it started."""
    process = subprocess.Popen([sys.executable, "-m", "app.sandboxd.probe"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               start_new_session=True)
    try:
        out, _ = process.communicate(json.dumps(job).encode(), timeout=seconds)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        return {"status": "timeout", "reason": "visit"}
    try:
        answer = json.loads(out[:MAX_ANSWER])
        assert isinstance(answer, dict) and "status" in answer
        return answer
    except (ValueError, AssertionError):
        return {"status": "error", "reason": "bad_answer"}


class Handler(BaseHTTPRequestHandler):
    server_version = "sandbox"

    def log_message(self, format, *args):  # the default log would print the client address and path; nothing is logged
        pass

    def reply(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.reply(200, {"ok": True}) if self.path == "/health" else self.reply(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/detonate":
            return self.reply(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= MAX_BODY:
                return self.reply(413, {"error": "body size"})
            job = json.loads(self.rfile.read(length))
            if not isinstance(job, dict) or not isinstance(job.get("url"), str):
                raise ValueError
        except (ValueError, TypeError):
            return self.reply(400, {"error": "bad request"})
        try:
            check_url(job["url"], allow=allowed_for_tests())  # refused at the door as well: no process is started for it
        except Refused as refusal:
            return self.reply(200, {"status": "refused", "reason": refusal.reason})
        if not BUSY.acquire(timeout=WAIT_SECONDS):
            return self.reply(503, {"error": "busy"})
        try:
            self.reply(200, visit({"url": job["url"], "brands": job.get("brands", [])}))
        finally:
            BUSY.release()


def main() -> None:
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
