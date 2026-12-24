"""Local live dashboard for SOC Desk — stdlib only, localhost:8765.

Polls Ollama (11434) models, FreeLLMAPI (31415) health, git log/status,
pytest count, agent module list, and audit DB recent runs.
Serves a dark-UI dashboard with auto-refresh every 5 seconds.
No secrets, no company data — local status only.
"""

import http.server
import json
import os
import sqlite3
import subprocess
import threading
import time
from pathlib import Path

HOST = "127.0.0.1"
PORT = 8765
REFRESH_SECONDS = 5
DB_PATH = os.environ.get("SOCDESK_DB", "socdesk.db")

AGENTS_DIR = Path(__file__).resolve().parent
TESTS_DIR = Path(__file__).resolve().parent.parent / "tests"
ROOT_DIR = Path(__file__).resolve().parent.parent


def _run(cmd, timeout=3, cwd=None):
    """Run a shell command safely, returning (rc, stdout, stderr)."""
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, cwd=cwd,
        )
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except Exception as e:
        return -1, "", str(e)


def poll_ollama():
    """Poll Ollama /api/tags for available models."""
    import urllib.request
    try:
        req = urllib.request.Request("http://127.0.0.1:11434/api/tags")
        with urllib.request.urlopen(req, timeout=2) as r:
            data = json.loads(r.read().decode())
        models = [m.get("name", "unknown") for m in data.get("models", [])]
        return {"status": "ok", "models": models, "count": len(models)}
    except Exception as e:
        return {"status": "down", "models": [], "count": 0, "error": str(e)}


def poll_freellm():
    """Poll FreeLLMAPI health endpoint; use FREELLM_KEY env if present."""
    import urllib.request
    try:
        if os.getenv("FREELLM_KEY"):
            # Use the env var in the request headers
            req = urllib.request.Request(
                "http://127.0.0.1:31415/v1/models",
                headers={"Authorization": f"Bearer {os.getenv('FREELLM_KEY')}"}
            )
            with urllib.request.urlopen(req, timeout=2) as r:
                body = r.read().decode()
            try:
                data = json.loads(body)
                models = [m.get("id", "unknown") for m in data.get("data", [])]
                return {"status": "ok", "models": models, "count": len(models)}
            except Exception as e:
                return {"status": "down", "models": [], "count": 0, "error": str(e)}
        else:
            # No key provided – report up-no-key status
            return {"status": "up-no-key", "models": [], "count": 0, "error": "no key provided"}
    except Exception as e:
        return {"status": "down", "models": [], "count": 0, "error": str(e)}


def poll_git():
    """Poll git log and status."""
    rc, out, err = _run(["git", "log", "--oneline", "-5"], cwd=str(ROOT_DIR))
    log = out if rc == 0 else f"(git log unavailable: {err})"
    rc, out, err = _run(["git", "status", "--short"], cwd=str(ROOT_DIR))
    status = out if rc == 0 else f"(git status unavailable: {err})"
    rc, out, err = _run(["git", "branch", "--show-current"], cwd=str(ROOT_DIR))
    branch = out if rc == 0 else "unknown"
    return {"branch": branch, "log": log, "status": status}


def poll_pytest_count():
    """Count test functions in tests/ directory (lightweight, no execution)."""
    count = 0
    files = []
    if TESTS_DIR.is_dir():
        for f in sorted(TESTS_DIR.glob("test_*.py")):
            try:
                text = f.read_text(errors="replace")
                n = sum(1 for line in text.splitlines() if line.strip().startswith("def test_"))
                if n:
                    count += n
                    files.append(f"{f.name}: {n}")
            except Exception:
                pass
    return {"count": count, "files": files}


def poll_agents():
    """List available SOC Desk agent modules."""
    agents = []
    if AGENTS_DIR.is_dir():
        for f in sorted(AGENTS_DIR.glob("*.py")):
            name = f.stem
            if name == "__init__":
                continue
            agents.append(name)
    return agents


def poll_audit():
    """Fetch recent audit DB runs."""
    rows = []
    if not os.path.exists(DB_PATH):
        return rows
    try:
        con = sqlite3.connect(DB_PATH)
        cur = con.execute(
            "SELECT ts, request_id, provider, outcome, ms FROM audit ORDER BY ts DESC LIMIT 10"
        )
        rows = [
            {"ts": r[0], "request_id": r[1], "provider": r[2], "outcome": r[3], "ms": r[4]}
            for r in cur.fetchall()
        ]
        con.close()
    except Exception:
        pass
    return rows


def gather_all():
    """Gather all dashboard data into a single dict."""
    return {
        "ts": time.strftime("%FT%TZ", time.gmtime()),
        "ollama": poll_ollama(),
        "freellm": poll_freellm(),
        "git": poll_git(),
        "pytest": poll_pytest_count(),
        "agents": poll_agents(),
        "audit": poll_audit(),
    }


# ── Dark-UI dashboard HTML (auto-refresh 5s, no template engine) ──

_CSS = (
    "* { box-sizing: border-box; }"
    "body { margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; background: #0b0c10; color: #c5c6c7; }"
    "header { background: #1f2833; padding: 1rem; border-bottom: 2px solid #45a29e; }"
    "header h1 { margin: 0; font-size: 1.25rem; color: #66fcf1; letter-spacing: 0.1em; }"
    "header .meta { font-size: 0.75rem; color: #66fcf1; margin-top: 0.25rem; }"
    "main { max-width: 1100px; margin: 1rem auto; padding: 0 1rem; }"
    ".panel { background: #1f2833; border: 1px solid #45a29e; border-radius: 6px; padding: 1rem; margin-bottom: 1rem; }"
    ".panel h2 { margin-top: 0; font-size: 1rem; color: #45a29e; border-bottom: 1px solid #45a29e; padding-bottom: 0.4rem; }"
    ".grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 1rem; }"
    ".card { background: #0b0c10; border: 1px solid #333a45; border-radius: 6px; padding: 0.75rem; }"
    ".card h3 { margin: 0 0 0.5rem 0; font-size: 0.85rem; color: #66fcf1; text-transform: uppercase; letter-spacing: 0.05em; }"
    ".ok { color: #4cd197; }"
    ".down { color: #ff5f56; }"
    ".warn { color: #ffd43b; }"
    "ul { list-style: none; padding: 0; margin: 0; }"
    "li { padding: 0.25rem 0; border-bottom: 1px solid #232a35; font-size: 0.85rem; }"
    "li:last-child { border-bottom: none; }"
    "code { font-family: ui-monospace, monospace; background: #0b0c10; padding: 0 0.2rem; border-radius: 3px; color: #a6e3f9; }"
    "table { width: 100%; border-collapse: collapse; font-size: 0.8rem; }"
    "th, td { text-align: left; padding: 0.4rem 0.6rem; border-bottom: 1px solid #232a35; }"
    "th { color: #45a29e; }"
    ".mono { font-size: 0.8rem; white-space: pre-wrap; word-break: break-all; color: #c5c6c7; }"
    ".refresh { font-size: 0.7rem; color: #66fcf1; text-align: right; margin-top: -0.5rem; }"
    ".okdot { display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; }"
    ".okdot.ok { background: #4cd197; box-shadow: 0 0 6px #4cd197; }"
    ".okdot.down { background: #ff5f56; box-shadow: 0 0 6px #ff5f56; }"
)

_HTML_BODY = (
    "<!DOCTYPE html>"
    "<html lang=\"en\">"
    "<head>"
    "<meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    "<title>SOC Desk — Live Dashboard</title>"
    "<style>" + _CSS + "</style>"
    "</head>"
    "<body>"
    "<header>"
    "<h1>SOC DESK — LIVE DASHBOARD</h1>"
    '<div class="meta">localhost:PORT &bull; refresh REFRESHs &bull; local-only &bull; synthetic data only</div>'
    "</header>"
    "<main>"
    '<div id="status"></div>'
    "<div class=\"panel\">"
    "<h2>Services</h2>"
    '<div class="grid">'
    '<div class="card">'
    "<h3>Ollama (11434)</h3>"
    '<div id="ollama" class="mono">loading…</div>'
    "</div>"
    '<div class="card">'
    "<h3>FreeLLMAPI (31415)</h3>"
    '<div id="freellm" class="mono">loading…</div>'
    "</div>"
    "</div>"
    "</div>"
    "<div class=\"panel\">"
    "<h2>Git</h2>"
    '<div class="card">'
    "<h3>Branch / Log / Status</h3>"
    '<pre class="mono" id="git"></pre>'
    "</div>"
    "</div>"
    "<div class=\"panel\">"
    "<h2>Tests</h2>"
    '<div class="grid">'
    '<div class="card">'
    "<h3>Pytest Count</h3>"
    '<div id="pytest" class="mono">loading…</div>'
    "</div>"
    '<div class="card">'
    "<h3>Agents</h3>"
    '<ul id="agents"></ul>'
    "</div>"
    "</div>"
    "</div>"
    "<div class=\"panel\">"
    "<h2>Audit DB — Recent Runs</h2>"
    '<div class="card" style="grid-column: 1 / -1;">'
    '<table id="audit"><thead><tr><th>TS</th><th>Request ID</th><th>Provider</th><th>Outcome</th><th>ms</th></tr></thead><tbody></tbody></table>'
    "</div>"
    "</div>"
    "</main>"
    "<script>"
    "async function poll() {"
    "  const res = await fetch('/api/poll');"
    "  const d = await res.json();"
    "  const ok = (cls, cond) => `<span class=\"okdot ${cls}\"></span>${cond}`;"
    "  document.getElementById('status').innerHTML ="
    "    `${ok('ok', d.ollama.status === 'ok' ? 'Ollama up (' + d.ollama.count + ' models)' : 'Ollama down: ' + (d.ollama.error||''))} ` +"
    "    `${ok('ok', d.freellm.status === 'ok' ? 'FreeLLMAPI up (' + d.freellm.count + ' models)' : 'FreeLLMAPI down: ' + (d.freellm.error||''))}`;"
    "  document.getElementById('ollama').textContent ="
    "    d.ollama.status === 'ok' ? d.ollama.models.join('\\n') || '(no models)' : d.ollama.error;"
    "  document.getElementById('freellm').textContent ="
    "    d.freellm.status === 'ok' ? d.freellm.models.join('\\n') || '(no models)' : d.freellm.error;"
    "  document.getElementById('git').textContent ="
    "    d.git.branch + '\\n\\nLOG:\\n' + d.git.log + '\\n\\nSTATUS:\\n' + (d.git.status || '(clean)');"
    "  document.getElementById('pytest').textContent ="
    "    d.pytest.count + ' test functions across ' + d.pytest.files.length + ' files:\\n' + d.pytest.files.join('\\n');"
    "  const ul = document.getElementById('agents');"
    "  ul.innerHTML = d.agents.map(a => '<li>' + a + '</li>').join('');"
    "  const tb = document.querySelector('#audit tbody');"
    "  tb.innerHTML = d.audit.map(r =>"
    "    '<tr><td>' + r.ts + '</td><td>' + r.request_id + '</td><td>' + r.provider + '</td><td>' + r.outcome + '</td><td>' + r.ms + '</td></tr>'"
    "  ).join('') || '<tr><td colspan=\"5\">No audit records.</td></tr>';"
    "  document.getElementById('status').textContent ="
    "    'Last refresh: ' + d.ts + ' — next in ' + d.refresh + 's';"
    "  setTimeout(poll, d.refresh * 1000);"
    "}"
    "poll();"
    "</script>"
    "</body>"
    "</html>"
)


def _html_body(port=PORT, refresh=REFRESH_SECONDS):
    """Render dark-UI dashboard HTML with port/refresh substituted."""
    return _HTML_BODY.replace("localhost:PORT", "localhost:" + str(port)).replace("refresh:REFRESHs", "refresh:" + str(refresh) + "s")


# ── HTTP handler & server ──


class DashboardHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = _html_body(port=self.server.server_address[1], refresh=REFRESH_SECONDS)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(body.encode())
        elif self.path == "/api/poll":
            data = gather_all()
            data["refresh"] = REFRESH_SECONDS
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt, *args):
        pass


class DashboardServer:
    def __init__(self, host=HOST, port=PORT):
        self.host = host
        self.port = port
        self.httpd = http.server.ThreadingHTTPServer((host, port), DashboardHandler)
        self.thread = None
        self._stop = threading.Event()

    def start(self, block=True):
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        if block:
            try:
                while not self._stop.is_set():
                    self._stop.wait(0.5)
            except KeyboardInterrupt:
                self.stop()

    def stop(self):
        self._stop.set()
        self.httpd.shutdown()


def main():
    srv = DashboardServer()
    print(f"SOC Desk Dashboard running at http://{HOST}:{PORT}")
    print("Ctrl+C to stop")
    srv.start(block=True)


if __name__ == "__main__":
    main()