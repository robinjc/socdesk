# SOC Desk — Local-First SOC Analyst AI Workbench

Defensive security portfolio project by Robin Julius Caesar.
Local-first AI log analysis with smart routing, redaction, audit, human approval. Synthetic data only.

## Architecture

CLI → rules → redactor → policy → router → report + audit SQLite.

Guardrails: read-only, Keychain secrets, untrusted data, no refusal evasion.

Roadmap: phishing analyst, evals, threat intel, hardening, tutor, Wazuh.

---

## CLI Usage

```bash
# Analyze a log file (existing)
python -m socdesk.cli analyse samples/auth.log

# Analyze phishing text (NEW)
python -m socdesk.cli phishing "From: test@test.com Subject: Urgent! Click http://test.com"

# Explain a SOC or Network+ topic (NEW)
python -m socdesk.cli tutor phishing
python -m socdesk.cli tutor tcp_ip
python -m socdesk.cli tutor-list

# List available tutor topics
python -m socdesk.tutor-list

# Look up threat intel by keyword (NEW)
python -m socdesk.cli intel phishing

# Show hardening checklist (NEW)
python -m socdesk.cli harden linux
python -m socdesk.cli harden macos
python -m socdesk.cli harden windows
python -m socdesk.cli harden all

# Generate incident report (NEW)
python -m socdesk.cli incident --auth-log samples/incident/auth.log --phish samples/incident/phish.txt --os linux

# Start live dashboard (NEW)
python -m socdesk.cli dashboard
```

## Available Commands

### `analyse <file>`
Analyze a log file for security findings (MITRE T1110 brute-force, etc.).
- `--public` route via cloud LLM instead of local.

### `phishing <text>`
Analyze text/email for phishing indicators using MITRE ATT&CK T1566 rules.
- Detects: sender address, suspicious links, urgency language, attachment references.
- Outputs risk level (NONE/LOW/MEDIUM/HIGH/CRITICAL), MITRE reference, summary, and detected indicators.

### `tutor <topic>`
Explain a SOC or Network+ topic in simple terms.
Available topics: phishing, malware, brute_force, tcp_ip, dns, firewall.

### `tutor-list`
List all available tutor topics. Use `--detail` to show descriptions.

### `intel <keyword>`
Look up threat intel (MITRE keyword) in the offline knowledge base.
- Keywords: phishing, ransomware, brute_force, tcp_ip, dns, firewall
- Example: `python -m socdesk.cli intel phishing`
- If no keyword given, prints a synthetic sample lookup.

### `harden <os>`
Show CIS-style hardening checklist for linux, macos, windows (or `all`).
- Read-only checklist with rollback notes. No system changes performed.
- Example: `python -m socdesk.cli harden linux`

### `dashboard`
Start local live dashboard on localhost:8765 (stdlib only).
- Polls Ollama (11434) models, FreeLLMAPI (31415) health, git log/status,
  pytest count, agent module list, audit DB recent runs.
- Auto-refresh every 5 seconds with dark UI.
- Example: `python -m socdesk.cli dashboard` then open http://127.0.0.1:8765
- Stop with Ctrl+C.

---

## Synthetic Data Only

All sample data is synthetic. No real credentials, IP addresses, or company data are included. The `samples/phish.txt` file demonstrates a phishing email pattern (MITRE T1566) for demonstration purposes only.

---

## Project Structure

```
socdesk/
  __init__.py
  cli.py           # CLI entry point with subcommands
  loganalyst.py    # SOC log analyst (MITRE T1110 brute-force)
  phishing.py      # Phishing analyst (MITRE T1566)
  tutor.py         # SOC + Network+ tutor agent
  threatintel.py   # Offline MITRE/CVE keyword lookup
  hardening.py     # CIS-style hardening checklists
  incident.py      # MITRE-aligned incident report generator
  dashboard.py     # Local live dashboard (localhost:8765, stdlib only)
  redact.py        # PII/secret redaction
  router.py        # LLM provider routing with cloud fallback
tests/
  test_core.py     # Existing tests (redaction, brute-force)
  test_phishing.py # New phishing tests
  test_tutor.py    # New tutor tests
  test_threatintel.py # New threat intel tests
  test_hardening.py   # New hardening tests
  test_incident.py    # New incident report tests
  test_dashboard.py   # New dashboard tests
samples/
  auth.log         # Sample SSH brute-force logs
  phish.txt        # Sample phishing email (T1566)
  make_sample.py   # Sample data generator
  incident/
    auth.log       # Synthetic brute-force with successful logins
    phish.txt      # Synthetic phishing email
    firewall.log   # Synthetic port scan log
config/
  routes.yaml      # LLM provider routes
requirements.txt   # Dependencies
```