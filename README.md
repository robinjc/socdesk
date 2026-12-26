# SOC Desk — Local-First SOC Analyst AI Workbench

Defensive security portfolio project by Robin Julius Caesar.
Local-first AI log analysis with smart routing, redaction, audit, human approval. Synthetic data only.

## Architecture

CLI → rules → redactor → policy → router → report + audit SQLite.

Guardrails: read-only, Keychain secrets, untrusted data, no refusal evasion. Active checks only in own lab or with written owner authorization. AI explains and never runs commands on its own.

Roadmap: Wazuh lab, deeper lab checks, OpenVAS integration.

---

## CLI Usage

```bash
# Analyze a log file (existing)
python -m socdesk.cli analyse samples/auth.log

# Analyze phishing text
python -m socdesk.cli phishing "From: test@test.com Subject: Urgent! Click http://test.com"

# Explain a SOC or Network+ topic
python -m socdesk.cli tutor phishing
python -m socdesk.cli tutor tcp_ip
python -m socdesk.cli tutor-list

# Look up threat intel by keyword
python -m socdesk.cli intel phishing

# Show hardening checklist
python -m socdesk.cli harden linux
python -m socdesk.cli harden macos
python -m socdesk.cli harden windows
python -m socdesk.cli harden all

# Generate incident report
python -m socdesk.cli incident --auth-log samples/incident/auth.log --phish samples/incident/phish.txt --os linux

# Jarvis command agent (Phase 1)
python -m socdesk.cli jarvis "explain From: test@bad.com Subject: Urgent"

# Start live dashboard
python -m socdesk.cli dashboard
```

## Jarvis Command Agent (Phase 1)

Jarvis provides a plain-language interface for cybersecurity research and lab tasks. It follows a structured execution flow:
**Command** → **Plan** → **Step** → **Findings** → **Explanation**.

### Core Components
- **Scope Gate (`gate.py`)**: Deterministic authorization gate. Rejects hostnames for lab tasks; allows only literal loopback (127.0.0.1/::1) and scoped ports. Features hash-chained audit logs, TTY-bound approvals, a kill switch, and per-target quotas.
- **Research KB (`research.py`)**: SQLite-backed knowledge base with FTS5. Aggregates CISA Known Exploited Vulnerabilities (KEV) and CISA advisories.
- **Lab Agent (`lab.py`)**: Performs reachability, security header, cookie, and TLS checks against scoped lab targets.

### Example Command

```bash
$ python -m socdesk.cli jarvis "explain From: test@bad.com Subject: Urgent"
Jarvis received command: 'explain From: test@bad.com Subject: Urgent'
Plan: Execute explain mode.
Step: Analyzing text for phishing indicators
--- Findings ---
Phishing Analysis (MITRE T1566)
Risk Level: CRITICAL
Summary: urgency-driven language detected; 1 sender address(es)

--- Explanation ---
This analysis checks for common phishing markers (T1566) like urgency and suspicious senders.
Verify sender and links if risk is MEDIUM or higher.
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

### `incident`
Generate a MITRE-aligned incident report from incident samples.
- Aggregates findings from log analysis, phishing detection, and threat intelligence.
- Includes a timeline, severity assessment, and containment steps.

### `jarvis "<command>"`
Invoke the Phase 1 command agent for research, lab tasks, or explanations.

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
  cli.py           # CLI entry point with subcommands and Jarvis planner
  gate.py          # Deterministic authorization gate and audit chain
  lab.py           # Lab task agent (reachability, headers, cookies, TLS)
  research.py      # CISA KEV and advisories KB search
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
  test_gate.py     # Gate rules and audit chain tests
  test_lab.py      # Lab scope and check tests
  test_research.py # KB search and seeding tests
  test_jarvis_cli.py # Jarvis CLI integration tests
  test_phishing.py # Phishing detection tests
  test_tutor.py    # Tutor topic tests
  test_threatintel.py # Threat intel lookup tests
  test_hardening.py   # Hardening checklist tests
  test_incident.py    # Incident report tests
  test_dashboard.py   # Dashboard polling tests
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
  scope.toml       # Lab target and port allowlist
  sources.toml     # Public research source allowlist
requirements.txt   # Dependencies (50 passing tests total)
```
