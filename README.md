# SOC Desk — Local-First SOC Analyst AI Workbench

Defensive security portfolio project by Robin Julius Caesar.
Local-first AI log analysis with smart routing, redaction, audit, human approval. Synthetic data only.

**Rules detect. Evidence supports. Analysts decide. AI assists.**

## Architecture

Six security analysis modules/workflows: log analyst, phishing analyst, tutor, threat intel, hardening, incident report. Only the log analyst (`analyse`) calls a model (via `router.py`); the others are rule-based functions that return findings without any LLM call.

CLI → rules → redactor → policy → router → report + audit SQLite.

Guardrails: read-only, untrusted data, no refusal evasion. Active checks only in own lab or with written owner authorization. AI explains and never runs commands on its own.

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

Jarvis is a command agent for cybersecurity research and lab tasks. Phase 1 command handling is **keyword-routed command parsing**: it routes `research <topic>`, `lab <target> <checks>`, and `explain <text>` into fixed handlers. It is not free-form natural language planning. Output follows a structured flow:

**Command** → **Plan** → **Step** → **Findings** → **Explanation**.

### Core Components

- **Scope Gate (`gate.py`)**: implements authorization logic — default deny, single-use approvals bound to (action, target, params), hash-chained local audit trail, kill switch, per-target quota/cooldown. **Phase 1 does not yet enforce the gate inside lab/research execution paths; enforcement plus bypass tests are the next milestone.** Approvals currently take a caller-supplied `tty` flag; real terminal (TTY) verification is pending, so no terminal-binding guarantee exists today.
- **Research KB (`research.py`)**: KB schema exists in SQLite, but **no fetch command populates it yet, so it starts empty**. CISA KEV/advisories fetch functions exist but are not wired into the CLI.
- **Lab Agent (`lab.py`)**: performs reachability, security header, cookie, robots, and TLS checks against scoped lab targets. Reachability/headers/cookies/TLS are wired into the CLI `lab` handler.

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
Generate an incident report from incident samples, aligned to MITRE ATT&CK where mapped.
- Aggregates findings from log analysis, phishing detection, and threat intelligence lookups.
- Includes a timeline, severity assessment, and containment steps.
- MITRE mappings inside the report are synthetic/offline keywords; verify before operational use.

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

## Secrets

Keys are read from environment variables (`FREELLM_KEY` and friends per provider config in `config/routes.yaml`). The maintainer stores them in the macOS Keychain locally; the code itself does not read the Keychain and never writes secrets to code, logs, DB, or git.

---

## Logging

Model router calls are logged to SQLite (`audit` table: ts, request_id, provider, outcome, ms). Other modules are not yet logged.

---

## Synthetic Data Only

All sample data is synthetic. No real credentials, IP addresses, or company data are included. The `samples/phish.txt` file demonstrates a phishing email pattern (MITRE T1566) for demonstration purposes only.

---

## Known limitations

- Synthetic data only; heuristic detections produce false positives (e.g. urgency words flagged in benign mail).
- `incident` timeline timestamps are parsed naively from log lines; a timestamp-format fix is pending.
- The authorization gate (`gate.py`) exists but is **not yet enforced** inside lab/research execution paths.
- Cloud route trusts redaction; use only with synthetic/public data.
- Not production-ready. Educational portfolio project.
- MITRE mappings in `intel` are offline/synthetic keywords, not authoritative ATT&CK data. Verify before operational use.
- Two legacy `intel` keyword mappings are known to be wrong and should not be used as-is: `tcp_ip` → T1598 (gather victim identity info) and `firewall` → T1040 (network sniffing). Correct mappings or removal are pending a code change.

---

## Project Structure

```
socdesk/
  __init__.py
  cli.py           # CLI entry point with subcommands and Jarvis keyword routing
  gate.py          # Authorization logic (default deny, approvals, hash-chained audit)
  lab.py           # Lab task agent (reachability, headers, cookies, TLS)
  research.py      # KB schema + CISA fetch functions (not yet wired to CLI)
  loganalyst.py    # SOC log analyst (MITRE T1110 brute-force)
  phishing.py      # Phishing analyst (MITRE T1566)
  tutor.py         # SOC + Network+ tutor agent
  threatintel.py   # Offline MITRE/CVE keyword lookup (synthetic)
  hardening.py     # CIS-style hardening checklists
  incident.py      # Incident report generator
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