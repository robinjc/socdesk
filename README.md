# SOC Desk — Local-First SOC Analyst AI Workbench
Defensive security portfolio project by Robin Julius Caesar.
Local-first AI log analysis with smart routing, redaction, audit, human approval. Synthetic data only.
Demo: SSH brute-force -> MITRE T1110 rules -> redaction -> AI explanation.
Public: FreeLLMAPI cloud -> local Ollama fallback -> rules. Private: local only.
Architecture: CLI -> rules -> redactor -> policy -> router -> report + audit SQLite.
Guardrails: read-only, Keychain secrets, untrusted data, no refusal evasion.
Roadmap: phishing analyst, evals, threat intel, hardening, tutor, Wazuh.
