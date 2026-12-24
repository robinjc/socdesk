"""Incident report agent — ties together loganalyst + phishing + threatintel + hardening.

Produces a MITRE-aligned incident report including timeline, severity, and containment steps.
Synthetic data only; no real company data or secrets.
"""

from collections import Counter
from pathlib import Path

from .loganalyst import analyse as log_analyse
from .phishing import analyse as phish_analyse
from .threatintel import lookup as threat_lookup
from .hardening import checklist as hardening_checklist


def build_timeline(events: list[dict]) -> str:
    """Build a MITRE ATT&CK incident timeline string from structured events."""
    if not events:
        return "No timeline events provided."
    lines = ["--- MITRE ATT&CK Timeline ---"]
    for e in events:
        ts = e.get("ts", "unknown")
        technique = e.get("technique", "unknown")
        detail = e.get("detail", "")
        lines.append(f"[{ts}] {technique}: {detail}")
    return "\n".join(lines)


def assess_severity(log_findings: list, phish_findings: dict) -> str:
    """Assess overall severity based on log and phishing analysis results."""
    score = 0
    # Log analyst contributions
    if log_findings:
        for finding in log_findings:
            if "Brute Force" in finding:
                score += 2
    # Phishing contributions
    if phish_findings:
        risk = phish_findings.get("risk_score", 0)
        score += risk
    # CIS level
    if score >= 6:
        return "CRITICAL"
    if score >= 4:
        return "HIGH"
    if score >= 2:
        return "MEDIUM"
    return "LOW"


def containment_steps(severity: str, os_name: str = "linux") -> list[str]:
    """Return containment steps appropriate to the severity and OS."""
    base = [
        "Block inbound connections from compromised source IPs at perimeter firewall",
        "Reset credentials for all affected accounts (force password reset + MFA re-enrollment)",
        "Isolate compromised systems from network until investigation complete",
        "Audit recent privileged activity and service account usage",
    ]
    if severity in ("CRITICAL", "HIGH"):
        base.insert(0, "Disable compromised accounts immediately and rotate all shared secrets")
        base.insert(1, "Escalate to CSIRT / incident response team with full timeline")
    if severity == "CRITICAL":
        base.insert(2, "Capture forensic images of affected systems before any remediation")
    # OS-specific hardening suggestions
    if os_name and os_name.lower() in ["linux", "windows", "macos"]:
        c = hardening_checklist(os_name)
        # Extract key controls from checklist for reference
        base.append(f"Review {os_name.title()} checklist: {c.split(chr(10))[0]}")
    return base


def generate_report(
    auth_log_path: str = None,
    phish_text_path: str = None,
    os_name: str = "linux",
) -> dict:
    """Generate a full incident report using all four SOC agents.

    Args:
        auth_log_path: Path to SSH auth.log (synthetic). If None, uses incident/sample auth.log.
        phish_text_path: Path to phishing email text. If None, uses incident/sample phish.txt.
        os_name: Target OS for hardening checklist (linux/macos/windows).

    Returns:
        Dict with report sections: timeline, severity, log_findings, phishing_findings,
        threat_intel, checklist, containment_steps.
    """
    # --- Log Analyst ---
    log_path = auth_log_path or str(Path("samples/incident/auth.log"))
    log_text = Path(log_path).read_text(errors="replace") if log_path else ""
    log_findings = log_analyse(log_text) if log_text else ["No log data available."]

    # --- Phishing Analyst ---
    phish_path = phish_text_path or str(Path("samples/incident/phish.txt"))
    phish_text = Path(phish_path).read_text(errors="replace") if phish_path else ""
    phish_findings = phish_analyse(phish_text) if phish_text else {"indicators": {}, "mitre": "T1566", "risk_score": 0, "summary": "No phishing text available."}

    # --- Threat Intel ---
    # Pull MITRE references from phishing and brute-force patterns
    phish_mitre = phish_findings.get("mitre", "T1566")
    brute_lookup = threat_lookup("brute_force")
    firewall_lookup = threat_lookup("firewall")

    # --- Hardening ---
    chk = hardening_checklist(os_name)

    # --- Timeline ---
    # Build timeline events from log and phishing indicators
    timeline_events = []
    for line in log_text.splitlines() if log_text else []:
        if "Failed password" in line or "Accepted password" in line:
            words = line.split()
            ip = words[words.index("from") + 1] if "from" in words else "unknown"
            user = "unknown"
            if "for" in words:
                idx = words.index("for") + 1
                if idx < len(words):
                    if words[idx] == "invalid" and idx + 2 < len(words):
                        user = words[idx + 2]  # skip "invalid user"
                    else:
                        user = words[idx]
            if "Accepted password" in line:
                detail = f"Successful SSH login for {user} from {ip} (brute-force success)"
            else:
                detail = f"Failed SSH password attempt for {user} from {ip}"
            timeline_events.append(
                {"ts": line[:15].strip(), "technique": "T1110", "detail": detail}
            )
    # Add phishing-related timeline entry
    if phish_findings.get("indicators", {}).get("link"):
        timeline_events.append(
            {"ts": "Dec 01 09:30", "technique": phish_mitre, "detail": "Phishing email with malicious link delivered: " + str(phish_findings["indicators"]["link"])[:60]}
        )

    timeline = build_timeline(timeline_events)

    # --- Severity ---
    severity = assess_severity(log_findings, phish_findings)

    # --- Containment ---
    steps = containment_steps(severity, os_name)

    # --- Assemble report ---
    report = {
        "timeline": timeline,
        "severity": severity,
        "log_findings": log_findings,
        "phishing_findings": {
            "mitre": phish_mitre,
            "risk_score": phish_findings.get("risk_score", 0),
            "summary": phish_findings.get("summary", ""),
            "indicators": {
                k: v[:3] for k, v in phish_findings.get("indicators", {}).items()
            },
        },
        "threat_intel": {
            "phishing_mitre": phish_mitre,
            "brute_force_mitre": brute_lookup.get("mitre") if brute_lookup else None,
            "firewall_mitre": firewall_lookup.get("mitre") if firewall_lookup else None,
        },
        "hardening_checklist": chk,
        "containment_steps": steps,
    }
    return report


def print_report(report: dict) -> None:
    """Pretty-print the incident report to stdout."""
    lines = []
    lines.append("=" * 60)
    lines.append("SOC INCIDENT REPORT — MITRE ALIGNED")
    lines.append("=" * 60)
    lines.append("")

    lines.append("SEVERITY: " + report["severity"])
    lines.append("")

    lines.append("--- TIMELINE ---")
    lines.append(report["timeline"])
    lines.append("")

    lines.append("--- LOG ANALYST FINDINGS ---")
    for f in report["log_findings"]:
        lines.append("  " + f)
    lines.append("")

    lines.append("--- PHISHING ANALYSIS ---")
    pf = report["phishing_findings"]
    lines.append(f"  MITRE: {pf['mitre']}")
    lines.append(f"  Risk Score: {pf['risk_score']}/5")
    lines.append(f"  Summary: {pf['summary']}")
    if pf["indicators"]:
        for k, v in pf["indicators"].items():
            lines.append(f"  Indicator ({k}): {', '.join(v)}")
    lines.append("")

    lines.append("--- THREAT INTEL (MITRE) ---")
    ti = report["threat_intel"]
    lines.append(f"  Phishing: {ti['phishing_mitre']}")
    if ti.get("brute_force_mitre"):
        lines.append(f"  Brute Force: {ti['brute_force_mitre']}")
    if ti.get("firewall_mitre"):
        lines.append(f"  Firewall: {ti['firewall_mitre']}")
    lines.append("")

    lines.append("--- CIS HARDENING CHECKLIST ---")
    lines.append(report["hardening_checklist"])
    lines.append("")

    lines.append("--- CONTAINMENT STEPS ---")
    for i, step in enumerate(report["containment_steps"], 1):
        lines.append(f"  {i}. {step}")
    lines.append("")

    lines.append("=" * 60)
    lines.append("End of report. Synthesis by SOC Desk agents.")
    lines.append("=" * 60)
    print("\n".join(lines))


if __name__ == "__main__":
    # Generate and print a full incident report using synthetic incident data
    report = generate_report()
    print_report(report)