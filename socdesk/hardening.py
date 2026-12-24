"""Hardening agent for CIS-style security checklists (Windows/Linux/macOS).

Provides read-only hardening checklists with rollback notes. No system changes performed.
Synthetic data only; no real company data or secrets.
"""

# CIS-style hardening checklists by OS
HARDENING_CHECKLISTS = {
    "linux": [
        ("Disable root SSH login", "PermitRootLogin no in /etc/ssh/sshd_config"),
        ("Configure firewall", "ufw enable; default deny incoming, allow SSH"),
        ("Enable automatic security updates", "unattended-upgrades configured"),
        ("Restrict sudo access", "sudo group membership limited to admins"),
        ("Set strong password policy", "pam_pwquality with min length and complexity"),
        ("Audit logging enabled", "auditd running with key watch rules"),
    ],
    "macos": [
        ("Enable FileVault disk encryption", "fdesetup enable"),
        ("Enable firewall", "Application Firewall enabled in System Settings"),
        ("Disable guest account", "Guest account disabled"),
        ("Require password after sleep", "Require password immediately after sleep"),
        ("Enable Gatekeeper", "App Store and identified developers only"),
        ("Limit admin privileges", "Standard user for daily work"),
    ],
    "windows": [
        ("Enable Windows Defender Antivirus", "Real-time protection enabled"),
        ("Enable Windows Firewall", "Domain, private, and public profiles enabled"),
        ("Require complex passwords", "Password policy: min 14 chars, complexity required"),
        ("Enable BitLocker drive encryption", "BitLocker enabled on system drive"),
        ("Disable AutoRun/AutoPlay", "AutoRun disabled for all drives"),
        ("Enable User Account Control", "UAC set to notify on changes"),
    ]
}

ROLLBACK_NOTES = {
    "linux": "Rollback: Revert /etc/ssh/sshd_config changes, disable unattended-upgrades, remove sudo group members, disable auditd watch rules.",
    "macos": "Rollback: Disable FileVault, disable firewall, re-enable guest account, disable Gatekeeper, grant admin privileges to standard user.",
    "windows": "Rollback: Disable BitLocker, disable Windows Firewall, disable Windows Defender, disable UAC, enable AutoRun."
}


def checklist(os_name: str) -> str:
    """Generate a CIS-style hardening checklist for the specified OS.

    Args:
        os_name: 'linux', 'macos', or 'windows' (case-insensitive)

    Returns:
        Formatted checklist with rollback notes
    """
    os_name = os_name.lower().strip()
    if os_name not in HARDENING_CHECKLISTS:
        available = ", ".join(sorted(HARDENING_CHECKLISTS.keys()))
        return f"Unknown OS '{os_name}'. Available: {available}"

    lines = [f"Hardening Checklist - {os_name.title()} (CIS-style, read-only)"]
    lines.append("=" * 50)
    lines.append("")

    for i, (item, detail) in enumerate(HARDENING_CHECKLISTS[os_name], 1):
        lines.append(f"{i}. {item}")
        lines.append(f"   Detail: {detail}")
        lines.append("")

    lines.append(ROLLBACK_NOTES.get(os_name, ''))
    lines.append("")
    lines.append("Note: Read-only checklist. No system changes performed.")
    lines.append("Test in a non-production environment before applying.")

    return "\n".join(lines)


def sample():
    """Return a synthetic sample text demonstrating a hardening checklist.

    Used for CLI demonstration with fake data only.
    """
    return """Hardening Checklist - Linux (CIS-style, read-only)

1. Disable root SSH login
   Detail: PermitRootLogin no in /etc/ssh/sshd_config

2. Configure firewall
   Detail: ufw enable; default deny incoming, allow SSH

3. Enable automatic security updates
   Detail: unattended-upgrades configured

Rollback: Revert /etc/ssh/sshd_config changes, disable unattended-upgrades, remove sudo group members, disable auditd watch rules.

Note: Read-only checklist. No system changes performed.
"""