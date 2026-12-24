import re
# MITRE ATT&CK T1566 - Phishing
MITRE = "T1566"

# Handle email addresses with angle brackets: From: <user@example.com>
SENDER = re.compile(r"(?i)(from|sender)[:\s]+(?:<)?([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?:>)?", re.I)

# Handle URLs (simple pattern)
LINK = re.compile(r"(?i)https?://[^\s'\"`,]+")

# Urgency indicators
URGENCY = re.compile(
    r"(?i)(urgent|immediately|expire|expires|within\s+\d+\s*(?:hour|hour\.|minutes|minutes\.|day|day\.)|action\.required|account\s+(?:will\s+)?(?:be\s+)?(?:locked|suspended|terminated))"
)

# Attachment indicators
ATTACHMENT = re.compile(r"(?i)(attach|attachment|\.pdf|\.zip|\.exe|\.doc|\.xls|\.html|\.js)")

def analyse(text: str):
    """Analyze text for phishing indicators.

    Returns dict with:
      - indicators: {label: [matches]}
      - mitre: MITRE technique reference string
      - risk_score: int 0-5
      - summary: str
    """
    indicators = {}
    risk = 0

    def add(label, match):
        indicators.setdefault(label, []).append(match)

    for line in text.splitlines():
        m = SENDER.search(line)
        if m:
            add("sender", m.group(2))
            risk += 2
        m = LINK.search(line)
        if m:
            add("link", m.group(0))
            risk += 1
        m = URGENCY.search(line)
        if m:
            add("urgency", m.group(0))
            risk += 2
        m = ATTACHMENT.search(line)
        if m:
            add("attachment", m.group(0))
            risk += 1

    risk = min(risk, 5)

    summary_parts = []
    if "urgency" in indicators:
        summary_parts.append("urgency-driven language detected")
    if "link" in indicators:
        summary_parts.append(f"{len(indicators['link'])} link(s)")
    if "attachment" in indicators:
        summary_parts.append(f"{len(indicators['attachment'])} attachment reference(s)")
    if "sender" in indicators:
        summary_parts.append(f"{len(indicators['sender'])} sender address(es)")
    summary = "; ".join(summary_parts) if summary_parts else "no strong phishing indicators detected"

    return {"indicators": indicators, "mitre": MITRE, "risk_score": risk, "summary": summary}


def risk_level(score: int) -> str:
    """Convert numeric risk score to descriptive level."""
    if score >= 4:
        return "CRITICAL"
    if score >= 3:
        return "HIGH"
    if score >= 2:
        return "MEDIUM"
    if score >= 1:
        return "LOW"
    return "NONE"


def sample():
    """Return a synthetic phishing email text for demonstrations."""
    return """From: <account-security@netflix-prize-update.com>
Subject: IMPORTANT: Your Netflix account will be suspended within 24 hours

Dear Customer,

We have detected unusual activity on your Netflix account. To prevent permanent suspension, you must verify your identity immediately.

Your account will be locked permanently if no action is taken within 24 hours.

Click here to secure your account: http://netflix-secure-update.com/login

An attachment is included for your review: Document_Invoice_001.zip

Sincerely,
Netflix Security Team
"""