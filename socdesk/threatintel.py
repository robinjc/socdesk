"""Threat intel agent for MITRE CVE/MITRE keyword lookup (offline knowledge base).

Provides synthetic CVE/MITRE threat intelligence based on keywords. No live API - uses predefined mappings.
Synthetic data only; no real CVE details or company data.
"""

# MITRE ATT&CK & CVE keyword mappings (synthetic knowledge base)
MITRE_KEYWORDS = {
    "phishing": {
        "mitre": "T1566",
        "description": "Phishing attacks that trick users into revealing credentials or clicking malicious links",
        "examples": [
            "email scam",
            "fraudulent website",
            "credential harvesting"
        ]
    },
    "ransomware": {
        "mitre": "T1486",
        "description": "Malware that encrypts files and demands payment for decryption",
        "examples": [
            "cryptocurrency demand",
            "encrypted files",
            "ransom note"
        ]
    },
    "brute_force": {
        "mitre": "T1110",
        "description": "Automated repeated password guessing attempts",
        "examples": [
            "password cracking",
            "dictionary attack",
            "login attempts"
        ]
    },
    "tcp_ip": {
        "mitre": "T1046",
        "description": "Network protocol vulnerabilities and misconfigurations",
        "examples": [
            "tcp sequence number prediction",
            "ip spoofing",
            "port scanning"
        ]
    },
    "dns": {
        "mitre": "T1071.004",
        "description": "DNS-based malicious activity and tunneling",
        "examples": [
            "dns tunneling",
            "domain generation algorithm",
            "fast flux domain"
        ]
    },
    "firewall": {
        "mitre": "T1562.004",
        "description": "Firewall configuration errors and bypass techniques",
        "examples": [
            "misconfigured rules",
            "lateral movement",
            "port exposure"
        ]
    }
}


def lookup(keyword: str):
    """Look up threat intel by keyword (case-insensitive).

    Args:
        keyword: Search term for CVE/MITRE lookup

    Returns:
        Dict with mitre, description, and examples if found, or None if not found
    """
    keyword = keyword.lower().strip()
    return MITRE_KEYWORDS.get(keyword)


def sample():
    """Return a synthetic sample text demonstrating threat intel lookup.

    Used for CLI demonstration with fake data only.
    """
    return """Threat Intel Lookup (MITRE Keywords):

Keyword: phishing
MITRE: T1566
Description: Phishing attacks that trick users into revealing credentials or clicking malicious links
Examples: email scam, fraudulent website, credential harvesting

Keyword: ransomware
MITRE: T1486
Description: Malware that encrypts files and demands payment for decryption
Examples: cryptocurrency demand, encrypted files, ransom note

Keyword: brute_force
MITRE: T1110
Description: Automated repeated password guessing attempts
Examples: password cracking, dictionary attack, login attempts
"""