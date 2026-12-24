"""SOC + Network+ tutor agent.

Provides simple educational explanations of security and networking topics.
Synthetic examples only; no real company data or secrets.
"""

TOPICS = {
    "phishing": (
        "Phishing (MITRE T1566)",
        "Deceptive emails/messages that trick users into revealing credentials or clicking malicious links. "
        "Common tactics: urgency, spoofed sender addresses, malicious links, attachments. "
        "Defense: verify sender, hover over links, never enter credentials from an unsolicited message, use MFA.",
    ),
    "malware": (
        "Malware",
        "Malicious software including viruses, worms, trojans, ransomware, and spyware. "
        "Ransomware encrypts files and demands payment; spyware silently monitors activity. "
        "Defense: keep systems updated, use antivirus, backup data, user awareness.",
    ),
    "brute_force": (
        "Brute-Force Login Attacks (MITRE T1110)",
        "Automated repeated password attempts against a target. Loganalyst rules detect 5+ failures from one IP as HIGH. "
        "Defense: account lockout after few failures, strong passwords, rate limiting, MFA.",
    ),
    "tcp_ip": (
        "TCP/IP Fundamentals for Network+",
        "TCP provides reliable, ordered, error-checked delivery of a stream of bytes between hosts over an unreliable IP network. "
        "Key: three-way handshake (SYN, SYN-ACK, ACK), ports, sequence numbers, flags (FIN, RST). "
        "IP handles addressing and routing; IPv4 32-bit addresses, IPv6 128-bit.",
    ),
    "dns": (
        "DNS (Domain Name System) for Network+",
        "Translates domain names (e.g., www.example.com) to IP addresses. Resolver -> Root -> TLD -> Authoritative. "
        "Caching resolves reduce latency; DNS spoofing/cache poisoning redirects traffic maliciously.",
    ),
    "firewall": (
        "Firewalls & Access Control",
        "Network security device that monitors/filters incoming/outgoing traffic based on security rules. "
        "Stateful firewalls track connection context; stateless filter on ports/protocols. "
        "Defense: least-privilege rules, default-deny, zone segmentation.",
    ),
}


def explain(topic: str) -> str:
    """Return a simple explanation for the given topic.

    Args:
        topic: One of the keys in TOPICS (e.g. 'phishing', 'tcp_ip').

    Returns:
        A human-readable educational summary.
    """
    key = topic.lower().replace(" ", "_").replace("-", "_")
    if key not in TOPICS:
        available = ", ".join(sorted(TOPICS.keys()))
        return f"Unknown topic '{topic}'. Available topics: {available}"

    title, body = TOPICS[key]
    return f"### {title}\n\n{body}\n"


def list_topics() -> list[str]:
    """Return sorted list of available topic names."""
    return sorted(TOPICS.keys())


def sample(topic: str) -> str:
    """Return a synthetic sample text illustrating the topic.

    Used for demo/CLI testing with fake data only.
    """
    key = topic.lower().replace(" ", "_").replace("-", "_")
    if key not in TOPICS:
        return ""

    title = TOPICS[key][0]

    samples = {
        "phishing": """From: account-security@netflix-prize-update.com
Subject: URGENT: Your account will be suspended within 24 hours

Dear Customer,

We detected unusual activity. Click here immediately: http://netflix-secure-update.com/login
To prevent permanent account lock.""",
        "malware": """Dec 01 10:15:00 workstation malware-service[1234]: Ransomware encrypting files in /home/user/Docs
Dec 01 10:15:05 workstation malware-service[1234]: RSA-2048 key generated for encryption
Dec 01 10:15:10 workstation malware-service[1234]: READ_ME_RECOVERY.txt dropped in each directory""",
        "brute_force": """Dec 01 09:58:22 sshd[3102]: Failed password for root from 203.0.113.7 port 5002 ssh2
Dec 01 09:58:23 sshd[3102]: Failed password for root from 203.0.113.7 port 5003 ssh2
Dec 01 09:58:24 sshd[3102]: Failed password for root from 203.0.113.7 port 5004 ssh2
Dec 01 09:58:25 sshd[3102]: Failed password for admin from 203.0.113.7 port 5005 ssh2""",
        "tcp_ip": """TCP three-way handshake:
1. Client sends SYN with seq=1000
2. Server responds SYN-ACK with seq=2000, ack=1001
3. Client sends ACK with seq=1001, ack=2001
--- Session established, data transfer begins ---""",
        "dns": """DNS resolution flow:
Resolver queries root server for .com TLD
TLD directs to example.com authoritative server
Authoritative returns 93.184.216.34
Resolver caches answer for future queries""",
        "firewall": """Stateful firewall rule:
Allow established/related outbound TCP; block inbound UDP 53 from untrusted zones
Default-deny all other inbound traffic""",
    }

    return samples.get(key, f"Sample for {title} — synthetic data only.")


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        print("Usage: python -m socdesk.tutor <topic>")
        print(f"Available topics: {', '.join(sorted(TOPICS.keys()))}")
        sys.exit(1)
    topic = sys.argv[1]
    print(explain(topic))