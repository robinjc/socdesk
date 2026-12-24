import argparse
import sys
from pathlib import Path
from .loganalyst import analyse
from .router import Router
from .phishing import analyse as phish_analyse, sample as phish_sample, risk_level
from .tutor import explain, list_topics, TOPICS
from .threatintel import lookup as threat_lookup, sample as threat_sample, MITRE_KEYWORDS
from .hardening import checklist as hardening_checklist, sample as hardening_sample
from .incident import generate_report, print_report
from .dashboard import DashboardServer, HOST, PORT


def main():
    ap = argparse.ArgumentParser(description="SOC Desk — Local-First SOC Analyst AI Workbench")
    sub = ap.add_subparsers(dest="command", help="Available commands")

    # analyse file (existing)
    ap_analyze = sub.add_parser("analyse", help="Analyze a log file for security findings")
    ap_analyze.add_argument("file", help="Path to log/file to analyze")
    ap_analyze.add_argument("--public", action="store_true", help="Use public/cloud route")

    # phishing analyze (new)
    ap_phish = sub.add_parser("phishing", help="Analyze text/email for phishing indicators (MITRE T1566)")
    ap_phish.add_argument("text", nargs="*", help="Text to analyze for phishing (remaining args joined)")
    ap_phish.add_argument("--summary", action="store_true", help="Show only summary mode")

    # tutor (new)
    ap_tutor = sub.add_parser("tutor", help="Explain a SOC or Network+ topic")
    ap_tutor.add_argument("topic", choices=sorted(TOPICS.keys()), help="Topic to explain")

    # tutor list (new)
    ap_tutor_list = sub.add_parser("tutor-list", help="List available tutor topics")
    ap_tutor_list.add_argument("--detail", action="store_true", help="Show topic details")

    # intel (new) - offline MITRE/CVE lookup by keyword
    ap_intel = sub.add_parser("intel", help="Look up threat intel (MITRE keyword, offline knowledge base)")
    ap_intel.add_argument("keyword", nargs="?", default=None, help="Keyword to look up (e.g. phishing). If omitted, show sample")

    # harden (new) - CIS-style hardening checklist for an OS
    ap_harden = sub.add_parser("harden", help="Show CIS-style hardening checklist for Windows/Linux/macOS")
    ap_harden.add_argument("os", nargs="?", choices=["linux", "macos", "windows", "all"], default=None, help="OS to check (default: all)")


    # dashboard (new) - local live dashboard on localhost:8765
    ap_dash = sub.add_parser("dashboard", help="Start local live dashboard on localhost:8765")
    ap_dash.add_argument("--port", type=int, default=PORT, help="Port to listen on (default: 8765)")


    # incident (new) - generate MITRE-aligned incident report
    ap_incident = sub.add_parser("incident", help="Generate MITRE-aligned incident report from incident samples")
    ap_incident.add_argument("--auth-log", default=None, help="Path to auth.log (default: samples/incident/auth.log)")
    ap_incident.add_argument("--phish", default=None, help="Path to phishing email (default: samples/incident/phish.txt)")
    ap_incident.add_argument("--os", choices=["linux", "macos", "windows"], default="linux", help="OS for hardening checklist (default: linux)")


    args = ap.parse_args()

    if not args.command:
        ap.print_help()
        sys.exit(1)

    if args.command == "analyse":
        path = Path(args.file)
        if path.stat().st_size > 1_000_000:
            raise SystemExit("File too large (1 MB limit).")
        findings = analyse(path.read_text(errors="replace"))
        result = Router().ask(
            "Explain these findings for a junior SOC analyst and list 3 checks to do next.",
            data="\n".join(findings),
            sensitivity="public" if args.public else "private",
        )
        print("Findings:")
        print("\n".join(findings))
        print(f"\nAI explanation (via {result['provider']}):")
        print(result["answer"])

    elif args.command == "phishing":
        text = " ".join(args.text)
        if not text.strip():
            # Use synthetic sample if no text provided
            text = phish_sample()
        findings = phish_analyse(text)
        risk = risk_level(findings["risk_score"])
        print(f"Phishing Analysis (MITRE {findings['mitre']})")
        print(f"Risk Level: {risk} (score: {findings['risk_score']})")
        print(f"Summary: {findings['summary']}")
        if findings["indicators"]:
            print("\nIndicators detected:")
            for label, matches in findings["indicators"].items():
                print(f"  - {label}: {matches[:3]}")
        if not findings["indicators"]:
            print("\nNo strong phishing indicators detected.")

    elif args.command == "tutor":
        print(explain(args.topic))

    elif args.command == "tutor-list":
        topics = list_topics()
        if args.detail:
            for t in topics:
                print(f"{t}: {TOPICS[t][0]}")
        else:
            print("Available topics:")
            for t in topics:
                print(f"  - {t}")

    elif args.command == "intel":
        if args.keyword is None:
            print(threat_sample())
        else:
            result = threat_lookup(args.keyword)
            if result is None:
                print(f"No threat intel found for keyword '{args.keyword}'.")
                print(f"Available keywords: {', '.join(sorted(MITRE_KEYWORDS.keys()))}")
            else:
                print(f"Keyword: {args.keyword}")
                print(f"MITRE: {result['mitre']}")
                print(f"Description: {result['description']}")
                print(f"Examples: {', '.join(result['examples'])}")

    elif args.command == "harden":
        if args.os is None or args.os == "all":
            for os_name in ["linux", "macos", "windows"]:
                print(hardening_checklist(os_name))
                print()
        else:
            print(hardening_checklist(args.os))

    elif args.command == "incident":
        report = generate_report(
            auth_log_path=args.auth_log,
            phish_text_path=args.phish,
            os_name=args.os,
        )
        print_report(report)

    elif args.command == "dashboard":
        srv = DashboardServer(port=args.port)
        srv.start(block=True)


if __name__ == "__main__":
    main()