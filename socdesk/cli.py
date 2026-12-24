import argparse
import sys
from pathlib import Path
from .loganalyst import analyse
from .router import Router
from .phishing import analyse as phish_analyse, sample as phish_sample, risk_level
from .tutor import explain, list_topics, TOPICS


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


if __name__ == "__main__":
    main()