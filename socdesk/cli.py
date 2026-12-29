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
import json


def _plan_and_execute(command: str):
    """High-level planner for jarvis subcommand."""
    print(f"Jarvis received command: '{command}'")
    parts = command.split()
    if not parts:
        print("Usage: jarvis [research <topic> | lab <target> <checks> | explain <text>]")
        return

    mode = parts[0].lower()
    args = parts[1:]

    # 1. PLAN
    print(f"Plan: Execute {mode} mode.")

    # 2. EXECUTE
    if mode == "research" and len(args) >= 1:
        topic = " ".join(args)
        print(f"Step: Searching KB for '{topic}'")
        from socdesk.research import search_kev
        results = search_kev(topic)
        print("--- Findings ---")
        if results:
            for i, r in enumerate(results, 1):
                print(f"{i}. {r['cve']} - {r['short_description']}")
        else:
            print(f"No KEV findings for '{topic}'")
        print("\n--- Explanation ---")
        print(f"Search results for '{topic}' help identify CVEs to prioritize for hardening.")

    elif mode == "lab" and len(args) >= 1:
        target_url = args[0]
        check_list = args[1:] if len(args) > 1 else ["reachability"]
        from socdesk.lab import run_lab_checks, save_report
        from socdesk.gate import DENY, NEEDS_APPROVAL, default_gate
        gate = default_gate()
        decision = gate.decide("active_lab", target_url, checks=",".join(check_list))
        if decision == DENY:
            print(f"Lab check failed: target denied by gate: {target_url!r}")
            return
        if decision == NEEDS_APPROVAL:
            tty = sys.stdin.isatty()
            if not tty:
                print("Lab check failed: requires TTY interaction (no terminal attached).")
                return
            print(f"Step: Request approval for lab checks {check_list} against {target_url}")
            print("Type exactly \"yes\" to approve this single run.")
            answer = sys.stdin.readline()
            if answer.strip() != "yes":
                print("Lab check failed: approval not granted.")
                return
            token = gate.issue_approval(
                "active_lab", target_url,
                params={"checks": ",".join(check_list)}, tty=tty,
            )
            if token is None:
                print("Lab check failed: could not issue approval.")
                return
        else:
            token = None
        try:
            print(f"Step: Executing lab checks: {check_list} against {target_url}")
            findings = run_lab_checks(target_url, check_list, approval_token=token, gate=gate)
            path = save_report(findings, f"jarvis lab {target_url}", target_url)
            print("--- Findings ---")
            for i, f in enumerate(findings, 1):
                print(f"{i}. {f.check_name} — Severity: {f.severity}")
            print("\n--- Explanation ---")
            print(f"Lab report saved to: {path}")
        except Exception as e:
            print(f"Lab check failed: {e}")

    elif mode == "explain":
        text = " ".join(args)
        print(f"Step: Analyzing text for phishing indicators")
        from socdesk.phishing import analyse as phish_analyse, risk_level
        findings = phish_analyse(text)
        print("--- Findings ---")
        print(f"Phishing Analysis (MITRE {findings['mitre']})")
        print(f"Risk Level: {risk_level(findings['risk_score'])}")
        print(f"Summary: {findings['summary']}")
        print("\n--- Explanation ---")
        print("This analysis checks for common phishing markers (T1566) like urgency and suspicious senders.")
        print("Verify sender and links if risk is MEDIUM or higher.")

    else:
        print(f"Unsupported mode: {mode}. Use: research, lab, or explain.")


def main(args_list=None):
    ap = argparse.ArgumentParser(description="SOC Desk — Local-First SOC Analyst AI Workbench")
    sub = ap.add_subparsers(dest="command", help="Available commands")

    # analyse
    ap_analyze = sub.add_parser("analyse", help="Analyze a log file")
    ap_analyze.add_argument("file", help="Path to log/file")
    ap_analyze.add_argument("--public", action="store_true")

    # phishing
    ap_phish = sub.add_parser("phishing", help="Analyze text/email")
    ap_phish.add_argument("text", nargs="*", help="Text")

    # tutor
    ap_tutor = sub.add_parser("tutor", help="Explain a SOC topic")
    ap_tutor.add_argument("topic", choices=sorted(TOPICS.keys()))

    # tutor-list
    ap_tutor_list = sub.add_parser("tutor-list", help="List available tutor topics")
    ap_tutor_list.add_argument("--detail", action="store_true")

    # intel
    ap_intel = sub.add_parser("intel", help="Look up threat intel")
    ap_intel.add_argument("keyword", nargs="?")

    # harden
    ap_harden = sub.add_parser("harden", help="Hardening checklist")
    ap_harden.add_argument("os", nargs="?", choices=["linux", "macos", "windows", "all"])

    # incident
    ap_incident = sub.add_parser("incident", help="Generate incident report")
    ap_incident.add_argument("--auth-log", default=None)
    ap_incident.add_argument("--phish", default=None)
    ap_incident.add_argument("--os", choices=["linux", "macos", "windows"], default="linux")

    # dashboard
    ap_dash = sub.add_parser("dashboard", help="Start dashboard")
    ap_dash.add_argument("--port", type=int, default=PORT)

    # jarvis
    ap_jarvis = sub.add_parser("jarvis", help="Command planner")
    ap_jarvis.add_argument("command_parts", nargs="+", help="Command parts")

    args = ap.parse_args(args_list)

    if not args.command:
        ap.print_help()
        return

    if args.command == "analyse":
        path = Path(args.file)
        if path.stat().st_size > 1_000_000: raise SystemExit("File too large.")
        findings = analyse(path.read_text(errors="replace"))
        result = Router().ask("Explain.", data="\n".join(findings), sensitivity="public" if args.public else "private")
        print("Findings:\n" + "\n".join(findings))
        print(f"\nAI explanation:\n{result['answer']}")

    elif args.command == "phishing":
        text = " ".join(args.text) if args.text else phish_sample()
        findings = phish_analyse(text)
        risk = risk_level(findings['risk_score'])
        print(f"Phishing Analysis (MITRE {findings['mitre']})")
        print(f"Risk Level: {risk} (score: {findings['risk_score']})")
        print(f"Summary: {findings['summary']}")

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
            else:
                print(f"Keyword: {args.keyword}")
                print(f"MITRE: {result['mitre']}")
                print(f"Description: {result['description']}")

    elif args.command == "harden":
        if args.os is None or args.os == "all":
            for os_name in ["linux", "macos", "windows"]:
                print(hardening_checklist(os_name))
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

    elif args.command == "jarvis":
        _plan_and_execute(" ".join(args.command_parts))

    else:
        ap.print_help()

if __name__ == "__main__":
    main()