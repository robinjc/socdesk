"""Tests for the incident report agent.

Tests verify the incident report generation logic and output format.
Synthetic data only; no real company data or secrets.
"""

import pytest
from pathlib import Path

from socdesk.incident import generate_report, print_report


def test_generate_report_structure():
    """Verify generate_report returns dict with expected keys."""
    report = generate_report()
    required_keys = [
        "timeline",
        "severity",
        "log_findings",
        "phishing_findings",
        "threat_intel",
        "hardening_checklist",
        "containment_steps",
    ]
    for key in required_keys:
        assert key in report, f"Missing key: {key}"


def test_generate_report_content():
    """Verify report contains expected content types."""
    report = generate_report()

    # Check severity is one of expected levels
    assert report["severity"] in ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")

    # Check log findings are non-empty list
    assert isinstance(report["log_findings"], list)
    assert len(report["log_findings"]) > 0

    # Check phishing findings have required fields
    pf = report["phishing_findings"]
    assert "mitre" in pf
    assert "risk_score" in pf
    assert "summary" in pf
    assert "indicators" in pf

    # Check threat intel has expected structure
    ti = report["threat_intel"]
    assert "phishing_mitre" in ti
    assert "brute_force_mitre" in ti
    assert "firewall_mitre" in ti

    # Check checklist is non-empty string
    chk = report["hardening_checklist"]
    assert isinstance(chk, str) and len(chk) > 50


def test_print_report_output():
    """Verify print_report produces formatted output without raising exceptions."""
    report = generate_report()
    # This should not raise exceptions (prints to stdout)
    print_report(report)


def test_incident_with_custom_paths():
    """Verify generate_report works with custom file paths."""
    # Use the synthetic sample files that exist
    report = generate_report(
        auth_log_path="samples/incident/auth.log",
        phish_text_path="samples/incident/phish.txt",
        os_name="linux"
    )
    assert isinstance(report, dict)
    assert report["severity"] is not None  # Should determine severity
    assert len(report["timeline"]) > 0  # Should have timeline events (uses parsed IPs now)