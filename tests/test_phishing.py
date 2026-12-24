"""Tests for the phishing agent (MITRE T1566)."""

from pathlib import Path

import pytest

from socdesk.phishing import MITRE, analyse, risk_level, sample


def test_phishing_mitre_is_t1566():
    assert MITRE == "T1566"


def test_phishing_detects_all_indicators():
    text = (
        "From: attacker@bank-update.com\n"
        "Subject: URGENT - act now\n"
        "Click here: http://evil.com/login\n"
        "Attachment: invoice.zip"
    )
    result = analyse(text)
    assert result["mitre"] == "T1566"
    assert "sender" in result["indicators"]
    assert "link" in result["indicators"]
    assert "urgency" in result["indicators"]
    assert "attachment" in result["indicators"]
    assert result["risk_score"] >= 1


def test_phishing_no_indicators():
    text = "Hello, just a normal meeting reminder for tomorrow at 10am."
    result = analyse(text)
    assert "no strong phishing indicators detected" in result["summary"]
    assert result["risk_score"] == 0


def test_phishing_risk_level():
    assert risk_level(0) == "NONE"
    assert risk_level(1) == "LOW"
    assert risk_level(2) == "MEDIUM"
    assert risk_level(3) == "HIGH"
    assert risk_level(4) == "CRITICAL"
    assert risk_level(5) == "CRITICAL"


def test_phishing_sample_contains_indicators():
    text = sample()
    result = analyse(text)
    assert result["risk_score"] >= 1


def test_phish_txt_has_indicators():
    text = Path("samples/phish.txt").read_text()
    result = analyse(text)
    assert "link" in result["indicators"]
    assert "urgency" in result["indicators"]


def test_phishing_urgency_detected():
    text = "Your account will expire within 24 hours unless you act now."
    result = analyse(text)
    assert "urgency" in result["indicators"]