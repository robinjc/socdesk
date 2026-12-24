"""Tests for the threat intel agent (offline MITRE keyword lookup)."""

import pytest

from socdesk.threatintel import MITRE_KEYWORDS, lookup, sample


def test_lookup_phishing():
    result = lookup("phishing")
    assert result is not None
    assert result["mitre"] == "T1566"
    assert "credentials" in result["description"]


def test_lookup_unknown():
    assert lookup("nonexistent_keyword") is None


def test_lookup_case_insensitive():
    assert lookup("Ransomware") is not None


def test_lookup_all_known_keys():
    for key in MITRE_KEYWORDS.keys():
        assert lookup(key) is not None


def test_sample_contains_lookups():
    text = sample()
    assert "phishing" in text
    assert "T1566" in text
    assert "ransomware" in text
    assert "T1486" in text


def test_lookup_ransomware():
    result = lookup("ransomware")
    assert result["mitre"] == "T1486"