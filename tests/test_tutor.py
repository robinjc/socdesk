"""Tests for the tutor agent."""

import pytest

from socdesk.tutor import explain, list_topics, sample, TOPICS


def test_tutor_explain_valid():
    result = explain("phishing")
    assert "### Phishing (MITRE T1566)" in result
    assert "Deceptive emails" in result


def test_tutor_explain_invalid():
    result = explain("unknown_topic")
    assert "Unknown topic" in result
    assert "Available topics" in result


def test_tutor_list_topics():
    topics = list_topics()
    assert "phishing" in topics
    assert "malware" in topics
    assert "tcp_ip" in topics


def test_tutor_sample_valid():
    result = sample("tcp_ip")
    assert isinstance(result, str)
    assert "TCP" in result


def test_tutor_sample_invalid():
    result = sample("invalid_topic")
    assert result == ""


def test_tutor_topics_count():
    assert len(TOPICS) >= 5


def test_tutor_explain_tcp_ip():
    result = explain("tcp_ip")
    assert "TCP" in result
    assert "handshake" in result