"""Tests for the hardening agent (CIS-style checklists)."""

import pytest

from socdesk.hardening import HARDENING_CHECKLISTS, checklist, sample


def test_checklist_linux():
    result = checklist("linux")
    assert "Linux" in result
    assert "Rollback" in result
    assert "read-only" in result.lower()


def test_checklist_macos():
    result = checklist("macos")
    assert "Macos" in result
    assert "Rollback" in result


def test_checklist_windows():
    result = checklist("windows")
    assert "Windows" in result
    assert "BitLocker" in result
    assert "Rollback" in result


def test_checklist_unknown_os():
    result = checklist("freedos")
    assert "Unknown OS" in result
    assert "Available" in result


def test_checklist_case_insensitive():
    assert "Linux" in checklist("LINUX")


def test_checklist_all_os_have_rollback():
    for os_name in HARDENING_CHECKLISTS:
        result = checklist(os_name)
        assert "Rollback" in result


def test_checklist_is_read_only():
    result = checklist("linux")
    assert "No system changes performed" in result


def test_sample_contains_checklist():
    text = sample()
    assert "Hardening Checklist" in text
    assert "Rollback" in text