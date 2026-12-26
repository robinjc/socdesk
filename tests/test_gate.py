import pytest
from socdesk.gate import Gate, ALLOW, NEEDS_APPROVAL, DENY
import os

def test_gate_rules():
    g = Gate(db_path=":memory:")
    assert g.decide("fetch_public", "https://www.cisa.gov") == ALLOW
    assert g.decide("fetch_public", "https://example.com") == DENY
    assert g.decide("active_lab", "http://127.0.0.1:3000") == NEEDS_APPROVAL

def test_approval_rejects_replay():
    g = Gate(db_path=":memory:")
    tok = g.issue_approval("active_lab", "http://127.0.0.1:3000/", params={}, tty=True)
    assert g.consume_approval(tok, "active_lab", "http://127.0.0.1:3000/") is True
    assert g.consume_approval(tok, "active_lab", "http://127.0.0.1:3000/") is False

def test_approval_non_tty_fails():
    g = Gate(db_path=":memory:")
    assert g.issue_approval("active_lab", "http://127.0.0.1:3000/", params={}, tty=False) is None

def test_audit_chain():
    g = Gate(db_path=":memory:")
    g.decide("fetch_public", "https://www.cisa.gov")
    ok, _ = g.verify_audit_chain()
    assert ok is True
