"""Tests for the local live dashboard module (stdlib only)."""

import http.server
import json
import threading
import time

import pytest

from socdesk.dashboard import (
    HOST,
    PORT,
    REFRESH_SECONDS,
    DashboardHandler,
    DashboardServer,
    gather_all,
    poll_audit,
    poll_agents,
    poll_freellm,
    poll_git,
    poll_ollama,
    poll_pytest_count,
)


def test_poll_ollama_structure():
    """poll_ollama returns dict with status, models, count."""
    result = poll_ollama()
    assert isinstance(result, dict)
    assert "status" in result
    assert "models" in result
    assert "count" in result


def test_poll_freellm_structure():
    """poll_freellm returns dict with status, models, count."""
    result = poll_freellm()
    assert isinstance(result, dict)
    assert "status" in result
    assert "models" in result
    assert "count" in result


def test_poll_git_structure():
    """poll_git returns dict with branch, log, status."""
    result = poll_git()
    assert isinstance(result, dict)
    assert "branch" in result
    assert "log" in result
    assert "status" in result


def test_poll_pytest_count_structure():
    """poll_pytest_count returns dict with count and files."""
    result = poll_pytest_count()
    assert isinstance(result, dict)
    assert "count" in result
    assert isinstance(result["count"], int)
    assert "files" in result


def test_poll_agents_list():
    """poll_agents returns a list of agent module names."""
    result = poll_agents()
    assert isinstance(result, list)
    assert "cli" in result
    assert "router" in result


def test_poll_audit_returns_list():
    """poll_audit returns a list (may be empty if no DB)."""
    result = poll_audit()
    assert isinstance(result, list)


def test_gather_all_keys():
    """gather_all returns all expected dashboard keys."""
    data = gather_all()
    assert "ts" in data
    assert "ollama" in data
    assert "freellm" in data
    assert "git" in data
    assert "pytest" in data
    assert "agents" in data
    assert "audit" in data


def test_dashboard_handler_responds():
    """Dashboard HTTP handler responds 200 on / and /api/poll."""
    srv = DashboardServer(port=0)
    port = srv.httpd.server_address[1]
    thread = threading.Thread(target=srv.httpd.serve_forever, daemon=True)
    thread.start()
    try:
        import urllib.request
        with urllib.request.urlopen(f"http://{HOST}:{port}/", timeout=3) as r:
            assert r.status == 200
            body = r.read().decode()
            assert "SOC DESK" in body
            # basic sanity checks in the HTML body
            assert "localhost" in body
            assert "ollama" in body.lower()
            assert "freellm" in body.lower()
            assert "git" in body.lower()
            assert "pytest" in body.lower()
            assert "agent" in body.lower()
            assert "audit" in body.lower()
        with urllib.request.urlopen(f"http://{HOST}:{port}/api/poll", timeout=3) as r:
            data = json.loads(r.read().decode())
            assert "ts" in data
            assert data["refresh"] == REFRESH_SECONDS
    finally:
        srv.httpd.shutdown()