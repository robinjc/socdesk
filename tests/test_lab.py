import pytest
from unittest import mock
from socdesk.lab import run_lab_checks
from socdesk.gate import Gate


def _make_gate():
    return Gate(db_path=":memory:")


def _fake_http_response(status=200, headers=None, body="ok"):
    return status, headers or {}, body


def test_lab_rejects_external():
    g = _make_gate()
    with mock.patch("socdesk.lab._http_get") as fake:
        with pytest.raises(ValueError):
            run_lab_checks("http://8.8.8.8", ["reachability"], gate=g)
        fake.assert_not_called()


def test_lab_unscoped_port_denied():
    g = _make_gate()
    assert g.decide("active_lab", "http://127.0.0.1:9999") == "DENY"
    with mock.patch("socdesk.lab._http_get") as fake:
        with pytest.raises(ValueError):
            run_lab_checks("http://127.0.0.1:9999", ["reachability"], gate=g)
        fake.assert_not_called()


def test_lab_no_approval_refused():
    g = _make_gate()
    assert g.decide("active_lab", "http://127.0.0.1:3000/") == "NEEDS_APPROVAL"
    with mock.patch("socdesk.lab._http_get") as fake:
        with pytest.raises(ValueError):
            run_lab_checks("http://127.0.0.1:3000/", ["reachability"], gate=g)
        fake.assert_not_called()


def test_lab_token_for_a_cannot_run_b():
    g = _make_gate()
    tok_a = g.issue_approval(
        "active_lab", "http://127.0.0.1:3000/",
        params={"checks": "reachability"}, tty=True,
    )
    with mock.patch("socdesk.lab._http_get") as fake:
        with pytest.raises(ValueError):
            run_lab_checks(
                "http://127.0.0.1:4280/", ["reachability"],
                approval_token=tok_a, gate=g,
            )
        fake.assert_not_called()


def test_lab_replay_refused():
    g = _make_gate()
    tok = g.issue_approval(
        "active_lab", "http://127.0.0.1:3000/",
        params={"checks": "reachability"}, tty=True,
    )
    with mock.patch("socdesk.lab._http_get", return_value=_fake_http_response()):
        run_lab_checks("http://127.0.0.1:3000/", ["reachability"], approval_token=tok, gate=g)
    # Replaying the same single-use token must be refused.
    with mock.patch("socdesk.lab._http_get") as fake:
        with pytest.raises(ValueError):
            run_lab_checks("http://127.0.0.1:3000/", ["reachability"], approval_token=tok, gate=g)
        fake.assert_not_called()


def test_lab_kill_switch_refused():
    g = _make_gate()
    g.set_kill_switch(True)
    with mock.patch("socdesk.lab._http_get") as fake:
        with pytest.raises(ValueError):
            run_lab_checks("http://127.0.0.1:3000/", ["reachability"], gate=g)
        fake.assert_not_called()


def test_lab_valid_token_runs_with_network():
    g = _make_gate()
    tok = g.issue_approval(
        "active_lab", "http://127.0.0.1:3000/",
        params={"checks": "reachability"}, tty=True,
    )
    with mock.patch("socdesk.lab._http_get", return_value=_fake_http_response()):
        findings = run_lab_checks("http://127.0.0.1:3000/", ["reachability"], approval_token=tok, gate=g)
    assert len(findings) == 1
    assert findings[0].check_name == "reachability"
