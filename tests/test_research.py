import pytest
import os
import tempfile
from socdesk.research import search_kev, _kb_con


def _seed_kev(db_path):
    con = _kb_con(db_path)
    con.execute(
        """INSERT OR REPLACE INTO kev_entries
           (cve, vendor, product, date_added, short_description,
            known_exploited, doc_sha256, reference_urls)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        ("CVE-2024-9999", "ExampleVendor", "ExampleProduct",
         "2024-01-01", "Synthetic example entry for testing",
         1, "deadbeef", "https://www.cisa.gov/news-events/cybersecurity/advisories"),
    )
    con.commit()
    con.close()


def test_research_kb_search_returns_stored_entry():
    fd, db_path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        _seed_kev(db_path)
        results = search_kev("ExampleVendor", db_path=db_path)
        assert any(r["cve"] == "CVE-2024-9999" for r in results)
    finally:
        con = _kb_con(db_path)
        con.close()
        os.unlink(db_path)

# ── Gated fetch tests (mocked transport, no real network) ──
import io, urllib.error
from socdesk import research
from socdesk.gate import ALLOW, DENY

class _Gate:
    def __init__(self, allow_hosts): self.allow, self.seen = allow_hosts, []
    def decide(self, action, target, **kw):
        self.seen.append(target)
        from urllib.parse import urlparse
        return ALLOW if urlparse(target).hostname in self.allow else DENY

class _Resp(io.BytesIO):
    def __init__(self, body, url, headers=None):
        super().__init__(body); self.url, self.headers = url, headers or {}
    def __enter__(self): return self
    def __exit__(self, *a): self.close()

class _Opener:
    def __init__(self, routes): self.routes, self.requested = routes, []
    def open(self, req, timeout=None):
        url = req.full_url; self.requested.append(url)
        kind, val = self.routes[url]
        if kind == "redirect":
            raise urllib.error.HTTPError(url, 302, "Found", {"Location": val}, None)
        return _Resp(val, url, {"ETag": "x"})

def test_fetch_non_allowlisted_never_requests():
    op = _Opener({})
    with pytest.raises(ValueError):
        research._fetch("https://evil.example/x", gate_obj=_Gate({"www.cisa.gov"}), opener=op)
    assert op.requested == []

def test_fetch_redirect_to_blocked_never_requests_blocked():
    op = _Opener({"https://www.cisa.gov/a": ("redirect", "https://evil.example/b")})
    with pytest.raises(ValueError):
        research._fetch("https://www.cisa.gov/a", gate_obj=_Gate({"www.cisa.gov"}), opener=op)
    assert op.requested == ["https://www.cisa.gov/a"]

def test_fetch_redirect_hop_cap():
    routes = {f"https://www.cisa.gov/{i}": ("redirect", f"https://www.cisa.gov/{i+1}") for i in range(10)}
    with pytest.raises(ValueError):
        research._fetch("https://www.cisa.gov/0", gate_obj=_Gate({"www.cisa.gov"}), opener=_Opener(routes))

def test_fetch_private_loopback_refused():
    op = _Opener({})
    for u in ("https://127.0.0.1/x", "https://192.168.1.1/x"):
        with pytest.raises(ValueError):
            research._fetch(u, gate_obj=_Gate({"www.cisa.gov"}), opener=op)
    assert op.requested == []

def test_fetch_allowlisted_mocked_ok():
    op = _Opener({"https://www.cisa.gov/a": ("ok", b'{"ok": true}')})
    text, etag, final = research._fetch("https://www.cisa.gov/a", gate_obj=_Gate({"www.cisa.gov"}), opener=op)
    assert "ok" in text and final == "https://www.cisa.gov/a"
