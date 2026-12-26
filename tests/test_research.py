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