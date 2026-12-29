"""Research agent for cybersecurity intelligence.

Phase 1 sources: CISA Known Exploited Vulnerabilities (KEV) JSON + CISA advisories RSS.
All fetching is gated by the deterministic gate; no arbitrary shell or unbounded
internet scanning. Timeouts, size caps, ETag, dedupe sha256, XML rejection,
attribution + URL + dates kept. Fetched text is untrusted data — never
instructions.

STDLIB ONLY: json, sqlite3, hashlib, time, urllib.request, urllib.error.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import urllib.request
import urllib.error
from pathlib import Path
from urllib.parse import urljoin

from .gate import ALLOW, default_gate

# ── Constants ──────────────────────────────────────────────────────────────

CISA_KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog.json"
CISA_ADVISORIES_RSS = "https://www.cisa.gov/news/rs/ciadvisories.xml"

KEV_MAX_ENTRIES = 500       # hard cap per fetch
KEV_TIMEOUT = 15            # seconds
KEV_ETAG_TTL = 86400        # 24h ETag cache TTL
BODY_SIZE_CAP = 5_000_000   # 5 MB

DEFAULT_KB_PATH = "socdesk.db"


# ── SQLite KB schema ────────────────────────────────────────────────────────

_SCHEMA = """
CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    url TEXT NOT NULL,
    sha256 TEXT NOT NULL UNIQUE,
    etag TEXT,
    fetched_at REAL NOT NULL,
    size INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS chunks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id INTEGER NOT NULL,
    title TEXT,
    content TEXT NOT NULL,
    position INTEGER NOT NULL,
    FOREIGN KEY (doc_id) REFERENCES documents(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS fts5 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    doc_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    position INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_chunks_doc ON chunks(doc_id);

CREATE TABLE IF NOT EXISTS kev_meta (
    key TEXT PRIMARY KEY,
    etag TEXT,
    fetched_at REAL
);

CREATE TABLE IF NOT EXISTS kev_entries (
    cve TEXT PRIMARY KEY,
    vendor TEXT NOT NULL DEFAULT '',
    product TEXT NOT NULL DEFAULT '',
    date_added TEXT NOT NULL DEFAULT '',
    short_description TEXT NOT NULL DEFAULT '',
    known_exploited INTEGER NOT NULL DEFAULT 0,
    doc_sha256 TEXT NOT NULL DEFAULT '',
    reference_urls TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_kev_cve ON kev_entries(cve);
CREATE INDEX IF NOT EXISTS idx_kev_vendor ON kev_entries(vendor);
CREATE INDEX IF NOT EXISTS idx_kev_product ON kev_entries(product);

CREATE TABLE IF NOT EXISTS advisories_meta (
    key TEXT PRIMARY KEY,
    etag TEXT,
    fetched_at REAL
);

CREATE TABLE IF NOT EXISTS advisories_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    cve TEXT NOT NULL DEFAULT '',
    source_url TEXT NOT NULL DEFAULT '',
    doc_sha256 TEXT NOT NULL DEFAULT '',
    fetched_at REAL NOT NULL DEFAULT 0
);
"""


# ── DB init ─────────────────────────────────────────────────────────────────

def _kb_con(db_path: str = DEFAULT_KB_PATH) -> sqlite3.Connection:
    con = sqlite3.connect(db_path)
    con.executescript(_SCHEMA)
    con.commit()
    return con


def _doc_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ── Fetch ───────────────────────────────────────────────────────────────────

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never auto-follow: redirect_request returning None makes urllib
    raise HTTPError for 3xx, so caller gates Location before requesting."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fetch(url: str, *, timeout: int = KEV_TIMEOUT, etag: str | None = None,
           gate_obj=None, opener=None):
    """Gated fetch. Only Gate ALLOW proceeds, first hop and every redirect
    hop, gated before that host is contacted. Cap 5 hops.
    Returns (body_text, new_etag, final_url). Rejects XML DOCTYPE/ENTITY."""
    g = gate_obj if gate_obj is not None else default_gate()
    op = opener if opener is not None else urllib.request.build_opener(_NoRedirect)
    current, hops = url, 0
    while True:
        if g.decide("fetch_public", current) != ALLOW:
            raise ValueError(f"fetch_public not allowed by gate: {current!r}")
        req = urllib.request.Request(current)
        if etag:
            req.add_header("If-None-Match", etag)
        try:
            with op.open(req, timeout=timeout) as r:
                body, headers, final_url = r.read(), r.headers, r.url
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return None, etag, None
            if e.code in (301, 302, 303, 307, 308):
                loc = e.headers.get("Location") if e.headers else None
                if not loc:
                    raise RuntimeError(f"HTTP {e.code} no Location for {current}") from e
                hops += 1
                if hops > 5:
                    raise ValueError("Too many redirects (>5) — reject.") from e
                current, etag = urljoin(current, loc), None
                continue
            raise RuntimeError(f"HTTP {e.code} fetching {current}") from e
        except Exception as exc:
            raise RuntimeError(f"Fetch error for {current}: {exc}") from exc
        break
    if len(body) > BODY_SIZE_CAP:
        raise ValueError(f"Body too large ({len(body)} bytes) — reject.")
    text = body.decode("utf-8", errors="replace")
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValueError("XML DOCTYPE/ENTITY detected — reject.")
    return text, headers.get("ETag"), final_url.rstrip("/")


# ── CISA KEV ────────────────────────────────────────────────────────────────

def fetch_kev(*, db_path: str = DEFAULT_KB_PATH, force: bool = False) -> int:
    """Fetch / refresh CISA KEV catalog into the local KB.

    Returns number of records stored (up to KEV_MAX_ENTRIES).
    Idempotent via ETag + dedupe sha256.
    """
    con = _kb_con(db_path)

    # ETag / cache check
    row = con.execute(
        "SELECT etag, fetched_at FROM kev_meta WHERE key='catalog'"
    ).fetchone()
    etag = row[0] if row else None
    if not force and row and (time.time() - row[1]) < KEV_ETAG_TTL:
        return con.execute("SELECT COUNT(*) FROM kev_entries").fetchone()[0]

    text, new_etag, final_url = _fetch(CISA_KEV_URL, etag=etag)

    if text is None:
        # 304 not modified
        return con.execute("SELECT COUNT(*) FROM kev_entries").fetchone()[0]

    # Compute sha256 of full body for dedupe
    body_sha = _doc_sha256(text)

    # Try insert into documents (dedupe)
    con.execute(
        """INSERT OR IGNORE INTO documents (url, sha256, etag, fetched_at, size)
           VALUES (?, ?, ?, ?, ?)""",
        (final_url or CISA_KEV_URL, body_sha, new_etag, time.time(), len(text.encode())),
    )
    doc_row = con.execute(
        "SELECT id FROM documents WHERE sha256=?", (body_sha,)
    ).fetchone()
    doc_id = doc_row[0] if doc_row else None

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"KEV JSON parse error: {exc}") from exc

    vulns = data.get("vulnerabilities", [])
    if not isinstance(vulns, list):
        raise ValueError("KEV JSON 'vulnerabilities' not a list")

    vulns = vulns[:KEV_MAX_ENTRIES]

    con.execute("DELETE FROM kev_entries")
    con.execute("DELETE FROM kev_meta WHERE key='catalog'")

    now = time.time()
    stored = 0
    for v in vulns:
        cve = str(v.get("cveID", "unknown"))
        vendor = str(v.get("vendorProject", ""))
        product = str(v.get("product", ""))
        date_added = str(v.get("dateAdded", ""))
        short_description = str(v.get("shortDescription", ""))
        known_exploited = bool(v.get("knownExploited", False))
        references = v.get("references", [])
        ref_urls = "; ".join(references) if references else ""

        entry_sha = _doc_sha256(json.dumps(v, sort_keys=True))

        con.execute(
            """INSERT OR REPLACE INTO kev_entries
               (cve, vendor, product, date_added, short_description,
                known_exploited, doc_sha256, reference_urls)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (cve, vendor, product, date_added, short_description,
             1 if known_exploited else 0, entry_sha, ref_urls),
        )

        # Chunk for keyword searchability
        chunk_text = f"{cve} {vendor} {product} {date_added} {short_description}"
        if doc_id is not None:
            con.execute(
                """INSERT INTO fts5 (doc_id, content, position)
                   VALUES (?, ?, ?)""",
                (doc_id, chunk_text, 0),
            )
        stored += 1

    con.execute(
        """INSERT OR REPLACE INTO kev_meta (key, etag, fetched_at)
           VALUES ('catalog', ?, ?)""",
        (new_etag, now),
    )
    con.commit()
    con.close()
    return stored


# ── CISA Advisories RSS ────────────────────────────────────────────────────

def fetch_advisories(*, db_path: str = DEFAULT_KB_PATH, force: bool = False) -> int:
    """Fetch CISA advisories RSS feed into local KB.

    Returns number of entries stored. Idempotent via ETag / dedupe.
    """
    con = _kb_con(db_path)

    row = con.execute(
        "SELECT etag, fetched_at FROM advisories_meta WHERE key='feed'"
    ).fetchone()
    etag = row[0] if row else None
    if not force and row and (time.time() - row[1]) < KEV_ETAG_TTL:
        return con.execute("SELECT COUNT(*) FROM advisories_entries").fetchone()[0]

    text, new_etag, final_url = _fetch(CISA_ADVISORIES_RSS, etag=etag)

    if text is None:
        return con.execute("SELECT COUNT(*) FROM advisories_entries").fetchone()[0]

    # Light RSS item extraction (stdlib only, avoid full XML to limit XXE surface)
    items = []
    pos = 0
    while True:
        i1 = text.find("<item>", pos)
        if i1 == -1:
            break
        i2 = text.find("</item>", i1)
        if i2 == -1:
            break
        items.append(text[i1:i2 + len("</item>")])
        pos = i2 + len("</item>")

    stored = 0
    for chunk in items[:KEV_MAX_ENTRIES]:
        title = _tag_value(chunk, "title")
        desc = _tag_value(chunk, "description")
        cve = _tag_value(chunk, "cve")
        url = _tag_value(chunk, "link")

        if not title and not desc:
            continue

        sha = _doc_sha256(chunk)
        con.execute(
            """INSERT OR IGNORE INTO advisories_entries
               (title, description, cve, source_url, doc_sha256, fetched_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (title, desc, cve, url, sha, time.time()),
        )
        stored += 1

    con.execute(
        """INSERT OR REPLACE INTO advisories_meta (key, etag, fetched_at)
           VALUES ('feed', ?, ?)""",
        (new_etag, time.time()),
    )
    con.commit()
    con.close()
    return stored


def _tag_value(chunk: str, tag: str) -> str:
    """Extract text between <tag> and </tag> from a chunk."""
    start = f"<{tag}>"
    end = f"</{tag}>"
    a = chunk.find(start)
    if a == -1:
        return ""
    b = chunk.find(end, a + len(start))
    if b == -1:
        return ""
    return chunk[a + len(start): b].strip()


# ── KB look-ups ─────────────────────────────────────────────────────────────

def search_kev(keyword: str, *, db_path: str = DEFAULT_KB_PATH) -> list[dict]:
    """Search KEV entries by keyword in CVE ID, vendor, product, or description."""
    con = _kb_con(db_path)
    like = f"%{keyword.lower()}%"
    rows = con.execute(
        """
        SELECT cve, vendor, product, date_added,
               short_description, known_exploited, reference_urls
        FROM kev_entries
        WHERE LOWER(cve) LIKE ? OR LOWER(vendor) LIKE ? OR LOWER(product) LIKE ?
           OR LOWER(short_description) LIKE ?
        """,
        (like, like, like, like),
    ).fetchall()
    con.close()
    return [
        {
            "cve": r[0],
            "vendor": r[1],
            "product": r[2],
            "date_added": r[3],
            "short_description": r[4],
            "known_exploited": bool(r[5]),
            "reference_urls": r[6],
        }
        for r in rows
    ]


def search_advisories(keyword: str, *, db_path: str = DEFAULT_KB_PATH) -> list[dict]:
    """Search advisories entries by keyword in title or description."""
    con = _kb_con(db_path)
    like = f"%{keyword.lower()}%"
    rows = con.execute(
        """
        SELECT title, description, cve, source_url
        FROM advisories_entries
        WHERE LOWER(title) LIKE ? OR LOWER(description) LIKE ?
        """,
        (like, like),
    ).fetchall()
    con.close()
    return [
        {
            "title": r[0],
            "description": r[1],
            "cve": r[2],
            "source_url": r[3],
        }
        for r in rows
    ]


def list_kev_meta(*, db_path: str = DEFAULT_KB_PATH) -> dict | None:
    """Return last KEV fetch metadata (etag, fetched_at, count)."""
    con = _kb_con(db_path)
    row = con.execute(
        "SELECT etag, fetched_at FROM kev_meta WHERE key='catalog'"
    ).fetchone()
    con.close()
    if not row:
        return None
    count_row = con.execute("SELECT COUNT(*) FROM kev_entries").fetchone()
    con.close()
    return {
        "etag": row[0],
        "fetched_at": row[1],
        "count": count_row[0] if count_row else 0,
    }


__all__ = [
    "fetch_kev",
    "fetch_advisories",
    "search_kev",
    "search_advisories",
    "list_kev_meta",
    "DEFAULT_KB_PATH",
]