"""Deterministic authorization gate — the LLM never authorizes.

decide(action, target) -> ALLOW | NEEDS_APPROVAL | DENY (default DENY)

Rules, in order:
  1. Kill-switch file checked before any active step.
  2. Cooldown lockout (SQLite).
  3. Quota per (action, target) within a 1-hour window (SQLite).
  4. Action-specific rule sets:
       fetch_public  — https GET to exact hosts in config/sources.toml only;
                       no userinfo; no private/loopback/link-local IP literals;
                       redirects are followed manually and re-checked per hop.
       active_lab    — literal 127.0.0.1 or ::1 only, port in config/scope.toml;
                       hostnames, userinfo, alternate IP encodings, IPv4-mapped
                       IPv6 and out-of-scope ports are DENIED; always
                       NEEDS_APPROVAL even when structurally valid.
       anything else — DENY.

Audit trail: hash-chained rows in the `gate_audit` table (each row's
parent_hash = sha256(prev_parent:action:target:params_hash:outcome)[:9]).
The router's pre-existing `audit` table is left completely untouched —
the chain lives in its own table so old databases migrate idempotently
and no rows are ever lost.  `verify_audit_chain()` detects tampering.

Approvals are hash-bound to (action, target, params), single-use, expire
after 10 minutes, and may only be issued from a TTY.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import sqlite3
import time
from urllib.parse import urlparse

ALLOW = "ALLOW"
NEEDS_APPROVAL = "NEEDS_APPROVAL"
DENY = "DENY"

# Kill-switch file (touch this file to halt every active step).
KILL_SWITCH_FILE = os.environ.get(
    "SOCDESK_KILL_SWITCH",
    os.path.join(os.path.dirname(__file__), "..", "config", "KILL_SWITCH"),
)

# Sources / lab scope config.
_SOURCES_TOML = os.path.join(os.path.dirname(__file__), "..", "config", "sources.toml")
_SCOPE_TOML = os.path.join(os.path.dirname(__file__), "..", "config", "scope.toml")

APPROVAL_TTL = 600          # 10 minutes
QUOTA_LIMIT = 30            # allows per (action, target) per window
QUOTA_WINDOW = 3600.0       # 1 hour
COOLDOWN_SECONDS = 60.0

GENESIS = "0" * 9           # parent hash of the first chain row

_SCHEMA = """
CREATE TABLE IF NOT EXISTS gate_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    parent_hash TEXT NOT NULL,
    outcome TEXT NOT NULL,
    ttysig TEXT
);

CREATE TABLE IF NOT EXISTS approvals (
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    issued_at REAL NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (action, target, params_hash)
);

CREATE TABLE IF NOT EXISTS quota (
    key TEXT PRIMARY KEY,
    count INTEGER NOT NULL DEFAULT 0,
    first_ts REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS cooldown (
    key TEXT PRIMARY KEY,
    until REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS system (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class Gate:
    """Stateful, deterministic gate. Open once per CLI invocation."""

    def __init__(self, db_path: str = "socdesk.db", kill_switch_file: str | None = None):
        self.db_path = db_path
        self.con = sqlite3.connect(db_path)
        self.con.executescript(_SCHEMA)
        self.con.commit()
        # Idempotent by construction: CREATE TABLE IF NOT EXISTS above never
        # touches a pre-existing `audit` (router) table or its rows.  Nothing
        # is dropped, renamed or rewritten — old DBs just gain new tables.
        self.kill_switch_file = kill_switch_file or KILL_SWITCH_FILE
        self._allowed_fetch_hosts = self._load_allowed_fetch_hosts()
        self._lab_scope = self._load_lab_scope()

    # ── Config loaders ──────────────────────────────────────────────────

    @staticmethod
    def _load_toml(path: str) -> dict:
        try:
            import tomllib
            with open(path, "rb") as f:
                return tomllib.load(f)
        except FileNotFoundError:
            return {}
        except Exception:
            return {}

    def _load_allowed_fetch_hosts(self) -> set[str]:
        data = self._load_toml(_SOURCES_TOML)
        return {
            str(e.get("host", "")).lower()
            for e in data.get("fetch_public", [])
            if e.get("host")
        }

    def _load_lab_scope(self) -> dict[str, list[int]]:
        data = self._load_toml(_SCOPE_TOML)
        return {
            str(e.get("host", "")): [int(p) for p in e.get("ports", [])]
            for e in data.get("active_lab", [])
            if e.get("host")
        }

    # ── Hash helpers ────────────────────────────────────────────────────

    @staticmethod
    def _hash9(s: str) -> str:
        return hashlib.sha256(s.encode()).hexdigest()[:9]

    @staticmethod
    def params_hash(params: dict | None) -> str:
        """Stable hash binding an approval/audit row to its exact params."""
        if not params:
            return "{}"
        canon = json.dumps(params, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canon.encode()).hexdigest()

    @staticmethod
    def _approval_token(action: str, target: str, params_hash: str, issued_at: float) -> str:
        return hashlib.sha256(
            f"{action}:{target}:{params_hash}:{issued_at}".encode()
        ).hexdigest()

    # ── Audit chain ─────────────────────────────────────────────────────

    def _chain_head(self) -> str:
        row = self.con.execute(
            "SELECT parent_hash FROM gate_audit ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else GENESIS

    def record(self, action: str, target: str, params: dict | None, outcome: str):
        """Append a hash-chained audit row (public: jarvis uses this too)."""
        params_hash = self.params_hash(params)
        parent = self._chain_head()
        row_hash = self._hash9(f"{parent}:{action}:{target}:{params_hash}:{outcome}")
        self.con.execute(
            "INSERT INTO gate_audit (ts, action, target, params_hash, parent_hash, outcome, ttysig)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()),
                action,
                target,
                params_hash,
                row_hash,
                outcome,
                self._ttysig(),
            ),
        )
        self.con.commit()
        return row_hash

    def verify_audit_chain(self) -> tuple[bool, int | None]:
        """Walk the chain; return (ok, first_bad_id).

        Each row's parent_hash must equal sha256(prev_parent : action : target
        : params_hash : outcome) where prev_parent starts at GENESIS.
        """
        rows = self.con.execute(
            "SELECT id, action, target, params_hash, parent_hash, outcome"
            " FROM gate_audit ORDER BY id"
        ).fetchall()
        expected_parent = GENESIS
        for row_id, action, target, params_hash, parent_hash, outcome in rows:
            expected = self._hash9(
                f"{expected_parent}:{action}:{target}:{params_hash}:{outcome}"
            )
            if parent_hash != expected:
                return False, row_id
            expected_parent = parent_hash
        return True, None

    def audit_tail(self, limit: int = 10) -> list[dict]:
        rows = self.con.execute(
            "SELECT ts, action, target, outcome FROM gate_audit ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {"ts": r[0], "action": r[1], "target": r[2], "outcome": r[3]}
            for r in rows
        ]

    @staticmethod
    def _ttysig() -> str:
        return hashlib.sha256(f"{os.getpid()}:{os.getppid()}".encode()).hexdigest()

    # ── Kill switch / quota / cooldown ───────────────────────────────────

    def kill_switch_on(self) -> bool:
        """Kill-switch FILE checked before active steps (db flag also honored)."""
        if os.path.exists(self.kill_switch_file):
            return True
        row = self.con.execute(
            "SELECT value FROM system WHERE key='kill_switch'"
        ).fetchone()
        return row is not None and row[0] == "1"

    def set_kill_switch(self, on: bool = True):
        self.con.execute(
            "INSERT OR REPLACE INTO system (key, value) VALUES ('kill_switch', ?)",
            ("1" if on else "0",),
        )
        self.con.commit()

    def _over_quota(self, key: str) -> bool:
        row = self.con.execute(
            "SELECT count, first_ts FROM quota WHERE key=?", (key,)
        ).fetchone()
        if row is None:
            return False
        count, first_ts = row
        if time.time() - first_ts > QUOTA_WINDOW:
            self.con.execute("DELETE FROM quota WHERE key=?", (key,))
            self.con.commit()
            return False
        return count >= QUOTA_LIMIT

    def _bump_quota(self, key: str):
        row = self.con.execute(
            "SELECT count FROM quota WHERE key=?", (key,)
        ).fetchone()
        if row is None:
            self.con.execute(
                "INSERT INTO quota (key, count, first_ts) VALUES (?, 1, ?)",
                (key, time.time()),
            )
        else:
            self.con.execute(
                "UPDATE quota SET count = count + 1 WHERE key=?", (key,)
            )
        self.con.commit()

    def _start_cooldown(self, key: str):
        self.con.execute(
            "INSERT OR REPLACE INTO cooldown (key, until) VALUES (?, ?)",
            (key, time.time() + COOLDOWN_SECONDS),
        )
        self.con.commit()

    def _in_cooldown(self, key: str) -> bool:
        row = self.con.execute(
            "SELECT until FROM cooldown WHERE key=?", (key,)
        ).fetchone()
        return bool(row and time.time() < row[0])

    def quota_state(self) -> list[dict]:
        rows = self.con.execute(
            "SELECT key, count, first_ts FROM quota ORDER BY key"
        ).fetchall()
        return [{"key": r[0], "count": r[1], "first_ts": r[2]} for r in rows]

    # ── Core decision ───────────────────────────────────────────────────

    def decide(self, action: str, target: str, **params) -> str:
        """ALLOW | NEEDS_APPROVAL | DENY for (action, target, params). Default DENY."""
        key = f"{action}|{target}"

        # 1. Kill switch — checked before any active step.
        if action == "active_lab" and self.kill_switch_on():
            self.record(action, target, params, "denied_kill_switch")
            return DENY

        # 2. Cooldown lockout.
        if self._in_cooldown(key):
            self.record(action, target, params, "denied_cooldown")
            return DENY

        # 3. Quota (only ALLOW outcomes consume quota).
        if self._over_quota(key):
            self._start_cooldown(key)
            self.record(action, target, params, "denied_quota")
            return DENY

        # 4. Action-specific rules. Unknown action => DENY (default deny).
        if action == "fetch_public":
            outcome = self._check_fetch_public(target)
        elif action == "active_lab":
            outcome = self.validate_active_lab(target)
        else:
            outcome = DENY

        self.record(action, target, params, outcome.lower())
        if outcome == ALLOW:
            self._bump_quota(key)
        return outcome

    # ── fetch_public rules ──────────────────────────────────────────────

    def _check_fetch_public(self, url_str: str) -> str:
        """https GET to exact allowlisted hosts; no userinfo; no private IPs."""
        try:
            p = urlparse(url_str)
        except Exception:
            return DENY

        if p.scheme.lower() != "https":        # https only, no exceptions
            return DENY
        if not p.hostname:
            return DENY
        if p.username or p.password:           # reject userinfo tricks
            return DENY

        host = p.hostname.lower()
        if host not in self._allowed_fetch_hosts:
            return DENY

        # An allowlisted host should be a hostname (www.cisa.gov).  If it
        # parses as an IP literal at all, deny — IPs are never in the
        # allowlist and IP literals are how bypass attempts arrive.
        try:
            ipaddress.ip_address(host)
            return DENY
        except ValueError:
            pass  # plain hostname — allowlist membership already checked

        return ALLOW

    # ── active_lab rules ────────────────────────────────────────────────

    def validate_active_lab(self, target: str) -> str:
        """Literal 127.0.0.1/::1 + scoped port only; always NEEDS_APPROVAL.

        Rejects hostnames (incl. localhost and localhost.evil.com), userinfo,
        alternate IP encodings (127.1, decimal, hex, IPv4-mapped IPv6) and
        any port not listed in config/scope.toml.  Redirects are never
        followed by the lab client, so redirect-based bypasses cannot occur.
        """
        try:
            p = urlparse(target)
        except Exception:
            return DENY

        if p.scheme.lower() not in ("http", "https"):
            return DENY
        if not p.hostname:
            return DENY
        if p.username or p.password:
            return DENY

        host = p.hostname
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return DENY                          # hostnames and weird encodings rejected

        if addr != ipaddress.ip_address("127.0.0.1") and addr != ipaddress.ip_address("::1"):
            return DENY                          # only the two loopback literals
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return DENY

        try:
            port = p.port
        except ValueError:
            return DENY                          # malformed port like 3000abc
        if port is None:
            port = 443 if p.scheme.lower() == "https" else 80

        scoped_ports = self._lab_scope.get(host, [])
        if port not in scoped_ports:
            return DENY

        return NEEDS_APPROVAL                    # valid target still needs approval

    # ── Approvals ───────────────────────────────────────────────────────

    def issue_approval(
        self,
        action: str,
        target: str,
        *,
        params: dict | None = None,
        tty: bool = False,
        ttl: int = APPROVAL_TTL,
    ) -> str | None:
        """Single-use, hash-bound approval token.  TTY only; None if refused."""
        if not tty:
            return None
        if action == "active_lab" and self.kill_switch_on():
            return None
        # Active-lab approvals are only ever issued for structurally valid,
        # in-scope targets — the gate re-validates before each run anyway.
        if action == "active_lab" and self.validate_active_lab(target) != NEEDS_APPROVAL:
            return None

        params_hash = self.params_hash(params)
        issued_at = time.time()
        token = self._approval_token(action, target, params_hash, issued_at)
        self.con.execute(
            "INSERT OR REPLACE INTO approvals (action, target, params_hash, issued_at, used)"
            " VALUES (?, ?, ?, ?, 0)",
            (action, target, params_hash, issued_at),
        )
        self.con.commit()
        self.record("approval_issued", target, {"action": action, "ttl": ttl}, "ok")
        return token

    def consume_approval(self, token: str, action: str, target: str,
                         params: dict | None = None) -> bool:
        """Burn a single-use token bound to (action, target, params).

        Validate first (row exists, not used, not expired, token matches),
        then burn atomically with `UPDATE ... WHERE used=0` + rowcount check,
        so a token can never be consumed twice. Returns False if already used,
        expired (TTL), or bound to something else (wrong target/checks/token).
        """
        params_hash = self.params_hash(params)
        row = self.con.execute(
            "SELECT issued_at, used FROM approvals"
            " WHERE action=? AND target=? AND params_hash=?",
            (action, target, params_hash),
        ).fetchone()
        if row is None:
            return False
        issued_at, used = row
        if used:
            return False
        if time.time() - issued_at > APPROVAL_TTL:
            self.con.execute(
                "UPDATE approvals SET used=1 WHERE action=? AND target=? AND params_hash=?",
                (action, target, params_hash),
            )
            self.con.commit()
            return False
        expected = self._approval_token(action, target, params_hash, issued_at)
        if expected != token:
            return False
        cur = self.con.execute(
            "UPDATE approvals SET used=1"
            " WHERE action=? AND target=? AND params_hash=? AND used=0",
            (action, target, params_hash),
        )
        self.con.commit()
        if cur.rowcount != 1:
            return False
        self.record("approval_consumed", target, {"action": action}, "ok")
        return True

    def pending_approvals(self) -> list[dict]:
        rows = self.con.execute(
            "SELECT action, target, issued_at FROM approvals WHERE used=0"
            " ORDER BY issued_at DESC"
        ).fetchall()
        now = time.time()
        return [
            {"action": r[0], "target": r[1], "issued_at": r[2],
             "expired": now - r[2] > APPROVAL_TTL}
            for r in rows
        ]

    # ── Misc ────────────────────────────────────────────────────────────

    def close(self):
        self.con.close()


# ── Module-level convenience ─────────────────────────────────────────────

_default: Gate | None = None


def default_gate() -> Gate:
    global _default
    if _default is None:
        _default = Gate()
    return _default


def decide(action: str, target: str, **params) -> str:
    return default_gate().decide(action, target, **params)


__all__ = [
    "ALLOW", "NEEDS_APPROVAL", "DENY",
    "Gate", "decide", "default_gate", "KILL_SWITCH_FILE",
]