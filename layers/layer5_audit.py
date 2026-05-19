# Layer 5 — Tamper-Proof Hash-Chained Audit Log
"""
Each log entry stores:
  - timestamp, event_type, user_id, layer, action, details (JSON)
  - prev_hash: hash of the previous entry
  - entry_hash: SHA-256(prev_hash + timestamp + event_type + action + details)

Any tampering with any entry breaks the chain — detectable instantly.
"""

import sqlite3
import hashlib
import json
import os
from datetime import datetime, timezone

from config import AUDIT_DB_PATH


# ── DB Initialization ─────────────────────────────────────────────────────────

def _init_db():
    """Create the audit_log table if it doesn't exist."""
    os.makedirs(os.path.dirname(AUDIT_DB_PATH), exist_ok=True)
    conn = sqlite3.connect(AUDIT_DB_PATH)
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS audit_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT    NOT NULL,
            event_type  TEXT    NOT NULL,
            user_id     TEXT    NOT NULL DEFAULT 'unknown',
            layer       TEXT    NOT NULL DEFAULT 'system',
            action      TEXT    NOT NULL,
            details     TEXT    NOT NULL DEFAULT '{}',
            entry_hash  TEXT    NOT NULL,
            prev_hash   TEXT    NOT NULL
        )
    ''')
    conn.commit()
    conn.close()


def _get_last_hash() -> str:
    """Retrieve the hash of the most recent log entry (or 'GENESIS' if empty)."""
    conn = sqlite3.connect(AUDIT_DB_PATH)
    c = conn.cursor()
    c.execute("SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
    row = c.fetchone()
    conn.close()
    return row[0] if row else "GENESIS"


# ── Core Logging Function ─────────────────────────────────────────────────────

def log_event(
    event_type: str,
    action: str,
    user_id: str = "unknown",
    layer: str = "system",
    details: dict = None,
) -> str:
    """
    Write a tamper-proof entry to the audit log.
    Returns the entry_hash of the written entry.
    """
    _init_db()
    prev_hash = _get_last_hash()
    timestamp = datetime.now(timezone.utc).isoformat()
    details_str = json.dumps(details or {}, ensure_ascii=False)

    # Construct raw string to hash
    raw = f"{prev_hash}{timestamp}{event_type}{action}{details_str}"
    entry_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()

    conn = sqlite3.connect(AUDIT_DB_PATH)
    c = conn.cursor()
    c.execute(
        """INSERT INTO audit_log
               (timestamp, event_type, user_id, layer, action, details, entry_hash, prev_hash)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (timestamp, event_type, user_id, layer, action, details_str, entry_hash, prev_hash),
    )
    conn.commit()
    conn.close()
    return entry_hash


# ── Chain Verification ────────────────────────────────────────────────────────

def verify_chain() -> tuple[bool, int | None]:
    """
    Re-compute every hash in the chain and compare.
    Returns (True, None) if intact, (False, broken_entry_id) if tampered.
    """
    _init_db()
    conn = sqlite3.connect(AUDIT_DB_PATH)
    c = conn.cursor()
    c.execute(
        "SELECT id, timestamp, event_type, action, details, entry_hash, prev_hash "
        "FROM audit_log ORDER BY id ASC"
    )
    rows = c.fetchall()
    conn.close()

    prev_hash = "GENESIS"
    for row in rows:
        id_, timestamp, event_type, action, details, stored_entry_hash, stored_prev_hash = row

        # Verify chain linkage
        if stored_prev_hash != prev_hash:
            return False, id_

        # Verify entry hash
        raw = f"{stored_prev_hash}{timestamp}{event_type}{action}{details}"
        expected_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        if stored_entry_hash != expected_hash:
            return False, id_

        prev_hash = stored_entry_hash

    return True, None


# ── Query Functions ───────────────────────────────────────────────────────────

def get_recent_logs(limit: int = 100) -> list[dict]:
    """Return the N most recent log entries as list of dicts."""
    _init_db()
    conn = sqlite3.connect(AUDIT_DB_PATH)
    c = conn.cursor()
    c.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
    cols = [desc[0] for desc in c.description]
    rows = c.fetchall()
    conn.close()
    return [dict(zip(cols, row)) for row in rows]


def get_logs_by_user(user_id: str, limit: int = 50) -> list[dict]:
    """Return logs for a specific user."""
    _init_db()
    conn = sqlite3.connect(AUDIT_DB_PATH)
    c = conn.cursor()
    c.execute(
        "SELECT * FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT ?",
        (user_id, limit),
    )
    cols = [desc[0] for desc in c.description]
    rows = c.fetchall()
    conn.close()
    return [dict(zip(cols, row)) for row in rows]


def get_log_stats() -> dict:
    """Return summary statistics for the audit dashboard."""
    _init_db()
    conn = sqlite3.connect(AUDIT_DB_PATH)
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM audit_log")
    total = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM audit_log WHERE event_type LIKE '%BLOCKED%'")
    blocked = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM audit_log WHERE event_type LIKE '%PII%'")
    pii = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM audit_log WHERE event_type LIKE '%INJECTION%'")
    injection = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM audit_log WHERE event_type LIKE '%THREAT%'")
    threats = c.fetchone()[0]
    conn.close()
    return {
        "total_entries": total,
        "blocked_events": blocked,
        "pii_detections": pii,
        "injection_detections": injection,
        "threat_scores": threats,
    }


def purge_ledger():
    """Destructively clear the entire audit log (Force Clear)."""
    if os.path.exists(AUDIT_DB_PATH):
        try:
            os.remove(AUDIT_DB_PATH)
            # Re-init a fresh empty DB
            _init_db()
            log_event("SYSTEM_RESET", "Audit ledger purged by administrator", layer="AuditHub")
            return True
        except Exception:
            return False
    return False
