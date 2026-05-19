# Layer — Token Budget & Cost Governor
"""
OWASP Agentic AI 2026 — AA-07: Uncontrolled Resource Consumption
                        AA-08: Unexpected Side Effects

THREAT DESCRIPTION:
  A hijacked or runaway agent can:
  - Consume unlimited API tokens (denial of wallet attack)
  - Flood context windows to push safety instructions out of window
  - Use infinite retry loops after tool failures to exhaust rate limits
  - Execute expensive LLM calls in a tight loop to cause service disruption

WHAT THIS LAYER DOES:
  1. Per-Session Budget  — each session gets a fixed token budget (input + output)
  2. Window Flood Guard  — detects suspiciously large inputs (context stuffing)
  3. Budget Gauges       — real-time consumption tracking with burn rate
  4. Hard Stop           — blocks new requests when budget is exhausted
  5. Burn Rate Alert     — alerts when consumption velocity is abnormally high

PURPOSE: Resource exhaustion is a purely financial and operational concern that existing
         security layers don't address. This adds cost governance to security policy.
"""

import sqlite3
import json
from datetime import datetime, timezone, timedelta
from pathlib import Path

from layers.layer5_audit import log_event

# ── Config ──────────────────────────────────────────────────────────────────────

DB_PATH = Path("data/token_budget.db")

# Token limits per session
SESSION_TOKEN_BUDGET   = 50_000   # total tokens (in + out) per session
INPUT_FLOOD_THRESHOLD  = 4_000    # single input > this = flood attempt
OUTPUT_MAX_TOKENS      = 2_000    # refuse to process if expected output > this

# Burn rate: if session uses > this many tokens in 60 seconds → alert
BURN_RATE_ALERT_PER_MIN = 10_000

# Rough token estimator (GPT/Llama rule of thumb: 1 token ≈ 4 chars)
CHARS_PER_TOKEN = 4


# ── Helpers ─────────────────────────────────────────────────────────────────────

def _estimate_tokens(text: str) -> int:
    """Rough token count estimate without calling a tokenizer."""
    return max(1, len(text) // CHARS_PER_TOKEN)

def _get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS token_sessions (
            session_id    TEXT PRIMARY KEY,
            tokens_used   INTEGER NOT NULL DEFAULT 0,
            tokens_budget INTEGER NOT NULL,
            created_at    TEXT NOT NULL,
            last_activity TEXT NOT NULL,
            status        TEXT NOT NULL DEFAULT 'ACTIVE'
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS token_events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            session_id  TEXT NOT NULL,
            event_type  TEXT NOT NULL,
            tokens_in   INTEGER NOT NULL DEFAULT 0,
            tokens_out  INTEGER NOT NULL DEFAULT 0,
            total_cost  INTEGER NOT NULL DEFAULT 0,
            details     TEXT
        )
    """)
    conn.commit()
    return conn


def _ensure_session(conn: sqlite3.Connection, session_id: str) -> None:
    """Create session record if it doesn't exist."""
    existing = conn.execute(
        "SELECT session_id FROM token_sessions WHERE session_id=?", (session_id,)
    ).fetchone()
    if not existing:
        now = datetime.now(timezone.utc).isoformat()
        conn.execute("""
            INSERT INTO token_sessions (session_id, tokens_used, tokens_budget, created_at, last_activity)
            VALUES (?, 0, ?, ?, ?)
        """, (session_id, SESSION_TOKEN_BUDGET, now, now))
        conn.commit()


# ── Core Public API ─────────────────────────────────────────────────────────────

def check_input(text: str, session_id: str = "unknown") -> dict:
    """
    Check if an input can be processed within budget and is not a flood attempt.

    Args:
        text       : The user input text.
        session_id : Session identifier.

    Returns:
        dict with: allowed (bool), reason (str), estimated_tokens (int),
                   budget_remaining (int), budget_pct (float)
    """
    conn = _get_conn()
    _ensure_session(conn, session_id)

    estimated = _estimate_tokens(text)
    row       = conn.execute(
        "SELECT * FROM token_sessions WHERE session_id=?", (session_id,)
    ).fetchone()

    budget_used      = row["tokens_used"]
    budget_remaining = row["tokens_budget"] - budget_used
    budget_pct       = round(budget_used / row["tokens_budget"] * 100, 1)

    # Flood detection
    if estimated > INPUT_FLOOD_THRESHOLD:
        conn.close()
        log_event("TOKEN_FLOOD_BLOCKED",
                  f"Input too large: {estimated} estimated tokens > {INPUT_FLOOD_THRESHOLD} threshold",
                  user_id=session_id, layer="TokenBudget",
                  details={"estimated_tokens": estimated, "threshold": INPUT_FLOOD_THRESHOLD})
        return {
            "allowed":          False,
            "reason":           f"Input floods context window: {estimated} tokens > {INPUT_FLOOD_THRESHOLD} limit",
            "estimated_tokens": estimated,
            "budget_remaining": budget_remaining,
            "budget_pct":       budget_pct,
            "flood_detected":   True,
        }

    # Budget exhausted
    if row["status"] == "EXHAUSTED" or budget_remaining <= 0:
        conn.close()
        log_event("TOKEN_BUDGET_EXHAUSTED",
                  f"Session {session_id} token budget exhausted",
                  user_id=session_id, layer="TokenBudget",
                  details={"tokens_used": budget_used, "budget": row["tokens_budget"]})
        return {
            "allowed":          False,
            "reason":           f"Session token budget exhausted ({budget_used}/{row['tokens_budget']} tokens used)",
            "estimated_tokens": estimated,
            "budget_remaining": 0,
            "budget_pct":       100.0,
            "flood_detected":   False,
        }

    # Burn rate check (tokens used in last 60 seconds)
    minute_ago = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
    recent_total = conn.execute("""
        SELECT SUM(total_cost) FROM token_events
        WHERE session_id=? AND timestamp > ?
    """, (session_id, minute_ago)).fetchone()[0] or 0

    conn.close()

    high_burn = recent_total > BURN_RATE_ALERT_PER_MIN
    if high_burn:
        log_event("TOKEN_HIGH_BURN_RATE",
                  f"High token burn rate: {recent_total} tokens in last 60s",
                  user_id=session_id, layer="TokenBudget",
                  details={"recent_tokens": recent_total, "threshold": BURN_RATE_ALERT_PER_MIN})

    return {
        "allowed":          True,
        "reason":           "",
        "estimated_tokens": estimated,
        "budget_remaining": budget_remaining,
        "budget_pct":       budget_pct,
        "flood_detected":   False,
        "high_burn_rate":   high_burn,
        "recent_tokens_60s": recent_total,
    }


def record_usage(
    session_id: str,
    tokens_in:  int,
    tokens_out: int,
    event_type: str = "QUERY",
) -> dict:
    """
    Record actual token usage after a request completes.

    Returns: updated budget stats.
    """
    conn = _get_conn()
    _ensure_session(conn, session_id)
    total = tokens_in + tokens_out
    now   = datetime.now(timezone.utc).isoformat()

    conn.execute("""
        UPDATE token_sessions SET tokens_used=tokens_used+?, last_activity=? WHERE session_id=?
    """, (total, now, session_id))
    conn.execute("""
        INSERT INTO token_events (timestamp, session_id, event_type, tokens_in, tokens_out, total_cost)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (now, session_id, event_type, tokens_in, tokens_out, total))

    row = conn.execute(
        "SELECT * FROM token_sessions WHERE session_id=?", (session_id,)
    ).fetchone()

    if row["tokens_used"] >= row["tokens_budget"]:
        conn.execute("UPDATE token_sessions SET status='EXHAUSTED' WHERE session_id=?", (session_id,))

    conn.commit()
    conn.close()

    return {
        "tokens_used":      total,
        "total_session":    row["tokens_used"] + total,
        "budget":           row["tokens_budget"],
        "budget_pct":       round((row["tokens_used"] + total) / row["tokens_budget"] * 100, 1),
    }


def get_session_budget(session_id: str) -> dict:
    """Get budget stats for a session."""
    conn = _get_conn()
    _ensure_session(conn, session_id)
    row = conn.execute(
        "SELECT * FROM token_sessions WHERE session_id=?", (session_id,)
    ).fetchone()
    conn.close()
    if not row:
        return {}
    budget = row["tokens_budget"]
    used   = row["tokens_used"]
    return {
        "session_id":       session_id,
        "tokens_used":      used,
        "tokens_budget":    budget,
        "tokens_remaining": budget - used,
        "budget_pct":       round(used / budget * 100, 1),
        "status":           row["status"],
    }


def get_all_sessions() -> list:
    conn = _get_conn()
    rows = conn.execute(
        "SELECT * FROM token_sessions ORDER BY last_activity DESC"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_budget_stats() -> dict:
    conn = _get_conn()
    total_sessions = conn.execute("SELECT COUNT(*) FROM token_sessions").fetchone()[0]
    exhausted      = conn.execute(
        "SELECT COUNT(*) FROM token_sessions WHERE status='EXHAUSTED'"
    ).fetchone()[0]
    total_tokens   = conn.execute("SELECT SUM(tokens_used) FROM token_sessions").fetchone()[0] or 0
    flood_blocks   = conn.execute(
        "SELECT COUNT(*) FROM token_events WHERE event_type='FLOOD'"
    ).fetchone()[0]
    conn.close()
    return {
        "total_sessions":    total_sessions,
        "exhausted_sessions": exhausted,
        "total_tokens_used": total_tokens,
        "flood_blocks":      flood_blocks,
    }
