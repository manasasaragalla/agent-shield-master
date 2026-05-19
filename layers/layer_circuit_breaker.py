# Layer — Cascading Failure Circuit Breaker
"""
OWASP Agentic AI 2026 — AA-06: Cascading Hallucinations / Cascading Failures

THREAT DESCRIPTION:
  In multi-step agentic pipelines, failures cascade. An attacker can:
  - Deliberately trigger tool errors to exhaust retries
  - Force fallback to less-secure execution paths
  - Cause retry storms that DDOS tool endpoints
  - Exploit "half-open" tool states after recovery

  Classic Chaos Engineering principle: "Failure in one microservice propagates unless
  explicitly circuit-broken."

WHAT THIS LAYER DOES:
  Implements the classic Circuit Breaker pattern (Martin Fowler) adapted for AI tool calls:

  CLOSED  → Normal operation. Failures tracked but tool calls allowed.
  OPEN    → Error rate exceeded threshold. ALL calls to this tool blocked.
             Agent cannot retry or loop. Hard stop.
  HALF-OPEN → After recovery_timeout, ONE probe call is allowed.
              If it succeeds → back to CLOSED.
              If it fails    → back to OPEN.

  Error rate window: rolling 60-second window.
  Threshold: > FAILURE_THRESHOLD failures in the window → OPEN.

PURPOSE: Prevents denial-of-service through retry storms and protects tool infrastructure
         from being overwhelmed by a hijacked agent in an error loop.
"""

import sqlite3
import json
from datetime import datetime, timezone, timedelta
from pathlib import Path

from layers.layer5_audit import log_event

# ── Config ──────────────────────────────────────────────────────────────────────

DB_PATH = Path("data/circuit_breaker.db")

FAILURE_THRESHOLD   = 3     # errors in window before OPEN
WINDOW_SECONDS      = 60    # rolling window for error counting
RECOVERY_TIMEOUT    = 30    # seconds before OPEN → HALF-OPEN transition
SUCCESS_THRESHOLD   = 1     # successes in HALF-OPEN before → CLOSED


# ── Database Setup ──────────────────────────────────────────────────────────────

def _get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS circuit_states (
            tool_name       TEXT PRIMARY KEY,
            state           TEXT NOT NULL DEFAULT 'CLOSED',
            failure_count   INTEGER NOT NULL DEFAULT 0,
            success_count   INTEGER NOT NULL DEFAULT 0,
            last_failure_at TEXT,
            last_opened_at  TEXT,
            last_closed_at  TEXT,
            total_opens     INTEGER NOT NULL DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS circuit_events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            tool_name   TEXT NOT NULL,
            event_type  TEXT NOT NULL,
            state_from  TEXT,
            state_to    TEXT,
            details     TEXT
        )
    """)
    conn.commit()
    return conn


def _ensure_tool(conn: sqlite3.Connection, tool_name: str) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO circuit_states (tool_name) VALUES (?)",
        (tool_name,)
    )
    conn.commit()


def _log_transition(conn: sqlite3.Connection, tool: str,
                     evt: str, from_s: str, to_s: str, detail: str = "") -> None:
    conn.execute("""
        INSERT INTO circuit_events (timestamp, tool_name, event_type, state_from, state_to, details)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (datetime.now(timezone.utc).isoformat(), tool, evt, from_s, to_s, detail))


def _count_recent_failures(conn: sqlite3.Connection, tool_name: str) -> int:
    since = (datetime.now(timezone.utc) - timedelta(seconds=WINDOW_SECONDS)).isoformat()
    row = conn.execute("""
        SELECT COUNT(*) FROM circuit_events
        WHERE tool_name=? AND event_type='FAILURE' AND timestamp > ?
    """, (tool_name, since)).fetchone()
    return row[0] if row else 0


# ── Core Public API ─────────────────────────────────────────────────────────────

def can_call(tool_name: str) -> dict:
    """
    Check if a tool call is permitted under the circuit breaker.

    Args:
        tool_name : Name of the tool the agent wants to call.

    Returns:
        dict with: allowed (bool), state (str), reason (str)
    """
    conn = _get_conn()
    _ensure_tool(conn, tool_name)
    row  = dict(conn.execute(
        "SELECT * FROM circuit_states WHERE tool_name=?", (tool_name,)
    ).fetchone())

    state = row["state"]
    now   = datetime.now(timezone.utc)

    # OPEN → check if recovery timeout passed → maybe HALF-OPEN
    if state == "OPEN":
        if row["last_opened_at"]:
            opened_at = datetime.fromisoformat(row["last_opened_at"])
            if (now - opened_at).total_seconds() >= RECOVERY_TIMEOUT:
                # Transition to HALF-OPEN
                conn.execute(
                    "UPDATE circuit_states SET state='HALF-OPEN' WHERE tool_name=?", (tool_name,)
                )
                _log_transition(conn, tool_name, "STATE_CHANGE", "OPEN", "HALF-OPEN",
                                "Recovery timeout elapsed — probing")
                conn.commit()
                conn.close()
                log_event("CIRCUIT_HALF_OPEN",
                          f"Circuit for {tool_name} entered HALF-OPEN state",
                          user_id="system", layer="CircuitBreaker",
                          details={"tool": tool_name})
                return {"allowed": True, "state": "HALF-OPEN",
                        "reason": "Probe call allowed in HALF-OPEN state"}
        conn.close()
        return {
            "allowed": False,
            "state":   "OPEN",
            "reason":  f"Circuit OPEN for {tool_name}: too many recent failures. Retry after {RECOVERY_TIMEOUT}s.",
        }

    conn.close()
    return {"allowed": True, "state": state, "reason": "Circuit closed or half-open probe"}


def record_result(tool_name: str, success: bool, error_detail: str = "") -> dict:
    """
    Record the result of a tool call and update circuit state.

    Args:
        tool_name    : Tool name.
        success      : True if call succeeded, False if it failed.
        error_detail : Optional error message for logging.

    Returns:
        Updated circuit state dict.
    """
    conn = _get_conn()
    _ensure_tool(conn, tool_name)
    row   = dict(conn.execute(
        "SELECT * FROM circuit_states WHERE tool_name=?", (tool_name,)
    ).fetchone())
    state = row["state"]
    now   = datetime.now(timezone.utc).isoformat()

    if success:
        _log_transition(conn, tool_name, "SUCCESS", state, state)
        if state == "HALF-OPEN":
            new_successes = row["success_count"] + 1
            if new_successes >= SUCCESS_THRESHOLD:
                # Transition HALF-OPEN → CLOSED
                conn.execute("""
                    UPDATE circuit_states SET state='CLOSED', failure_count=0,
                    success_count=0, last_closed_at=? WHERE tool_name=?
                """, (now, tool_name))
                _log_transition(conn, tool_name, "STATE_CHANGE", "HALF-OPEN", "CLOSED",
                                "Probe succeeded — circuit CLOSED")
                log_event("CIRCUIT_CLOSED", f"Circuit for {tool_name} CLOSED (recovered)",
                          user_id="system", layer="CircuitBreaker",
                          details={"tool": tool_name})
            else:
                conn.execute("""
                    UPDATE circuit_states SET success_count=success_count+1 WHERE tool_name=?
                """, (tool_name,))
        else:
            conn.execute("""
                UPDATE circuit_states SET failure_count=0, success_count=success_count+1
                WHERE tool_name=?
            """, (tool_name,))
    else:
        # Failure
        _log_transition(conn, tool_name, "FAILURE", state, state, error_detail)
        conn.execute("""
            UPDATE circuit_states SET failure_count=failure_count+1, last_failure_at=?
            WHERE tool_name=?
        """, (now, tool_name))

        recent_failures = _count_recent_failures(conn, tool_name)

        if state in ("CLOSED", "HALF-OPEN") and recent_failures >= FAILURE_THRESHOLD:
            conn.execute("""
                UPDATE circuit_states SET state='OPEN', last_opened_at=?, total_opens=total_opens+1,
                success_count=0 WHERE tool_name=?
            """, (now, tool_name))
            _log_transition(conn, tool_name, "STATE_CHANGE", state, "OPEN",
                            f"Failure threshold reached: {recent_failures} failures in {WINDOW_SECONDS}s")
            log_event("CIRCUIT_OPEN",
                      f"🔴 Circuit OPENED for {tool_name}: {recent_failures} failures in {WINDOW_SECONDS}s",
                      user_id="system", layer="CircuitBreaker",
                      details={"tool": tool_name, "recent_failures": recent_failures})

    conn.commit()
    updated = dict(conn.execute(
        "SELECT * FROM circuit_states WHERE tool_name=?", (tool_name,)
    ).fetchone())
    conn.close()
    return updated


def get_all_circuits() -> list:
    """Return all circuit states for the dashboard status board."""
    conn = _get_conn()
    rows = conn.execute("SELECT * FROM circuit_states ORDER BY tool_name").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_circuit_events(limit: int = 50) -> list:
    conn = _get_conn()
    rows = conn.execute(
        "SELECT * FROM circuit_events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_circuit_stats() -> dict:
    conn = _get_conn()
    all_c   = conn.execute("SELECT * FROM circuit_states").fetchall()
    open_c  = sum(1 for r in all_c if r["state"] == "OPEN")
    total   = conn.execute("SELECT COUNT(*) FROM circuit_events WHERE event_type='FAILURE'").fetchone()[0]
    opens   = conn.execute("SELECT SUM(total_opens) FROM circuit_states").fetchone()[0] or 0
    conn.close()
    return {
        "total_circuits":   len(all_c),
        "open_circuits":    open_c,
        "total_failures":   total,
        "total_opens":      opens,
    }


def reset_circuit(tool_name: str) -> None:
    """Manually reset a circuit to CLOSED state (admin action)."""
    conn = _get_conn()
    _ensure_tool(conn, tool_name)
    now = datetime.now(timezone.utc).isoformat()
    conn.execute("""
        UPDATE circuit_states SET state='CLOSED', failure_count=0, success_count=0,
        last_closed_at=? WHERE tool_name=?
    """, (now, tool_name))
    _log_transition(conn, tool_name, "MANUAL_RESET", "ANY", "CLOSED", "Admin manual reset")
    conn.commit()
    conn.close()
    log_event("CIRCUIT_RESET", f"Circuit for {tool_name} manually reset",
              user_id="admin", layer="CircuitBreaker",
              details={"tool": tool_name})


def reset_all_circuits() -> bool:
    """Manually reset ALL circuits to CLOSED state (global admin action)."""
    conn = _get_conn()
    now = datetime.now(timezone.utc).isoformat()
    conn.execute("""
        UPDATE circuit_states SET state='CLOSED', failure_count=0, success_count=0,
        last_closed_at=?
    """, (now,))
    # Log a single global event
    conn.execute("""
        INSERT INTO circuit_events (timestamp, tool_name, event_type, state_from, state_to, details)
        VALUES (?, 'ALL', 'GLOBAL_RESET', 'ANY', 'CLOSED', 'Global admin reset')
    """, (now,))
    conn.commit()
    conn.close()
    log_event("CIRCUIT_GLOBAL_RESET", "All tool circuits manually reset by administrator",
              user_id="admin", layer="CircuitBreaker")
    return True
