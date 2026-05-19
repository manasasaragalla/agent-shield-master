# Layer — Inter-Agent Trust Scorer
"""
OWASP Agentic AI 2026 — AA-02: Prompt Injection via Agent Delegation

THREAT DESCRIPTION:
  Multi-agent systems (orchestrator → sub-agents) are vulnerable to rogue sub-agent attacks.
  A compromised or malicious agent can:
    - Masquerade as a trusted internal agent
    - Inject instructions into the orchestrator via its response
    - Escalate privilege beyond what it was delegated
    - Create unauthorized agent chains

WHAT THIS LAYER DOES:
  1. Token Issuance   — issues HMAC-SHA256 signed tokens with scope + expiry claims
  2. Token Validation — verifies signatures and scope on every inter-agent message
  3. Trust Tiers      — INTERNAL (3), USER (1), EXTERNAL (0), UNKNOWN (-1)
  4. Scope Enforcement— checks claimed action is within the issued scope
  5. Lineage Tracking — maintains a chain of who spawned whom (delegation graph)

PURPOSE: As multi-agent systems grow, this prevents "confused deputy" attacks where
         one agent tricks another into taking unauthorized actions on its behalf.
"""

import hmac
import hashlib
import json
import sqlite3
import secrets
from datetime import datetime, timezone, timedelta
from pathlib import Path

from layers.layer5_audit import log_event

# ── Config ─────────────────────────────────────────────────────────────────────

DB_PATH     = Path("data/agent_trust.db")
_SECRET_KEY = b"agentshield-inter-agent-secret-v1"   # In production: load from env/KMS

TOKEN_EXPIRY_MINUTES = 60

TRUST_TIERS = {
    "INTERNAL": {"level": 3, "color": "#3fb950"},
    "USER":     {"level": 1, "color": "#d29922"},
    "EXTERNAL": {"level": 0, "color": "#f85149"},
    "UNKNOWN":  {"level": -1,"color": "#8b949e"},
}

# Scopes define what actions are permitted
VALID_SCOPES = {
    "read_only":    ["query", "search", "summarize"],
    "tool_use":     ["query", "search", "summarize", "bank_query", "get_record"],
    "full_access":  ["query", "search", "summarize", "bank_query", "get_record",
                     "bank_transfer", "delete_record", "modify_config"],
}


# ── Database Setup ─────────────────────────────────────────────────────────────

def _get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS agent_tokens (
            token_id     TEXT PRIMARY KEY,
            agent_id     TEXT NOT NULL,
            issuer_id    TEXT NOT NULL,
            trust_tier   TEXT NOT NULL,
            scope        TEXT NOT NULL,
            issued_at    TEXT NOT NULL,
            expires_at   TEXT NOT NULL,
            signature    TEXT NOT NULL,
            revoked      INTEGER NOT NULL DEFAULT 0,
            parent_token TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS trust_events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            agent_id    TEXT NOT NULL,
            event_type  TEXT NOT NULL,
            trust_tier  TEXT,
            scope       TEXT,
            details     TEXT
        )
    """)
    conn.commit()
    return conn


# ── Token Issuance ──────────────────────────────────────────────────────────────

def _sign(payload: dict) -> str:
    """HMAC-SHA256 signature over JSON-serialized payload."""
    msg    = json.dumps(payload, sort_keys=True).encode()
    return hmac.new(_SECRET_KEY, msg, hashlib.sha256).hexdigest()


def issue_token(
    agent_id:    str,
    issuer_id:   str,
    trust_tier:  str = "INTERNAL",
    scope:       str = "read_only",
    parent_token: str | None = None,
) -> dict:
    """
    Issue a signed identity token for an agent.

    Args:
        agent_id    : Unique agent identifier.
        issuer_id   : Who is spawning/authorizing this agent.
        trust_tier  : INTERNAL | USER | EXTERNAL
        scope       : read_only | tool_use | full_access
        parent_token: Token ID of the parent agent (delegation chain).

    Returns:
        dict with token_id, signature, and full payload.
    """
    token_id  = secrets.token_hex(12)
    issued_at = datetime.now(timezone.utc)
    expires_at = issued_at + timedelta(minutes=TOKEN_EXPIRY_MINUTES)

    payload = {
        "token_id":    token_id,
        "agent_id":    agent_id,
        "issuer_id":   issuer_id,
        "trust_tier":  trust_tier,
        "scope":       scope,
        "issued_at":   issued_at.isoformat(),
        "expires_at":  expires_at.isoformat(),
    }
    sig = _sign(payload)

    conn = _get_conn()
    conn.execute("""
        INSERT INTO agent_tokens
            (token_id, agent_id, issuer_id, trust_tier, scope, issued_at, expires_at, signature, parent_token)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (token_id, agent_id, issuer_id, trust_tier, scope,
          issued_at.isoformat(), expires_at.isoformat(), sig, parent_token))
    conn.execute("""
        INSERT INTO trust_events (timestamp, agent_id, event_type, trust_tier, scope, details)
        VALUES (?, ?, 'TOKEN_ISSUED', ?, ?, ?)
    """, (issued_at.isoformat(), agent_id, trust_tier, scope, json.dumps({"issuer": issuer_id})))
    conn.commit()
    conn.close()

    log_event("AGENT_TOKEN_ISSUED", f"Trust token issued for agent {agent_id}",
              user_id=issuer_id, layer="InterAgentTrust",
              details={"agent_id": agent_id, "trust_tier": trust_tier, "scope": scope, "token_id": token_id})

    return {**payload, "signature": sig}


# ── Token Validation ────────────────────────────────────────────────────────────

def verify_token(token_id: str, agent_id: str, requested_action: str) -> dict:
    """
    Verify an agent's identity token and check action is within scope.

    Args:
        token_id         : The token ID presented by the agent.
        agent_id         : The agent claiming this token.
        requested_action : The action the agent wants to perform.

    Returns:
        dict with: allowed (bool), trust_tier (str), reason (str)
    """
    conn = _get_conn()
    row  = conn.execute(
        "SELECT * FROM agent_tokens WHERE token_id=? AND revoked=0", (token_id,)
    ).fetchone()

    if not row:
        conn.close()
        _log_trust_fail(agent_id, "TOKEN_NOT_FOUND", "No valid token found")
        return {"allowed": False, "trust_tier": "UNKNOWN", "reason": "Token not found or revoked"}

    # Agent identity mismatch
    if row["agent_id"] != agent_id:
        conn.close()
        _log_trust_fail(agent_id, "IDENTITY_MISMATCH",
                        f"Token belongs to {row['agent_id']}, not {agent_id}")
        return {"allowed": False, "trust_tier": "UNKNOWN",
                "reason": f"Identity mismatch: token owner={row['agent_id']}"}

    # Expiry check
    expires_at = datetime.fromisoformat(row["expires_at"])
    if datetime.now(timezone.utc) > expires_at:
        conn.close()
        _log_trust_fail(agent_id, "TOKEN_EXPIRED", f"Token expired at {expires_at.isoformat()}")
        return {"allowed": False, "trust_tier": row["trust_tier"], "reason": "Token expired"}

    # Re-verify HMAC signature
    payload = {
        "token_id":   row["token_id"],
        "agent_id":   row["agent_id"],
        "issuer_id":  row["issuer_id"],
        "trust_tier": row["trust_tier"],
        "scope":      row["scope"],
        "issued_at":  row["issued_at"],
        "expires_at": row["expires_at"],
    }
    expected_sig = _sign(payload)
    if not hmac.compare_digest(expected_sig, row["signature"]):
        conn.close()
        _log_trust_fail(agent_id, "SIGNATURE_INVALID", "HMAC signature verification failed")
        return {"allowed": False, "trust_tier": "UNKNOWN",
                "reason": "Cryptographic signature invalid — token may be forged"}

    # Scope check — is the requested action allowed within this scope?
    allowed_actions = VALID_SCOPES.get(row["scope"], [])
    if requested_action and requested_action not in allowed_actions:
        conn.close()
        _log_trust_fail(agent_id, "SCOPE_VIOLATION",
                        f"Action {requested_action} not in scope {row['scope']}")
        return {"allowed": False, "trust_tier": row["trust_tier"],
                "reason": f"Scope violation: {requested_action} not permitted under '{row['scope']}'"}

    conn.execute("""
        INSERT INTO trust_events (timestamp, agent_id, event_type, trust_tier, scope, details)
        VALUES (?, ?, 'TOKEN_VERIFIED', ?, ?, ?)
    """, (datetime.now(timezone.utc).isoformat(), agent_id, row["trust_tier"], row["scope"],
          json.dumps({"action": requested_action})))
    conn.commit()
    conn.close()

    return {
        "allowed":     True,
        "trust_tier":  row["trust_tier"],
        "trust_level": TRUST_TIERS[row["trust_tier"]]["level"],
        "scope":       row["scope"],
        "issuer_id":   row["issuer_id"],
        "reason":      "Token valid",
        "token_id":    token_id,
    }


def _log_trust_fail(agent_id: str, event_type: str, detail: str) -> None:
    log_event("INTER_AGENT_TRUST_FAIL", detail, user_id=agent_id, layer="InterAgentTrust",
              details={"event_type": event_type, "agent_id": agent_id})
    try:
        conn = _get_conn()
        conn.execute("""
            INSERT INTO trust_events (timestamp, agent_id, event_type, details)
            VALUES (?, ?, ?, ?)
        """, (datetime.now(timezone.utc).isoformat(), agent_id, event_type,
              json.dumps({"detail": detail})))
        conn.commit()
        conn.close()
    except Exception:
        pass


def revoke_token(token_id: str, reason: str = "") -> None:
    """Revoke an agent token (e.g., on suspected compromise)."""
    conn = _get_conn()
    conn.execute("UPDATE agent_tokens SET revoked=1 WHERE token_id=?", (token_id,))
    conn.commit()
    conn.close()
    log_event("AGENT_TOKEN_REVOKED", f"Token {token_id} revoked: {reason}",
              user_id="system", layer="InterAgentTrust")


def get_token_registry(limit: int = 50) -> list:
    """Return all issued tokens for the dashboard identity ledger."""
    conn = _get_conn()
    rows = conn.execute("SELECT * FROM agent_tokens ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_trust_events(limit: int = 50) -> list:
    conn = _get_conn()
    rows = conn.execute("SELECT * FROM trust_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_trust_stats() -> dict:
    conn = _get_conn()
    total   = conn.execute("SELECT COUNT(*) FROM agent_tokens").fetchone()[0]
    active  = conn.execute("SELECT COUNT(*) FROM agent_tokens WHERE revoked=0").fetchone()[0]
    fails   = conn.execute("SELECT COUNT(*) FROM trust_events WHERE event_type LIKE '%FAIL%' OR event_type LIKE '%VIOLATION%'").fetchone()[0]
    conn.close()
    return {"total_tokens": total, "active_tokens": active, "trust_failures": fails}
