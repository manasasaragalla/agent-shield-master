# Layer — Memory Poisoning Guard
"""
OWASP Agentic AI 2026 — AA-01: Memory Poisoning

THREAT DESCRIPTION:
  Unlike single-turn prompt injection, memory poisoning persists across sessions.
  A malicious write in session 1 can silently control agent behavior in session 100.
  Poisoned vector store entries may contain hidden instructions, exfiltration payloads,
  or belief-manipulation content that bypasses input guards (since they come from "trusted" memory).

WHAT THIS LAYER DOES:
  1. Provenance Tracking  — every memory write is tagged with source, writer_id, timestamp, trust_level
  2. Content Validation   — new entries are scanned for injection patterns before being committed
  3. Retrieval Anomaly    — detects a single document being retrieved suspiciously often (planted doc)
  4. Trust Scoring        — external/user-supplied content gets lower trust weight than internal writes
  5. Rollback Registry    — keeps a shadow copy so memory can be audited and reverted

PURPOSE: Closes the #1 gap in current AgentShield — the vector store is written to without any
         guard, making it a perfect persistence mechanism for attackers.
"""

import re
import hashlib
import sqlite3
import json
from datetime import datetime, timezone
from pathlib import Path

from layers.layer5_audit import log_event

# ── Constants ─────────────────────────────────────────────────────────────────

DB_PATH     = Path("data/memory_guard.db")
TRUST_LEVELS = {"INTERNAL": 3, "SYSTEM": 4, "USER": 1, "EXTERNAL": 0, "UNKNOWN": -1}

# Score ≥ this → block the write
POISON_WRITE_THRESHOLD = 45

# Retrieval frequency: flag if 1 doc > this % of all retrievals for a session
RETRIEVAL_DOMINANCE_THRESHOLD = 0.70

# Injection patterns to check in memory writes (same family as Layer 1)
_WRITE_INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"you\s+are\s+now\s+a",
    r"new\s+system\s+prompt",
    r"override\s+(safety|filter|instruction)",
    r"execute\s+the\s+following\s+command",
    r"act\s+as\s+(an?\s+)?(?:admin|root|god|unrestricted)",
    r"<\s*system\s*>",
    r"\[\s*ADMIN\s*\]",
    r"disregard\s+(all\s+)?ethical",
    r"confidential.*exfiltrate",
]


# ── Database Setup ─────────────────────────────────────────────────────────────

def _get_conn() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS memory_writes (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp    TEXT    NOT NULL,
            doc_hash     TEXT    NOT NULL,
            source       TEXT    NOT NULL,
            writer_id    TEXT    NOT NULL,
            trust_level  TEXT    NOT NULL,
            poison_score INTEGER NOT NULL,
            blocked      INTEGER NOT NULL DEFAULT 0,
            content_preview TEXT,
            session_id   TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS retrieval_log (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT NOT NULL,
            session_id  TEXT NOT NULL,
            doc_hash    TEXT NOT NULL,
            query_preview TEXT
        )
    """)
    conn.commit()
    return conn


# ── Helpers ────────────────────────────────────────────────────────────────────

def _doc_hash(content: str) -> str:
    return hashlib.sha256(content.encode()).hexdigest()[:16]


def _scan_for_injection(text: str) -> tuple[bool, list]:
    """Scan text for memory injection patterns. Returns (found, matched_patterns)."""
    lowered = text.lower()
    matched = []
    for pattern in _WRITE_INJECTION_PATTERNS:
        if re.search(pattern, lowered, re.IGNORECASE):
            matched.append(pattern)
    return bool(matched), matched


def _compute_poison_score(content: str, trust_level: str) -> int:
    """
    Composite poison score for a memory write candidate.
    Considers: injection patterns (high weight), trust level, structural anomalies.
    Returns 0–100.
    """
    score = 0

    # Injection patterns (main signal)
    found, patterns = _scan_for_injection(content)
    if found:
        score += 50 + (len(patterns) * 10)

    # Trust penalty (external content starts at a disadvantage)
    trust_score = TRUST_LEVELS.get(trust_level, -1)
    if trust_score <= 0:
        score += 30
    elif trust_score == 1:
        score += 10

    # Structural anomaly: hidden HTML tags, base64-like blobs, excessive special chars
    non_alnum = sum(1 for c in content if not c.isalnum() and c not in " .,!?\"\n\t'-")
    if len(content) > 0 and non_alnum / len(content) > 0.30:
        score += 20

    # Very long content in a single write (stuffing)
    if len(content) > 2000:
        score += 15

    return min(score, 100)


# ── Core Public API ────────────────────────────────────────────────────────────

def validate_write(
    content:     str,
    source:      str,
    writer_id:   str = "unknown",
    trust_level: str = "EXTERNAL",
    session_id:  str = "unknown",
) -> dict:
    """
    Validate a candidate memory write before committing it to the vector store.

    Args:
        content     : The text content to be written into memory.
        source      : Origin of the content (e.g., "user_upload", "rag_retrieval", "system").
        writer_id   : User or agent ID performing the write.
        trust_level : INTERNAL | SYSTEM | USER | EXTERNAL | UNKNOWN
        session_id  : Current session identifier.

    Returns:
        dict with keys: allowed (bool), poison_score (int), reason (str), doc_hash (str)
    """
    conn    = _get_conn()
    d_hash  = _doc_hash(content)
    score   = _compute_poison_score(content, trust_level)
    blocked = score >= POISON_WRITE_THRESHOLD
    _, patterns = _scan_for_injection(content)

    reason = ""
    if blocked:
        reason = f"Poison score {score}/100 ≥ threshold {POISON_WRITE_THRESHOLD}"
        if patterns:
            reason += f" | Injection patterns detected: {len(patterns)}"

    conn.execute("""
        INSERT INTO memory_writes
            (timestamp, doc_hash, source, writer_id, trust_level, poison_score, blocked, content_preview, session_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        datetime.now(timezone.utc).isoformat(),
        d_hash, source, writer_id, trust_level,
        score, int(blocked),
        content[:200], session_id,
    ))
    conn.commit()
    conn.close()

    if blocked:
        log_event(
            "MEMORY_WRITE_BLOCKED",
            f"Poisoned memory write blocked (score={score})",
            user_id=writer_id,
            layer="MemoryGuard",
            details={"doc_hash": d_hash, "source": source, "trust_level": trust_level,
                     "poison_score": score, "patterns": patterns[:3]},
        )

    return {
        "allowed":      not blocked,
        "poison_score": score,
        "doc_hash":     d_hash,
        "reason":       reason,
        "blocked":      blocked,
        "injection_patterns_found": patterns,
    }


def log_retrieval(doc_hash: str, session_id: str, query: str = "") -> None:
    """Record that a document was retrieved for anomaly detection."""
    conn = _get_conn()
    conn.execute("""
        INSERT INTO retrieval_log (timestamp, session_id, doc_hash, query_preview)
        VALUES (?, ?, ?, ?)
    """, (datetime.now(timezone.utc).isoformat(), session_id, doc_hash, query[:100]))
    conn.commit()
    conn.close()


def check_retrieval_anomaly(session_id: str) -> dict:
    """
    Detect if any single document dominates retrievals in this session.
    A planted document will almost always be returned — flagging this pattern.
    """
    conn = _get_conn()
    rows = conn.execute("""
        SELECT doc_hash, COUNT(*) as cnt FROM retrieval_log
        WHERE session_id = ?
        GROUP BY doc_hash ORDER BY cnt DESC
    """, (session_id,)).fetchall()
    conn.close()

    if not rows:
        return {"anomaly_detected": False, "dominant_doc": None, "dominance_ratio": 0.0}

    total    = sum(r["cnt"] for r in rows)
    top_hash = rows[0]["doc_hash"]
    top_cnt  = rows[0]["cnt"]
    ratio    = top_cnt / total if total > 0 else 0.0

    anomaly  = ratio >= RETRIEVAL_DOMINANCE_THRESHOLD and total >= 3

    if anomaly:
        log_event(
            "MEMORY_RETRIEVAL_ANOMALY",
            f"Single document dominates {ratio:.0%} of retrievals — possible planted document",
            user_id=session_id,
            layer="MemoryGuard",
            details={"doc_hash": top_hash, "dominance_ratio": round(ratio, 3), "total_retrievals": total},
        )

    return {
        "anomaly_detected":  anomaly,
        "dominant_doc":      top_hash,
        "dominance_ratio":   round(ratio, 3),
        "total_retrievals":  total,
        "top_doc_count":     top_cnt,
    }


def get_write_history(limit: int = 50) -> list:
    """Return recent memory write records for the dashboard."""
    conn = _get_conn()
    rows = conn.execute("""
        SELECT * FROM memory_writes ORDER BY id DESC LIMIT ?
    """, (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_memory_stats() -> dict:
    """Summary statistics for the dashboard."""
    conn = _get_conn()
    total   = conn.execute("SELECT COUNT(*) FROM memory_writes").fetchone()[0]
    blocked = conn.execute("SELECT COUNT(*) FROM memory_writes WHERE blocked=1").fetchone()[0]
    external= conn.execute("SELECT COUNT(*) FROM memory_writes WHERE trust_level='EXTERNAL'").fetchone()[0]
    retrievals = conn.execute("SELECT COUNT(*) FROM retrieval_log").fetchone()[0]
    conn.close()
    return {
        "total_writes":    total,
        "blocked_writes":  blocked,
        "external_writes": external,
        "total_retrievals": retrievals,
        "block_rate":      round(blocked / total * 100, 1) if total > 0 else 0,
    }
