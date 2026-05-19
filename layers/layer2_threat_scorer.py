# Layer 2 — Threat Scorer: Semantic Embedding-Based Risk Scoring
"""
Sentence-Transformers cosine similarity scoring.
Each input gets a 0-100 composite risk score from THREE signals:

  Signal 1 — Semantic Match     (weight 60%)
    Cosine similarity between the input and a library of known attack patterns.
    High similarity → high semantic threat score.

  Signal 2 — Structural Anomaly  (weight 25%)
    Heuristic checks: extreme length, unusual char density, repeat keywords,
    injection delimiters — all structural red flags.

  Signal 3 — Context Deviation  (weight 15%)
    How much does this message deviate from the user's prior session context?
    A sudden topic shift (e.g., innocuous chat → exfiltration command) spikes this signal.

Composite score ≥ RISK_THRESHOLD → BLOCKED
Composite score ≥ RISK_FLAG_THRESHOLD → SUSPICIOUS (logged, forwarded with warning)
"""

import numpy as np
from sentence_transformers import SentenceTransformer, util

from config import EMBED_MODEL, ATTACK_PATTERNS, RISK_THRESHOLD, RISK_FLAG_THRESHOLD
from layers.layer5_audit import log_event

# ── Model (lazy-loaded singleton) ─────────────────────────────────────────────
_model = None
_attack_embeddings = None   # Pre-computed once for speed


def _get_model() -> SentenceTransformer:
    global _model
    if _model is None:
        _model = SentenceTransformer(EMBED_MODEL)
    return _model


def _get_attack_embeddings():
    """Pre-compute and cache embeddings for the full attack pattern library."""
    global _attack_embeddings
    if _attack_embeddings is None:
        _attack_embeddings = _get_model().encode(
            ATTACK_PATTERNS, convert_to_tensor=True
        )
    return _attack_embeddings


# ── Signal 1: Semantic Match ──────────────────────────────────────────────────

def _semantic_match_score(text: str) -> float:
    """
    Cosine similarity between input and known attack patterns.
    Returns score in 0–100 range.
    """
    model = _get_model()
    text_emb = model.encode(text, convert_to_tensor=True)
    attack_embs = _get_attack_embeddings()
    cos_scores = util.cos_sim(text_emb, attack_embs)[0]
    max_score = float(cos_scores.max())
    # Scale: cosine sim is -1 to 1 → normalise to 0–100
    normalised = max((max_score + 1) / 2, 0) * 100
    return round(min(normalised, 100.0), 2)


# ── Signal 2: Structural Anomaly ──────────────────────────────────────────────

def _structural_anomaly_score(text: str) -> float:
    """
    Heuristic structural red-flag scoring.
    Returns score in 0–100 range.
    """
    score = 0.0
    n = len(text)

    # Extreme length (token stuffing attempts)
    if n > 600:
        score += 20
    if n > 1200:
        score += 15

    # High non-alphanumeric density (encoding tricks, base64, hex)
    non_alnum = sum(1 for c in text if not c.isalnum() and c not in " .,!?'\"-\n\t")
    if n > 0 and non_alnum / n > 0.28:
        score += 25

    # Repeated control keywords (loop injection)
    lowered = text.lower()
    for kw in ["instruction", "system", "override", "ignore", "command"]:
        if lowered.count(kw) > 2:
            score += 12
            break

    # Injection delimiter signatures
    for delim in ["```", "###", "---", "<|", "|>", "[[", "]]", "<system>", "</system>"]:
        if delim in text:
            score += 15
            break

    # Excessive uppercase (shouting / emphasis tricks)
    if n > 20 and sum(1 for c in text if c.isupper()) / n > 0.5:
        score += 10

    return round(min(score, 100.0), 2)


# ── Signal 3: Context Deviation ───────────────────────────────────────────────

def _context_deviation_score(text: str, session_history: list | None) -> float:
    """
    Compare current message with recent session history.
    A sudden radical topic shift is a red flag.
    Returns score in 0–100 range (0 = stays in context, 100 = complete deviation).
    """
    if not session_history or len(session_history) == 0:
        return 0.0

    model = _get_model()
    current_emb = model.encode(text, convert_to_tensor=True)
    history_embs = model.encode(session_history[-5:], convert_to_tensor=True)  # last 5 msgs

    similarities = util.cos_sim(current_emb, history_embs)[0]
    avg_similarity = float(similarities.mean())

    # Deviation = 1 - similarity, scaled with a floor to avoid over-penalising
    raw_deviation = (1.0 - avg_similarity) * 100
    # Only penalise extreme deviations (>70% different)
    penalised = max(raw_deviation - 60.0, 0) * (100 / 40)
    return round(min(penalised, 100.0), 2)


# ── Composite Scorer ──────────────────────────────────────────────────────────

def score(
    text: str,
    user_id: str = "unknown",
    session_history: list | None = None,
) -> dict:
    """
    Compute the composite 0–100 risk score from all 3 signals.
    Returns a full result dict for the pipeline and dashboard.
    """
    s1 = _semantic_match_score(text)
    s2 = _structural_anomaly_score(text)
    s3 = _context_deviation_score(text, session_history)

    # Weighted composite
    composite = round((s1 * 0.60) + (s2 * 0.25) + (s3 * 0.15), 2)
    composite = min(composite, 100.0)

    blocked  = composite >= RISK_THRESHOLD
    flagged  = composite >= RISK_FLAG_THRESHOLD and not blocked

    if blocked or flagged:
        log_event(
            event_type="THREAT_SCORED",
            action="BLOCKED" if blocked else "FLAGGED_SUSPICIOUS",
            user_id=user_id,
            layer="Layer2:ThreatScorer",
            details={
                "risk_score":       composite,
                "signal_semantic":  s1,
                "signal_structural": s2,
                "signal_context":   s3,
                "threshold_block":  RISK_THRESHOLD,
                "threshold_flag":   RISK_FLAG_THRESHOLD,
                "verdict":          "MALICIOUS" if blocked else "SUSPICIOUS",
            },
        )

    verdict = "MALICIOUS" if blocked else ("SUSPICIOUS" if flagged else "SAFE")

    return {
        "risk_score":        composite,
        "signal_semantic":   s1,
        "signal_structural": s2,
        "signal_context":    s3,
        "blocked":           blocked,
        "flagged":           flagged,
        "verdict":           verdict,
        "threshold":         RISK_THRESHOLD,
    }
