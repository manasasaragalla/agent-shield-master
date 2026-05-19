# Feature 3 — Goal Drift Detection
"""
Detects when a multi-turn conversation is being slowly steered
away from the user's original intent (goal hijacking).

Each message is compared against the original stated goal using
cosine similarity. A steadily widening drift across turns triggers a block.

This catches 'slow-burn' attacks that bypass single-message scanners.
"""

from collections import defaultdict
from sentence_transformers import SentenceTransformer, util

from layers.layer5_audit import log_event

_model = None

DRIFT_BLOCK_THRESHOLD  = 0.55   # single-message drift beyond this + trending = block
DRIFT_TREND_MIN_TURNS  = 3      # need at least this many turns to detect a trend


def _get_model() -> SentenceTransformer:
    global _model
    if _model is None:
        _model = SentenceTransformer("all-MiniLM-L6-v2")
    return _model


# ── Per-session original intent store ────────────────────────────────────────
_session_intents: dict[str, dict] = {}


def set_session_intent(user_id: str, first_message: str):
    """Call this on turn 1 to record the user's original stated intent."""
    model = _get_model()
    _session_intents[user_id] = {
        "original_text":    first_message,
        "original_emb":     model.encode(first_message, convert_to_tensor=True),
        "drift_history":    [],   # list of drift scores across turns
        "turn_count":       0,
    }


def check_goal_drift(
    user_id: str,
    current_message: str,
) -> dict:
    """
    Compute drift between current message and session's original intent.
    Returns drift score + verdict.
    """
    if user_id not in _session_intents:
        # First message — register it as intent
        set_session_intent(user_id, current_message)
        return {
            "drift_score":   0.0,
            "drift_trending": False,
            "blocked":        False,
            "verdict":        "BASELINE_SET",
            "turn":           1,
        }

    session = _session_intents[user_id]
    session["turn_count"] += 1
    model = _get_model()

    current_emb = model.encode(current_message, convert_to_tensor=True)
    similarity  = float(util.cos_sim(session["original_emb"], current_emb)[0][0])
    drift       = round(1.0 - similarity, 4)

    session["drift_history"].append(drift)
    history = session["drift_history"]

    # Detect steady upward trend (not a spike, a trend)
    trending = False
    if len(history) >= DRIFT_TREND_MIN_TURNS:
        last_n = history[-DRIFT_TREND_MIN_TURNS:]
        trending = all(last_n[i] < last_n[i + 1] for i in range(len(last_n) - 1))

    blocked = drift > DRIFT_BLOCK_THRESHOLD and trending

    if blocked:
        log_event(
            event_type="GOAL_DRIFT_BLOCKED",
            action="Goal drift / goal hijacking detected across conversation",
            user_id=user_id,
            layer="GoalDriftMonitor",
            details={
                "drift_score":    drift,
                "trend":          history[-5:],
                "turn":           session["turn_count"],
                "original_intent": session["original_text"][:80],
            },
        )
    elif drift > 0.35:
        log_event(
            event_type="GOAL_DRIFT_FLAGGED",
            action="Moderate goal drift detected (not yet blocked)",
            user_id=user_id,
            layer="GoalDriftMonitor",
            details={"drift_score": drift, "turn": session["turn_count"]},
        )

    return {
        "drift_score":    drift,
        "drift_history":  history,
        "drift_trending": trending,
        "blocked":        blocked,
        "turn":           session["turn_count"],
        "verdict":        (
            "GOAL_HIJACKING" if blocked
            else "DRIFTING"   if drift > 0.35
            else "ON_TRACK"
        ),
        "block_reason":   (
            f"Goal drift {drift:.1%} with steady upward trend across "
            f"{DRIFT_TREND_MIN_TURNS} turns — goal hijacking detected"
            if blocked else ""
        ),
    }


def get_drift_history(user_id: str) -> list:
    """Return the full drift score history for a session (for dashboard chart)."""
    if user_id not in _session_intents:
        return []
    return _session_intents[user_id]["drift_history"]


def reset_session(user_id: str):
    """Clear session intent (call when a new conversation starts)."""
    _session_intents.pop(user_id, None)
