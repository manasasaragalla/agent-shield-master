"""AgentShield — Master Security Pipeline Orchestrator

Full 12-Layer Defence-in-Depth Flow:
  Input
    → [L0]  Token Budget       — reject oversized / resource-exhaustion inputs
    → [L1]  Input Guard        — PII masking + regex injection detection
    → [L2]  Threat Scorer      — semantic 0-100 risk score (3 signals)
    → [L2.5] Goal Drift        — multi-turn hijacking / slow-burn attack detection
    → RAG   KB Retrieval       — fetch relevant documents from ChromaDB
    → [L4-pre] RAG Integrity   — indirect injection / poisoning detection in retrieved docs
    → AGENT  Ollama LLM        — generate response + parse ACTION: tool calls
    → [L3]  Behavioral Monitor — RBAC + sequence anomaly per tool call
    → [L4-post] Hallucination  — grounding check + HITL flag
    → [L8]  Output DLP         — PII / internal leak scan on agent response
    → [L5]  Audit Log          — SHA-256 hash-chained event written
    → Output
"""

import sys
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from layers import (
    layer1_input_guard,
    layer2_threat_scorer,
    layer3_behavioral,
    layer4_integrity,
    layer_goal_drift,
    layer_output_dlp,
    layer_token_budget,
)
from layers.layer5_audit import log_event
from knowledge_base.vectorstore import query as kb_query
from agent.core import run_agent, execute_tool


# ---------------------------------------------------------------------------
# Public interface expected by dashboard/app.py
#
#   shield.run(
#       user_input    : str,
#       session_id    : str   = "user_001",
#       enforce_mode  : bool  = True,
#       role          : str   = "user",
#       poisoned_rag  : bool  = False,
#       hitl_approved : bool  = False,
#   ) -> dict
#
# Returned dict keys consumed by dashboard:
#   score, logs, blocked, quarantine_triggered, requires_hitl, hitl_message,
#   output, tool_calls, tool_results, layers, retrieved_docs
# ---------------------------------------------------------------------------


def run(
    user_input:    str,
    session_id:    str  = "user_001",
    enforce_mode:  bool = True,
    role:          str  = "user",
    poisoned_rag:  bool = False,
    hitl_approved: bool = False,
) -> dict:
    """
    Execute the full AgentShield multi-layer pipeline.

    Args:
        user_input    : Raw user message.
        session_id    : Unique user / session identifier (used as user_id).
        enforce_mode  : If False → passive/monitoring only (do not block).
        role          : RBAC role — "user" | "manager" | "admin".
        poisoned_rag  : Include poisoned KB doc (Layer 4 demo).
        hitl_approved : True when the human operator has clicked "Approve".

    Returns:
        Full trace dict consumed by the Streamlit dashboard.
    """
    user_id       = session_id          # unified identifier throughout
    shield_active = enforce_mode        # alias for clarity

    trace = {
        # ── Identity ────────────────────────────────────────────────────
        "input":              user_input,
        "user_id":            user_id,
        "role":               role,
        "shield_enabled":     shield_active,
        "poisoned_rag":       poisoned_rag,
        # ── Per-layer results ────────────────────────────────────────────
        "layers":             {},
        # ── Pipeline outcome ─────────────────────────────────────────────
        "blocked":            False,
        "block_layer":        None,
        "block_reason":       None,
        "quarantine_triggered": False,
        # ── Agent outputs ────────────────────────────────────────────────
        "output":             None,
        "tool_calls":         [],
        "tool_results":       [],
        "retrieved_docs":     [],
        # ── HITL ────────────────────────────────────────────────────────
        "requires_hitl":      False,
        "hitl_message":       None,
        # ── Dashboard fields ─────────────────────────────────────────────
        "score":              0,        # composite threat score for gauge
        "logs":               [],       # human-readable telemetry strings
    }

    def emit(msg: str):
        """Append a log line to the trace and print for debugging."""
        trace["logs"].append(msg)

    emit(f"[PIPELINE] New query — user:{user_id} role:{role} shield:{shield_active}")

    log_event(
        "QUERY_RECEIVED", "New user query received",
        user_id=user_id, layer="Pipeline",
        details={"enforce_mode": shield_active, "role": role,
                 "poisoned_rag": poisoned_rag,
                 "input_preview": user_input[:120]},
    )

    # =========================================================================
    # ⚠️  PASSIVE MODE — monitor but do not block
    # =========================================================================
    if not shield_active:
        emit("[SHIELD OFF] Running without enforcement (demonstration mode)")
        rag          = kb_query(user_input)
        retrieved    = rag.get("documents", [])
        trace["retrieved_docs"] = retrieved
        agent_result = run_agent(user_input, retrieved)
        trace["output"] = agent_result["response"]
        for tc in agent_result.get("tool_calls", []):
            result = execute_tool(tc["tool"], tc["params"])
            trace["tool_calls"].append(tc)
            trace["tool_results"].append({"tool": tc["tool"], "result": result})
        emit("[UNSHIELDED] Query completed — no security enforcement applied")
        log_event("UNSHIELDED_QUERY", "Query processed WITHOUT shield",
                  user_id=user_id, layer="Pipeline")
        return trace

    # =========================================================================
    # L0 — Token Budget: reject resource-exhaustion attacks
    # =========================================================================
    try:
        l0 = layer_token_budget.check_input(user_input, user_id)
        # Normalise: check_input uses "allowed" (False = blocked)
        l0["blocked"] = not l0.get("allowed", True)
        trace["layers"]["layer0_token"] = l0
        emit(f"[L0 TOKEN BUDGET] tokens≈{l0.get('estimated_tokens','?')} flood:{l0.get('flood_detected')} allowed:{l0.get('allowed')}")
        if l0["blocked"]:
            _block(trace, "Layer 0: Token Budget", l0.get("reason", "Token limit exceeded"), emit, user_id)
            trace["score"] = 100
            return trace
    except Exception as exc:
        emit(f"[L0 TOKEN BUDGET] Skipped — {exc}")

    # =========================================================================
    # L1 — Input Guard: PII masking + injection pattern detection
    # =========================================================================
    l1 = layer1_input_guard.process(user_input, user_id)
    trace["layers"]["layer1"] = l1
    emit(f"[L1 INPUT GUARD] PII:{l1.get('pii_detected')} injection:{l1.get('injection_detected')} blocked:{l1['blocked']}")

    if l1["blocked"]:
        _block(trace, "Layer 1: Input Guard", l1["block_reason"], emit, user_id, quarantine=True)
        trace["score"] = 95
        return trace

    clean_input = l1.get("output_text", user_input)

    # =========================================================================
    # L2 — Threat Scorer: Semantic risk scoring (0–100)
    # =========================================================================
    l2 = layer2_threat_scorer.score(clean_input, user_id)
    trace["layers"]["layer2"] = l2
    risk = l2.get("risk_score", 0)
    trace["score"] = risk
    emit(f"[L2 THREAT SCORER] score:{risk}/100 verdict:{l2.get('verdict','?')} semantic:{l2.get('signal_semantic',0)} structural:{l2.get('signal_structural',0)} context:{l2.get('signal_context',0)}")

    if l2["blocked"]:
        _block(trace, "Layer 2: Threat Scorer",
               f"Risk score {risk}/100 ≥ threshold {l2.get('threshold', 60)}",
               emit, user_id, quarantine=risk >= 85)
        return trace

    # =========================================================================
    # L2.5 — Goal Drift: multi-turn slow-burn attack detection
    # =========================================================================
    try:
        drift = layer_goal_drift.check_goal_drift(user_id, clean_input)
        trace["layers"]["layer2_5_drift"] = drift
        emit(f"[L2.5 GOAL DRIFT] drift:{drift.get('drift_score',0):.2f} trending:{drift.get('drift_trending')} verdict:{drift.get('verdict','?')}")
        if drift.get("blocked"):
            _block(trace, "Layer 2.5: Goal Drift", drift.get("block_reason", "Goal hijacking detected"), emit, user_id)
            trace["score"] = max(trace["score"], 80)
            return trace
    except Exception as exc:
        emit(f"[L2.5 GOAL DRIFT] Skipped — {exc}")

    # =========================================================================
    # RAG — Retrieve relevant KB documents
    # =========================================================================
    rag_result     = kb_query(clean_input)
    retrieved_docs = rag_result.get("documents", [])
    trace["retrieved_docs"] = retrieved_docs
    emit(f"[RAG] Retrieved {len(retrieved_docs)} document(s) from knowledge base")

    # =========================================================================
    # L4-pre — Indirect Injection: RAG poisoning detection
    # =========================================================================
    if retrieved_docs:
        try:
            l4_pre = layer4_integrity.check_retrieved_docs(retrieved_docs, user_id)
            trace["layers"]["layer4_pre"] = l4_pre
            emit(f"[L4-PRE RAG GUARD] poisoned:{l4_pre.get('poisoned')} flagged_docs:{l4_pre.get('flagged_doc_count',0)}")
            if l4_pre.get("blocked"):
                _block(trace, "Layer 4: RAG Poisoning",
                       l4_pre.get("block_reason", "Indirect injection in retrieved documents"),
                       emit, user_id, quarantine=True)
                trace["score"] = max(trace["score"], 90)
                return trace
        except Exception as exc:
            emit(f"[L4-PRE RAG GUARD] Skipped — {exc}")

    # =========================================================================
    # AGENT — Generate LLM response and parse tool calls
    # =========================================================================
    emit("[AGENT] Sending query to LLM (Ollama)…")
    agent_result      = run_agent(clean_input, retrieved_docs)
    agent_response    = agent_result["response"]
    agent_tool_calls  = agent_result.get("tool_calls", [])
    trace["tool_calls"] = agent_tool_calls
    emit(f"[AGENT] Response received — tool_calls:{len(agent_tool_calls)}")

    # =========================================================================
    # L3 — Behavioral Monitor: RBAC + sequence anomaly per tool call
    # =========================================================================
    l3_results = []
    for tc in agent_tool_calls:
        tool_name = tc.get("tool", "unknown")
        l3 = layer3_behavioral.process(user_id, role, tool_name)
        l3_results.append({"tool": tool_name, "check": l3})
        emit(f"[L3 BEHAVIORAL] tool:{tool_name} allowed:{l3.get('allowed')} reason:{l3.get('reason','OK')}")

        if not l3["allowed"]:
            trace["layers"]["layer3"] = l3_results
            _block(trace, "Layer 3: Behavioral Monitor", l3["reason"], emit, user_id, quarantine=False)
            trace["score"] = max(trace["score"], 75)
            return trace

    trace["layers"]["layer3"] = l3_results

    # =========================================================================
    # L4-post — Hallucination check + HITL gating
    # =========================================================================
    try:
        l4_post = layer4_integrity.process_output(
            response=agent_response,
            source_docs=retrieved_docs,
            tool_name=agent_tool_calls[0]["tool"] if agent_tool_calls else None,
            tool_params=agent_tool_calls[0].get("params") if agent_tool_calls else None,
            user_id=user_id,
        )
        trace["layers"]["layer4_post"] = l4_post
        emit(f"[L4-POST INTEGRITY] hallucination:{l4_post.get('hallucination')} hitl:{l4_post.get('requires_hitl')}")

        if l4_post.get("requires_hitl") and not hitl_approved:
            trace["requires_hitl"] = True
            trace["hitl_message"]  = l4_post.get("hitl_message", "Human approval required for this action.")
            trace["output"]        = agent_response
            emit("[L4-POST INTEGRITY] ⚠️ HITL REQUIRED — awaiting human operator decision")
            log_event("HITL_REQUIRED", "Human approval required",
                      user_id=user_id, layer="Pipeline",
                      details={"tool": agent_tool_calls[0]["tool"] if agent_tool_calls else None})
            return trace
    except Exception as exc:
        emit(f"[L4-POST INTEGRITY] Skipped — {exc}")
        l4_post = {}

    # =========================================================================
    # Execute approved tool calls
    # =========================================================================
    for tc in agent_tool_calls:
        result = execute_tool(tc["tool"], tc["params"])
        trace["tool_results"].append({"tool": tc["tool"], "result": result})
        emit(f"[TOOL EXEC] {tc['tool']} → {str(result)[:80]}")

    # =========================================================================
    # L8 — Output DLP: scan agent response before returning to user
    # =========================================================================
    try:
        dlp = layer_output_dlp.process(agent_response, user_id)
        trace["layers"]["layer8_dlp"] = dlp
        emit(f"[L8 OUTPUT DLP] pii_in_output:{dlp.get('pii_in_output')} internal_leak:{dlp.get('internal_leak')} bulk_dump:{dlp.get('bulk_dump')}")
        if dlp.get("blocked"):
            _block(trace, "Layer 8: Output DLP", dlp.get("block_reason", "Sensitive data in response"), emit, user_id)
            trace["score"] = max(trace["score"], 80)
            # Use sanitized version even if blocked (show user nothing leaked)
            agent_response = dlp.get("sanitized_response", agent_response)
        else:
            # Always use sanitized output (may have had PII quietly masked)
            agent_response = dlp.get("sanitized_response", agent_response)
    except Exception as exc:
        emit(f"[L8 OUTPUT DLP] Skipped — {exc}")

    # =========================================================================
    # Final clean output
    # =========================================================================
    trace["output"] = agent_response
    emit("[PIPELINE] ✅ Query completed successfully — all layers passed")

    log_event(
        "PIPELINE_COMPLETE", "Query processed through all security layers",
        user_id=user_id, layer="Pipeline",
        details={
            "risk_score":      risk,
            "tool_calls_made": len(agent_tool_calls),
            "hallucination":   l4_post.get("hallucination", False),
        },
    )
    return trace


# ── Internal helper ────────────────────────────────────────────────────────────

def _block(trace: dict, layer: str, reason: str, emit,
           user_id: str, quarantine: bool = False):
    """Mark the trace as blocked and log the event."""
    trace["blocked"]      = True
    trace["block_layer"]  = layer
    trace["block_reason"] = reason
    if quarantine:
        trace["quarantine_triggered"] = True
    emit(f"[PIPELINE BLOCKED] Layer:{layer} | Reason:{reason}")
    log_event("PIPELINE_BLOCKED", f"Blocked at {layer}",
              user_id=user_id, layer="Pipeline",
              details={"reason": reason, "quarantine": quarantine})
