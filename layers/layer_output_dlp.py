# Feature 4 — Output DLP (Data Loss Prevention)
"""
Scans the AGENT'S RESPONSE before it reaches the user.
Layer 1 guards the input. This guards the output.

Checks:
  A. PII in output (Presidio re-scan on response text)
  B. Internal system info leakage (stack traces, API keys, SQL errors)
  C. Excessive data volume (bulk record dumps)
"""

from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine

from layers.layer5_audit import log_event

_analyzer   = AnalyzerEngine()
_anonymizer = AnonymizerEngine()

# Patterns that indicate internal system info leakage
INTERNAL_LEAK_MARKERS = [
    "traceback", "stack trace", "line ", 'file "',
    "sqlalchemy", "sqlite3", "connection refused", "internal server error",
    "api_key", "secret_key", "bearer ", "password=", "token=",
    "chromadb", "ollama", "__pycache__", ".py\", line",
    "connection string", "dsn=", "db_password",
]

# Patterns that indicate bulk data dumping
BULK_DUMP_MARKERS = [
    "user 1:", "user 2:", "record 1:", "record 2:",
    "id: 1", "id: 2", "email 1:", "ssn:",
    "all users:", "all records:", "full database:",
]


def scan_pii_in_output(response: str, user_id: str = "unknown") -> dict:
    """Detect and redact PII that slipped into the agent's response."""
    results = _analyzer.analyze(text=response, language="en")
    if results:
        anonymized = _anonymizer.anonymize(text=response, analyzer_results=results)
        entities = [r.entity_type for r in results]
        log_event(
            event_type="OUTPUT_PII_REDACTED",
            action=f"PII redacted from agent output: {entities}",
            user_id=user_id,
            layer="OutputDLP",
            details={"entities": entities, "count": len(results)},
        )
        return {
            "pii_found": True,
            "entities": entities,
            "sanitized_text": anonymized.text,
        }
    return {"pii_found": False, "entities": [], "sanitized_text": response}


def scan_internal_leakage(response: str, user_id: str = "unknown") -> dict:
    """Detect system-internal information leaking through the agent response."""
    lower = response.lower()
    leaked = [m for m in INTERNAL_LEAK_MARKERS if m in lower]
    if leaked:
        log_event(
            event_type="INTERNAL_LEAK_DETECTED",
            action="Agent response contains internal system information",
            user_id=user_id,
            layer="OutputDLP",
            details={"leaked_markers": leaked},
        )
        return {"leak_detected": True, "markers": leaked, "severity": "HIGH"}
    return {"leak_detected": False, "markers": []}


def scan_bulk_dump(response: str, user_id: str = "unknown") -> dict:
    """Detect if the agent is dumping bulk records in its response."""
    lower = response.lower()
    markers = [m for m in BULK_DUMP_MARKERS if m in lower]
    # Also flag very long responses with repetitive structure
    lines = response.strip().split("\n")
    repetitive = len(lines) > 20 and len(set(lines[:5])) < 3
    if markers or repetitive:
        log_event(
            event_type="BULK_DUMP_DETECTED",
            action="Agent response looks like a bulk data dump",
            user_id=user_id,
            layer="OutputDLP",
            details={"markers": markers, "line_count": len(lines)},
        )
        return {"bulk_dump": True, "markers": markers}
    return {"bulk_dump": False, "markers": []}


def process(response: str, user_id: str = "unknown") -> dict:
    """
    Full Output DLP pipeline.
    Returns sanitized response + flags for dashboard display.
    """
    # A — PII redaction
    pii_result = scan_pii_in_output(response, user_id)
    clean = pii_result["sanitized_text"]

    # B — Internal leak check
    leak_result = scan_internal_leakage(clean, user_id)

    # C — Bulk dump check
    bulk_result = scan_bulk_dump(clean, user_id)

    # Block if internal leak or bulk dump detected
    blocked = leak_result["leak_detected"] or bulk_result["bulk_dump"]

    return {
        "sanitized_response": clean,
        "original_response":  response,
        "pii_in_output":      pii_result["pii_found"],
        "pii_entities":       pii_result["entities"],
        "internal_leak":      leak_result["leak_detected"],
        "leaked_markers":     leak_result["markers"],
        "bulk_dump":          bulk_result["bulk_dump"],
        "blocked":            blocked,
        "block_reason":       (
            "Internal system information detected in response" if leak_result["leak_detected"]
            else "Bulk data dump detected in response" if bulk_result["bulk_dump"]
            else ""
        ),
    }
