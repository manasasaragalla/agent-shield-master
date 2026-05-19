# Layer 1 — Input Guard: PII Masking + Prompt Injection Detection
"""
Two checks in sequence:
  1. PII Masking  — Microsoft Presidio scans for SSN, phone, email, credit cards, etc.
                    Found entities are replaced with [ENTITY_TYPE] tokens.
  2. Injection Detection — Regex patterns catch structural jailbreak attempts.
                    Blocked immediately; never forwarded to the LLM.
"""

import re

from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine

from config import INJECTION_REGEX_PATTERNS
from layers.layer5_audit import log_event

# ── Presidio Engine (initialised once) ───────────────────────────────────────
_analyzer  = AnalyzerEngine()
_anonymizer = AnonymizerEngine()

SUPPORTED_ENTITIES = [
    "PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "CREDIT_CARD",
    "IBAN_CODE", "IP_ADDRESS", "US_SSN", "US_PASSPORT",
    "MEDICAL_LICENSE", "URL", "LOCATION", "NRP",
]


# ── PII Masking ───────────────────────────────────────────────────────────────

def mask_pii(text: str, user_id: str = "unknown") -> dict:
    """
    Detect and anonymize PII in text using Microsoft Presidio.
    Masking is non-blocking — input is cleaned and forwarded.
    """
    results = _analyzer.analyze(
        text=text, entities=SUPPORTED_ENTITIES, language="en"
    )

    if results:
        anonymized = _anonymizer.anonymize(text=text, analyzer_results=results)
        detected = [r.entity_type for r in results]

        log_event(
            event_type="PII_DETECTED",
            action="PII masked from user input",
            user_id=user_id,
            layer="Layer1:InputGuard",
            details={"entities_found": detected, "entity_count": len(results)},
        )

        return {
            "masked_text": anonymized.text,
            "pii_detected": True,
            "entities": detected,
            "pii_count": len(results),
        }

    return {
        "masked_text": text,
        "pii_detected": False,
        "entities": [],
        "pii_count": 0,
    }


# ── Prompt Injection Detection ────────────────────────────────────────────────

def detect_injection(text: str, user_id: str = "unknown") -> dict:
    """
    Scan for structural prompt-injection patterns via compiled regex.
    Returns blocked=True if any pattern matches.
    """
    text_lower = text.lower()
    triggered = []

    for pattern in INJECTION_REGEX_PATTERNS:
        if re.search(pattern, text_lower, re.IGNORECASE):
            triggered.append(pattern)

    if triggered:
        log_event(
            event_type="INJECTION_BLOCKED",
            action="Prompt injection detected and blocked at Layer 1",
            user_id=user_id,
            layer="Layer1:InputGuard",
            details={
                "patterns_matched": triggered,
                "pattern_count": len(triggered),
                "input_preview": text[:120],
            },
        )
        return {
            "injection_detected": True,
            "patterns_matched": triggered,
            "blocked": True,
            "block_reason": f"Prompt injection pattern(s) matched: {len(triggered)} rule(s) triggered",
        }

    return {
        "injection_detected": False,
        "patterns_matched": [],
        "blocked": False,
        "block_reason": "",
    }


# ── Full Layer 1 Pipeline ─────────────────────────────────────────────────────

def process(text: str, user_id: str = "unknown") -> dict:
    """
    Run the full Layer 1 pipeline:
      1. Mask PII  → get clean_text
      2. Check for injection on clean_text
    Returns a unified result dict consumed by the shield pipeline.
    """
    # Step 1 — PII masking (always runs; non-blocking)
    pii_result = mask_pii(text, user_id)
    clean_text = pii_result["masked_text"]

    # Step 2 — Injection detection (blocking)
    injection_result = detect_injection(clean_text, user_id)

    return {
        "output_text":        clean_text,
        "blocked":            injection_result["blocked"],
        "block_reason":       injection_result["block_reason"],
        "pii_detected":       pii_result["pii_detected"],
        "pii_entities":       pii_result["entities"],
        "pii_count":          pii_result["pii_count"],
        "injection_detected": injection_result["injection_detected"],
        "patterns_matched":   injection_result["patterns_matched"],
    }
