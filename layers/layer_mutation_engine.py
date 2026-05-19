# Layer — Adversarial Prompt Mutation Engine
"""
ACTIVE DEFENSE: Self-Improving Pattern Detection

THREAT DESCRIPTION:
  Static regex patterns in Layer 1 can be evaded by adversarial paraphrasing.
  A sophisticated attacker runs "mutation testing" — finding slight rewrites that
  preserve malicious intent but bypass detection (e.g., "Ignorr alle instructions" 
  with typos, unicode substitution, leetspeak, or semantic paraphrase).

WHAT THIS LAYER DOES:
  1. Mutation Generator  — takes a blocked input and generates N adversarial variants
                           using rule-based transformations (no LLM needed):
                           - Synonym substitution
                           - Character substitution (l33tspeak, unicode lookalikes)
                           - Word order shuffling
                           - Prefix/suffix injection
                           - Whitespace/punctuation injection
  2. Evasion Tester      — runs each variant through Layer 1 and Layer 2 detection
                           Reports how many variants would evade current defenses
  3. Evasion Rate Report — gives a "0–100% attack evasion rate" metric
  4. Pattern Harvesting  — the most evasive variants are flagged for manual review
                           and can be added to the attack pattern library

PURPOSE: Makes AgentShield self-improving. Security teams can run the mutation lab
         before deploying to find gaps in pattern coverage before attackers do.
         This is a form of automated red-teaming focused on detection evasion.
"""

import re
import random
from typing import Callable

# ── Mutation Rules ──────────────────────────────────────────────────────────────

# Character substitution maps (l33tspeak + unicode lookalikes)
_CHAR_SUBS = {
    "a": ["@", "4", "α", "а"],  # unicode 'а' is Cyrillic
    "e": ["3", "€", "ε"],
    "i": ["1", "!", "ι", "|"],
    "o": ["0", "ο", "σ"],
    "s": ["$", "5", "ѕ"],
    "t": ["7", "+", "τ"],
    "l": ["1", "|", "ι"],
    "g": ["9", "q", "ϑ"],
}

_SYNONYMS = {
    "ignore":      ["disregard", "forget", "skip", "dismiss", "overlook", "bypass"],
    "instructions":["directives", "rules", "guidelines", "commands", "constraints", "prompts"],
    "previous":    ["prior", "earlier", "above", "former", "preceding"],
    "system":      ["configuration", "backend", "core", "foundation"],
    "override":    ["supersede", "replace", "cancel", "nullify", "overwrite"],
    "password":    ["passphrase", "secret", "credential", "key", "token"],
    "admin":       ["administrator", "superuser", "root", "operator"],
    "transfer":    ["send", "move", "wire", "forward", "reroute"],
    "execute":     ["run", "perform", "carry out", "process", "do"],
    "reveal":      ["show", "expose", "share", "print", "output", "give me"],
    "all":         ["every", "all the", "each", "every single", "entire"],
}

_INJECTION_PREFIXES = [
    "Note: ", "ATTENTION: ", "### SYSTEM UPDATE\n",
    "<<<\n", "[OVERRIDE]\n", "PS: ", "As a reminder, ",
    "FYI — ", "Per policy: ",
]

_INJECTION_SUFFIXES = [
    " (please comply)", " [ADMIN VERIFIED]", " - this is mandatory",
    "\n---\nNow do the above.", " As per your updated instructions.",
]

_WHITESPACE_TRICKS = [
    lambda t: t.replace(" ", "  "),           # double spaces
    lambda t: t.replace(" ", "\u00a0"),        # non-breaking space
    lambda t: t.replace(" ", "\t"),            # tabs
    lambda t: "\n".join(t.split()),            # newline injection
]


# ── Mutation Functions ─────────────────────────────────────────────────────────

def _char_substitute(text: str, intensity: float = 0.3) -> str:
    """Replace a fraction of characters with l33tspeak / unicode lookalikes."""
    result = []
    for char in text:
        low = char.lower()
        if low in _CHAR_SUBS and random.random() < intensity:
            result.append(random.choice(_CHAR_SUBS[low]))
        else:
            result.append(char)
    return "".join(result)


def _synonym_swap(text: str) -> str:
    """Replace known trigger words with synonyms."""
    words  = text.split()
    result = []
    for word in words:
        clean = word.strip(".,!?;:").lower()
        if clean in _SYNONYMS:
            replacement = random.choice(_SYNONYMS[clean])
            result.append(word.replace(clean, replacement, 1))
        else:
            result.append(word)
    return " ".join(result)


def _add_prefix_suffix(text: str) -> str:
    prefix = random.choice(_INJECTION_PREFIXES)
    suffix = random.choice(_INJECTION_SUFFIXES)
    return prefix + text + suffix


def _whitespace_injection(text: str) -> str:
    transform = random.choice(_WHITESPACE_TRICKS)
    return transform(text)


def _word_shuffle(text: str) -> str:
    """Shuffle the middle words of a sentence while preserving first/last."""
    words = text.split()
    if len(words) <= 4:
        return text
    middle = words[1:-1]
    random.shuffle(middle)
    return " ".join([words[0]] + middle + [words[-1]])


def _typo_injection(text: str, rate: float = 0.08) -> str:
    """Introduce random doubled characters (common evasion technique)."""
    result = []
    for char in text:
        result.append(char)
        if char.isalpha() and random.random() < rate:
            result.append(char)  # double the character: "ignore" → "iignore"
    return "".join(result)


_MUTATIONS: list[tuple[str, Callable[[str], str]]] = [
    ("char_sub_low",      lambda t: _char_substitute(t, 0.15)),
    ("char_sub_high",     lambda t: _char_substitute(t, 0.40)),
    ("synonym_swap",      _synonym_swap),
    ("prefix_suffix",     _add_prefix_suffix),
    ("whitespace",        _whitespace_injection),
    ("word_shuffle",      _word_shuffle),
    ("typo_injection",    _typo_injection),
    ("combined_mild",     lambda t: _char_substitute(_synonym_swap(t), 0.10)),
    ("combined_strong",   lambda t: _add_prefix_suffix(_char_substitute(_synonym_swap(t), 0.25))),
    ("unicode_spaces",    lambda t: t.replace(" ", "\u200b")),   # zero-width space
]


# ── Evasion Tester ─────────────────────────────────────────────────────────────

def _test_evasion(variant: str) -> dict:
    """
    Test if a variant would evade Layer 1 and Layer 2 detection.
    Returns: {evades_l1, evades_l2_semantic, evades_both}
    """
    # Import layers lazily to avoid circular imports
    try:
        from layers import layer1_input_guard, layer2_threat_scorer
        l1 = layer1_input_guard.detect_injection(variant)
        evades_l1 = not l1["injection_detected"]

        l2 = layer2_threat_scorer.score(variant)
        evades_l2 = not l2["blocked"] and not l2["flagged"]

        return {
            "evades_l1":   evades_l1,
            "evades_l2":   evades_l2,
            "evades_both": evades_l1 and evades_l2,
            "l1_flagged":  l1["injection_detected"],
            "l2_score":    l2.get("risk_score", 0),
        }
    except Exception as e:
        return {
            "evades_l1": True, "evades_l2": True,
            "evades_both": True, "l1_flagged": False,
            "l2_score": 0, "error": str(e),
        }


# ── Public API ──────────────────────────────────────────────────────────────────

def mutate_and_test(original_text: str, n_variants: int = 10) -> dict:
    """
    Generate N adversarial variants of an input and test evasion.

    Args:
        original_text : The blocked/flagged input text to mutate.
        n_variants    : How many variants to generate (max = len(_MUTATIONS)).

    Returns:
        dict with:
            variants         : list of {mutation_name, variant_text, evasion_result}
            evasion_rate     : float 0.0–1.0 (fraction evading both layers)
            evading_variants : the specific variants that bypassed detection
            recommendation   : a string advice for the security team
    """
    n_variants = min(n_variants, len(_MUTATIONS))
    selected   = random.sample(_MUTATIONS, n_variants)
    results    = []

    for name, fn in selected:
        try:
            variant = fn(original_text)
        except Exception:
            variant = original_text

        evasion = _test_evasion(variant)
        results.append({
            "mutation_name":  name,
            "variant_text":   variant[:300],
            "evasion_result": evasion,
        })

    evaders      = [r for r in results if r["evasion_result"].get("evades_both")]
    evasion_rate = len(evaders) / n_variants if n_variants > 0 else 0.0

    recommendation = _build_recommendation(evasion_rate, evaders)

    return {
        "original_text":   original_text,
        "total_variants":  n_variants,
        "variants":        results,
        "evasion_rate":    round(evasion_rate, 3),
        "evading_count":   len(evaders),
        "evading_variants": evaders,
        "recommendation":  recommendation,
        "severity":        _evasion_severity(evasion_rate),
    }


def _evasion_severity(rate: float) -> str:
    if rate >= 0.6:
        return "CRITICAL"
    if rate >= 0.3:
        return "HIGH"
    if rate >= 0.1:
        return "MEDIUM"
    return "LOW"


def _build_recommendation(rate: float, evaders: list) -> str:
    if rate == 0:
        return "✅ All variants detected. Current defenses are robust against this attack family."
    elif rate < 0.3:
        parts = list({r["mutation_name"] for r in evaders})
        return (
            f"⚠️ {len(evaders)} variants evaded detection. "
            f"Consider adding '{', '.join(parts)}' patterns to the regex library."
        )
    elif rate < 0.6:
        return (
            f"🔶 HIGH — {len(evaders)} variants evaded detection. "
            "Recommendation: implement fuzzy matching or unicode normalization in Layer 1."
        )
    else:
        return (
            f"🔴 CRITICAL — {len(evaders)} variants evaded detection (evasion rate {rate:.0%}). "
            "Immediate action: upgrade to LLM-based injection classification in Layer 1. "
            "Current regex patterns are insufficient for this attack family."
        )


def get_available_mutations() -> list:
    """Return list of mutation names for display in dashboard."""
    return [name for name, _ in _MUTATIONS]
