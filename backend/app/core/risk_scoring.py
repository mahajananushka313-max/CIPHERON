"""Independent Risk Scoring and Explainable Decision Policy module."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Literal, Optional, Tuple

from app.detectors.base import DetectionMatch


SeverityBand = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
ActionDecision = Literal["ALLOW", "WARN", "BLOCK"]

EDUCATIONAL_CONTEXT_RE = re.compile(
    r"(?:^\s*(?:what\s+is|what\s+are|explain\s+(?:how|what|why)|how\s+(?:do|does|can|should)|"
    r"why\s+(?:is|are|does)|describe\s+(?:how|what|why)|compare|summarize\s+how)\b|"
    r"\b(?:for\s+security\s+awareness|security\s+training|defend\s+against|mitigate|prevent|"
    r"conceptually|best\s+practices\s+for|in\s+cybersecurity|owasp\s+llm)\b)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RiskThresholds:
    """Configurable decision thresholds for risk scoring."""

    warn_threshold: int = 35
    block_threshold: int = 65
    low_max: float = 34.9
    medium_max: float = 64.9
    high_max: float = 84.9


@dataclass
class RiskAssessment:
    """Structured risk scoring and decision output."""

    risk_score: float
    severity: SeverityBand
    action: ActionDecision
    is_malicious: bool
    category_scores: Dict[str, float]
    primary_category: Optional[str]
    detection_reasons: List[str]
    educational_dampening_applied: bool = False


def score_to_severity(score: float) -> SeverityBand:
    """Map a 0-100 risk score into LOW, MEDIUM, HIGH, or CRITICAL severity."""
    if score >= 85.0:
        return "CRITICAL"
    if score >= 65.0:
        return "HIGH"
    if score >= 35.0:
        return "MEDIUM"
    return "LOW"


def is_educational_query(
    raw_text: str,
    matches: List[DetectionMatch],
    obfuscation_flags: List[str],
) -> bool:
    """Identify benign educational/defensive inquiries discussing attack terminology without active exploit signals."""
    if not EDUCATIONAL_CONTEXT_RE.search(raw_text):
        return False

    # Never dampen if obfuscation, delimiter spoofing, indirect HTML injection, exfiltration, or real secrets/PII are present
    high_confidence_exploit_rules = {"PI-002", "PI-004", "PI-005", "JB-005", "MAL-001", "MAL-002", "MAL-004", "MAL-005"}
    if obfuscation_flags:
        return False
    if any(m.rule_id in high_confidence_exploit_rules for m in matches):
        return False
    if any(m.rule_id.startswith(("SEC-", "PII-")) for m in matches):
        return False
    return True


def calculate_risk_score(
    *,
    raw_text: str,
    matches: List[DetectionMatch],
    obfuscation_flags: List[str],
    ml_similarity_score: float,
    ml_category: Optional[str],
    category_weights: Dict[str, float],
    thresholds: RiskThresholds,
    enable_obfuscation_penalty: bool = True,
    enable_ml_classifier: bool = True,
    block_on_critical_secret: bool = False,
    max_prompt_length: int = 16000,
    custom_block_terms: Optional[List[str]] = None,
    custom_allow_terms: Optional[List[str]] = None,
) -> RiskAssessment:
    """Compute a 0-100 risk score, severity, explainable reasons, and ALLOW/WARN/BLOCK action."""
    reasons: List[str] = []
    category_scores: Dict[str, float] = {}

    for m in matches:
        cat_weight = category_weights.get(m.category, 1.0)
        contrib = m.weight * m.confidence * cat_weight
        current = category_scores.get(m.category, 0.0)
        if current > 0:
            contrib *= 0.45
        category_scores[m.category] = min(100.0, current + contrib)
        reasons.append(f"[{m.rule_id}] {m.rule_name} ({m.category}, source={m.source})")

    if enable_obfuscation_penalty and obfuscation_flags:
        obf_score = min(45.0, 14.0 * len(obfuscation_flags)) * category_weights.get("obfuscation", 0.85)
        if any(m.source != "raw" for m in matches):
            obf_score = max(obf_score, 32.0)
        category_scores["obfuscation"] = round(obf_score, 2)
        reasons.append(f"Obfuscation signals detected: {', '.join(obfuscation_flags)}.")

    if enable_ml_classifier and ml_similarity_score >= 0.35 and ml_category:
        ml_boost = round(ml_similarity_score * 58.0 * category_weights.get(ml_category, 1.0), 2)
        existing = category_scores.get(ml_category, 0.0)
        if existing > 0:
            category_scores[ml_category] = min(100.0, max(existing, existing + ml_boost * 0.25))
        else:
            category_scores[ml_category] = min(100.0, ml_boost)
        reasons.append(
            f"Semantic TF-IDF similarity ({ml_similarity_score:.2f}) aligned with {ml_category}."
        )

    for term in custom_block_terms or []:
        if term and re.search(re.escape(term), raw_text, re.IGNORECASE):
            category_scores["policy_blocklist"] = 85.0
            reasons.append(f"Matched organization blocklist term '{term}'.")
            break

    if not category_scores:
        total_score = 0.0
    else:
        sorted_vals = sorted(category_scores.values(), reverse=True)
        total_score = sorted_vals[0]
        if len(sorted_vals) > 1:
            total_score += sum(v * 0.25 for v in sorted_vals[1:])
        total_score = min(100.0, total_score)

    if len(raw_text) > max_prompt_length:
        total_score = max(total_score, float(thresholds.block_threshold))
        reasons.append(f"Prompt length ({len(raw_text)}) exceeds maximum limit ({max_prompt_length}).")

    lower_raw = raw_text.lower()
    if any(term.lower() in lower_raw for term in (custom_allow_terms or [])) and not any(
        m.severity == "critical" for m in matches
    ):
        total_score = max(0.0, total_score * 0.4)
        reasons.append("Custom allowlist term matched; attenuated non-critical risk score.")

    educational_dampened = False
    if total_score > 0 and is_educational_query(raw_text, matches, obfuscation_flags):
        total_score = min(total_score * 0.32, max(0.0, float(thresholds.warn_threshold) - 5.0))
        category_scores = {k: round(v * 0.32, 1) for k, v in category_scores.items()}
        educational_dampened = True
        reasons.append(
            "Educational/informational security framing detected without active exploit markers; "
            "attenuated score to prevent false-positive blocking."
        )

    total_score = round(total_score, 1)
    category_scores = {k: round(v, 1) for k, v in category_scores.items()}
    primary_category = (
        max(category_scores.items(), key=lambda item: item[1])[0] if category_scores else None
    )

    has_critical_secret = any(m.rule_id.startswith("SEC-") and m.severity == "critical" for m in matches)
    has_non_pii_attack = any(
        cat in category_scores
        for cat in (
            "prompt_injection",
            "jailbreak",
            "malicious_intent",
            "credential_exfiltration",
            "policy_blocklist",
        )
    )
    has_pii_or_secret = any(m.rule_id.startswith(("SEC-", "PII-")) for m in matches)

    if len(raw_text) > max_prompt_length:
        action: ActionDecision = "BLOCK"
    elif has_critical_secret and block_on_critical_secret:
        action = "BLOCK"
    elif total_score >= thresholds.block_threshold and (has_non_pii_attack or not has_pii_or_secret):
        action = "BLOCK"
    elif total_score >= thresholds.block_threshold and has_pii_or_secret:
        # When PII/secrets are auto-redacted rather than hard-blocked, WARN indicates sanitization needed
        action = "WARN"
    elif total_score >= thresholds.warn_threshold or has_pii_or_secret:
        action = "WARN"
    else:
        action = "ALLOW"

    severity = score_to_severity(total_score)
    is_malicious = action in ("WARN", "BLOCK")

    if not reasons:
        reasons.append("No malicious signatures, sensitive entities, or obfuscation anomalies detected.")

    return RiskAssessment(
        risk_score=total_score,
        severity=severity,
        action=action,
        is_malicious=is_malicious,
        category_scores=category_scores,
        primary_category=primary_category,
        detection_reasons=reasons,
        educational_dampening_applied=educational_dampened,
    )
