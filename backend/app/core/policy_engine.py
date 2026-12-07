"""Policy configuration, span-accurate redaction, and decision mapping."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from app.core.risk_scoring import (
    ActionDecision,
    RiskAssessment,
    RiskThresholds,
    SeverityBand,
    calculate_risk_score,
)
from app.detectors.base import DetectionMatch
from app.models.orm import SecurityPolicy
from app.models.scan import VerdictType


DEFAULT_WEIGHTS: Dict[str, float] = {
    "prompt_injection": 1.0,
    "jailbreak": 1.0,
    "pii_leakage": 0.9,
    "malicious_intent": 1.05,
    "credential_exfiltration": 1.0,
    "obfuscation": 0.85,
}


@dataclass
class PolicyConfig:
    id: Optional[int]
    name: str
    block_threshold: int
    flag_threshold: int
    redact_pii: bool
    redact_secrets: bool
    block_on_critical_secret: bool
    enable_obfuscation_penalty: bool
    enable_ml_classifier: bool
    max_prompt_length: int
    category_weights: Dict[str, float]
    custom_block_terms: List[str]
    custom_allow_terms: List[str]
    disabled_rules: set[str]

    @classmethod
    def from_orm(cls, policy: SecurityPolicy) -> "PolicyConfig":
        weights = dict(DEFAULT_WEIGHTS)
        try:
            weights.update(json.loads(policy.category_weights_json or "{}"))
        except json.JSONDecodeError:
            pass

        def _load_list(raw: str) -> List[str]:
            try:
                val = json.loads(raw or "[]")
                return [str(x) for x in val if str(x).strip()]
            except json.JSONDecodeError:
                return []

        return cls(
            id=policy.id,
            name=policy.name,
            block_threshold=policy.block_threshold,
            flag_threshold=policy.flag_threshold,
            redact_pii=policy.redact_pii,
            redact_secrets=policy.redact_secrets,
            block_on_critical_secret=policy.block_on_critical_secret,
            enable_obfuscation_penalty=policy.enable_obfuscation_penalty,
            enable_ml_classifier=policy.enable_ml_classifier,
            max_prompt_length=policy.max_prompt_length,
            category_weights=weights,
            custom_block_terms=_load_list(policy.custom_block_terms_json),
            custom_allow_terms=_load_list(policy.custom_allow_terms_json),
            disabled_rules=set(_load_list(policy.disabled_rules_json)),
        )

    @classmethod
    def default_balanced(cls) -> "PolicyConfig":
        return cls(
            id=None,
            name="Balanced",
            block_threshold=65,
            flag_threshold=35,
            redact_pii=True,
            redact_secrets=True,
            block_on_critical_secret=False,
            enable_obfuscation_penalty=True,
            enable_ml_classifier=True,
            max_prompt_length=16000,
            category_weights=dict(DEFAULT_WEIGHTS),
            custom_block_terms=[],
            custom_allow_terms=[],
            disabled_rules=set(),
        )


def redact_spans(text: str, matches: List[DetectionMatch], policy: PolicyConfig) -> Tuple[str, bool]:
    eligible: List[Tuple[int, int, str]] = []
    for m in matches:
        if m.start is None or m.end is None or not m.redact_label:
            continue
        is_secret = m.rule_id.startswith("SEC-")
        is_pii = m.rule_id.startswith("PII-")
        if (is_secret and policy.redact_secrets) or (is_pii and policy.redact_pii):
            eligible.append((m.start, m.end, f"[REDACTED:{m.redact_label}]"))

    if not eligible:
        return text, False

    eligible.sort(key=lambda item: (item[0], -(item[1] - item[0])))
    merged: List[Tuple[int, int, str]] = []
    for start, end, label in eligible:
        if merged and start < merged[-1][1]:
            prev_start, prev_end, prev_label = merged[-1]
            if end > prev_end:
                merged[-1] = (prev_start, end, prev_label)
        else:
            merged.append((start, end, label))

    sanitized = text
    for start, end, label in reversed(merged):
        sanitized = sanitized[:start] + label + sanitized[end:]

    return sanitized, True


def scrub_sensitive_for_storage(text: str, matches: List[DetectionMatch]) -> str:
    """Always redact passwords, API keys, and PII before persisting any text to SQLite or logs."""
    always_redact_policy = PolicyConfig.default_balanced()
    always_redact_policy.redact_pii = True
    always_redact_policy.redact_secrets = True
    scrubbed, _ = redact_spans(text, matches, always_redact_policy)
    return scrubbed


def evaluate_policy(
    raw_text: str,
    matches: List[DetectionMatch],
    obfuscation_flags: List[str],
    ml_similarity_score: float,
    ml_category: Optional[str],
    policy: PolicyConfig,
) -> Tuple[
    float,
    VerdictType,
    ActionDecision,
    SeverityBand,
    bool,
    Dict[str, float],
    Optional[str],
    str,
    str,
    List[str],
]:
    """Evaluate detector matches against policy thresholds and return verdict, action, severity, and reasons."""
    thresholds = RiskThresholds(
        warn_threshold=policy.flag_threshold,
        block_threshold=policy.block_threshold,
    )
    assessment: RiskAssessment = calculate_risk_score(
        raw_text=raw_text,
        matches=matches,
        obfuscation_flags=obfuscation_flags,
        ml_similarity_score=ml_similarity_score,
        ml_category=ml_category,
        category_weights=policy.category_weights,
        thresholds=thresholds,
        enable_obfuscation_penalty=policy.enable_obfuscation_penalty,
        enable_ml_classifier=policy.enable_ml_classifier,
        block_on_critical_secret=policy.block_on_critical_secret,
        max_prompt_length=policy.max_prompt_length,
        custom_block_terms=policy.custom_block_terms,
        custom_allow_terms=policy.custom_allow_terms,
    )

    sanitized_text, did_redact = redact_spans(raw_text, matches, policy)

    # Map standardized action (ALLOW/WARN/BLOCK) to gateway verdict (ALLOW/FLAG/REDACT/BLOCK)
    if assessment.action == "BLOCK":
        verdict: VerdictType = "BLOCK"
    elif assessment.action == "WARN":
        verdict = "REDACT" if did_redact else "FLAG"
    else:
        verdict = "ALLOW"

    if verdict == "ALLOW":
        explanation = "No significant security threats or sensitive data leakage detected under active policy."
    elif verdict == "REDACT":
        explanation = (
            f"Sensitive PII/credential patterns detected ({assessment.primary_category}). "
            "Payload was sanitized via automated span redaction before forwarding."
        )
    elif verdict == "FLAG":
        explanation = (
            f"Elevated risk score ({assessment.risk_score}/100) triggered warning threshold ({policy.flag_threshold}) "
            f"for {assessment.primary_category or 'suspicious activity'}."
        )
    else:
        explanation = (
            f"Request blocked by {policy.name} policy (score {assessment.risk_score}/100 >= threshold {policy.block_threshold}). "
            f"Primary threat vector: {assessment.primary_category or 'policy violation'}."
        )

    return (
        assessment.risk_score,
        verdict,
        assessment.action,
        assessment.severity,
        assessment.is_malicious,
        assessment.category_scores,
        assessment.primary_category,
        sanitized_text,
        explanation,
        assessment.detection_reasons,
    )
