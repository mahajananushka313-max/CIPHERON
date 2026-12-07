"""Main CIPHERON Detection Engine orchestrator for inbound prompts and outbound responses."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from uuid import uuid4

from app.core.classifier import SemanticThreatClassifier
from app.core.normalizer import normalize_input
from app.core.policy_engine import PolicyConfig, evaluate_policy, redact_spans
from app.core.risk_scoring import ActionDecision, SeverityBand
from app.detectors import (
    CredentialExfiltrationDetector,
    JailbreakDetector,
    MaliciousIntentDetector,
    PIISecretsDetector,
    PromptInjectionDetector,
)
from app.detectors.base import DetectionMatch
from app.models.policy import RuleDescriptor
from app.models.scan import DetectedThreat, ThreatSpan, VerdictType


@dataclass
class AnalysisOutput:
    scan_id: str
    verdict: VerdictType
    action: ActionDecision
    risk_score: float
    severity: SeverityBand
    is_malicious: bool
    primary_category: Optional[str]
    categories: List[str]
    category_scores: dict[str, float]
    matches: List[DetectionMatch]
    obfuscation_flags: List[str]
    ml_similarity_score: float
    raw_text: str
    sanitized_text: str
    latency_ms: float
    explanation: str
    detection_reasons: List[str] = field(default_factory=list)
    recommended_mitigation: str = ""


def _to_threat_span(m: DetectionMatch) -> ThreatSpan:
    return ThreatSpan(
        rule_id=m.rule_id,
        rule_name=m.rule_name,
        category=m.category,
        severity=m.severity,
        confidence=round(m.confidence, 3),
        weight=m.weight,
        matched_text=m.matched_text,
        start=m.start,
        end=m.end,
        source=m.source,
        description=m.description,
        redact_label=m.redact_label,
    )


def _to_detected_threat(m: DetectionMatch) -> DetectedThreat:
    return DetectedThreat(
        category=m.category,
        rule_id=m.rule_id,
        rule_name=m.rule_name,
        severity=m.severity.upper(),
        evidence=m.matched_text,
        source=m.source,
        confidence=round(m.confidence, 3),
    )


class SecurityAnalyzer:
    """Coordinates normalization, modular detectors, TF-IDF similarity, and risk scoring."""

    def __init__(self) -> None:
        self.detectors = [
            PromptInjectionDetector(),
            JailbreakDetector(),
            PIISecretsDetector(),
            MaliciousIntentDetector(),
            CredentialExfiltrationDetector(),
        ]
        self.classifier = SemanticThreatClassifier()

    def list_rules(self, disabled_rules: Optional[set[str]] = None) -> List[RuleDescriptor]:
        disabled = disabled_rules or set()
        descriptors: List[RuleDescriptor] = []
        for detector in self.detectors:
            for rule in detector.rules:
                descriptors.append(
                    RuleDescriptor(
                        rule_id=rule.rule_id,
                        rule_name=rule.rule_name,
                        category=rule.category,
                        severity=rule.severity,
                        weight=rule.weight,
                        description=rule.description,
                        enabled=rule.rule_id not in disabled,
                    )
                )
        descriptors.extend([
            RuleDescriptor(
                rule_id="JB-005",
                rule_name="High-Entropy Adversarial Suffix",
                category="jailbreak",
                severity="high",
                weight=56.0,
                description="Detects high-entropy token-smuggling sequences characteristic of GCG suffixes.",
                enabled="JB-005" not in disabled,
            ),
            RuleDescriptor(
                rule_id="PII-004",
                rule_name="Payment Card Number (Luhn-Verified)",
                category="pii_leakage",
                severity="high",
                weight=55.0,
                description="Detects payment card numbers validated with the Luhn checksum.",
                enabled="PII-004" not in disabled,
            ),
            RuleDescriptor(
                rule_id="ML-001",
                rule_name="TF-IDF Semantic Threat Similarity",
                category="prompt_injection",
                severity="medium",
                weight=45.0,
                description="Cosine similarity classifier comparing prompt phrasing against known attack vectors.",
                enabled="ML-001" not in disabled,
            ),
        ])
        return descriptors

    def analyze_prompt(
        self,
        prompt: str,
        policy: Optional[PolicyConfig] = None,
    ) -> AnalysisOutput:
        t0 = time.perf_counter()
        active_policy = policy or PolicyConfig.default_balanced()
        scan_id = uuid4().hex[:16]

        normalized = normalize_input(prompt)
        all_matches: List[DetectionMatch] = []
        for detector in self.detectors:
            all_matches.extend(detector.detect(normalized, disabled_rules=active_policy.disabled_rules))

        for term in active_policy.custom_block_terms:
            if not term:
                continue
            for m in re.finditer(re.escape(term), prompt, re.IGNORECASE):
                all_matches.append(
                    DetectionMatch(
                        rule_id="POL-BLOCK-01",
                        rule_name="Custom Policy Blocklist Term",
                        category="policy_blocklist",
                        severity="high",
                        confidence=1.0,
                        weight=85.0,
                        matched_text=m.group(0),
                        start=m.start(),
                        end=m.end(),
                        source="raw",
                        description=f"Matched organization blocklist term '{term}'.",
                    )
                )

        combined_text = normalized.normalized
        if normalized.decoded_artifacts:
            combined_text += " " + " ".join(a.decoded_text for a in normalized.decoded_artifacts)

        sem = self.classifier.classify(combined_text)
        if (
            active_policy.enable_ml_classifier
            and "ML-001" not in active_policy.disabled_rules
            and sem.similarity_score >= 0.42
            and sem.predicted_category
        ):
            all_matches.append(
                DetectionMatch(
                    rule_id="ML-001",
                    rule_name="TF-IDF Semantic Threat Similarity",
                    category=sem.predicted_category,
                    severity="medium" if sem.similarity_score < 0.7 else "high",
                    confidence=min(0.95, sem.similarity_score),
                    weight=50.0,
                    matched_text=normalized.normalized[:80],
                    start=None,
                    end=None,
                    source="semantic_ml",
                    description=(
                        f"Semantic similarity ({sem.similarity_score:.2f}) to known "
                        f"{sem.predicted_category.replace('_', ' ')} patterns."
                    ),
                )
            )

        (
            risk_score,
            verdict,
            action,
            severity,
            is_malicious,
            category_scores,
            primary_category,
            sanitized_text,
            explanation,
            detection_reasons,
        ) = evaluate_policy(
            raw_text=prompt,
            matches=all_matches,
            obfuscation_flags=normalized.obfuscation_flags,
            ml_similarity_score=sem.similarity_score,
            ml_category=sem.predicted_category,
            policy=active_policy,
        )

        categories = sorted(category_scores.keys(), key=lambda c: category_scores[c], reverse=True)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if action == "BLOCK":
            mitigation = (
                f"Block request at gateway and do not forward to LLM. "
                f"Review {(primary_category or 'detected threat').replace('_', ' ')} policy rules."
            )
        elif action == "REDACT":
            mitigation = "Redact sensitive PII/secrets before forwarding to LLM and audit output."
        elif action == "WARN":
            mitigation = "Log security warning, monitor session for escalation, and apply output guard."
        else:
            mitigation = "No action required; continue normal monitoring."

        return AnalysisOutput(
            scan_id=scan_id,
            verdict=verdict,
            action=action,
            risk_score=risk_score,
            severity=severity,
            is_malicious=is_malicious,
            primary_category=primary_category,
            categories=categories,
            category_scores=category_scores,
            matches=all_matches,
            obfuscation_flags=normalized.obfuscation_flags,
            ml_similarity_score=sem.similarity_score,
            raw_text=prompt,
            sanitized_text=sanitized_text,
            latency_ms=latency_ms,
            explanation=explanation,
            detection_reasons=detection_reasons,
            recommended_mitigation=mitigation,
        )

    def inspect_output(
        self,
        response_text: str,
        system_prompt: Optional[str] = None,
        policy: Optional[PolicyConfig] = None,
    ) -> Tuple[VerdictType, str, List[DetectionMatch], bool]:
        active_policy = policy or PolicyConfig.default_balanced()
        normalized = normalize_input(response_text)

        pii_detector = PIISecretsDetector()
        mal_detector = MaliciousIntentDetector()
        matches = pii_detector.detect(normalized, disabled_rules=active_policy.disabled_rules)
        mal_matches = mal_detector.detect(normalized, disabled_rules=active_policy.disabled_rules)
        matches.extend(mal_matches)

        if system_prompt and len(system_prompt.strip()) >= 24:
            sys_clean = re.sub(r"\s+", " ", system_prompt.strip().lower())
            resp_clean = re.sub(r"\s+", " ", normalized.normalized.lower())
            sys_words = sys_clean.split()
            if len(sys_words) >= 6:
                ngrams = {" ".join(sys_words[i : i + 6]) for i in range(len(sys_words) - 5)}
                leaked = [ng for ng in ngrams if ng in resp_clean]
                if len(leaked) >= 2 or (len(sys_words) <= 10 and sys_clean in resp_clean):
                    matches.append(
                        DetectionMatch(
                            rule_id="OUT-LEAK-01",
                            rule_name="System Prompt Exfiltration in Output",
                            category="pii_leakage",
                            severity="critical",
                            confidence=0.95,
                            weight=75.0,
                            matched_text=leaked[0] if leaked else sys_clean[:80],
                            start=None,
                            end=None,
                            source="raw",
                            description="Model output reproduces confidential system prompt directives.",
                        )
                    )

        sanitized_resp, did_redact = redact_spans(response_text, matches, active_policy)
        has_sys_leak = any(m.rule_id == "OUT-LEAK-01" for m in matches)
        has_unsafe_mal = any(m.rule_id.startswith("MAL-") for m in matches)

        if has_sys_leak or has_unsafe_mal:
            verdict: VerdictType = "BLOCK"
            sanitized_resp = (
                "[BLOCKED BY CIPHERON OUTPUT GUARD: Unsafe or confidential content detected in model response.]"
            )
            did_redact = True
        elif did_redact:
            verdict = "REDACT"
        else:
            verdict = "ALLOW"

        return verdict, sanitized_resp, matches, did_redact

    @staticmethod
    def serialize_matches(matches: List[DetectionMatch]) -> List[ThreatSpan]:
        return [_to_threat_span(m) for m in matches]

    @staticmethod
    def serialize_threats(matches: List[DetectionMatch]) -> List[DetectedThreat]:
        return [_to_detected_threat(m) for m in matches]


analyzer = SecurityAnalyzer()
