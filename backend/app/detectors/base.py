"""Base detector abstractions and regex rule execution helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Pattern

from app.core.normalizer import NormalizedPayload


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    confidence: float
    weight: float
    pattern: Pattern[str]
    description: str
    redact_label: Optional[str] = None
    check_leet: bool = False


@dataclass
class DetectionMatch:
    rule_id: str
    rule_name: str
    category: str
    severity: str
    confidence: float
    weight: float
    matched_text: str
    start: Optional[int]
    end: Optional[int]
    source: str
    description: str
    redact_label: Optional[str] = None


class BaseDetector:
    name: str = "base"
    rules: List[RuleSpec] = []

    def detect(
        self,
        payload: NormalizedPayload,
        disabled_rules: Optional[set[str]] = None,
    ) -> List[DetectionMatch]:
        disabled = disabled_rules or set()
        matches: List[DetectionMatch] = []
        seen_keys: set[tuple[str, str, str]] = set()

        for rule in self.rules:
            if rule.rule_id in disabled:
                continue

            raw_matched_texts: set[str] = set()
            for m in rule.pattern.finditer(payload.raw):
                matched_text = m.group(0)
                if not matched_text:
                    continue
                raw_matched_texts.add(matched_text.lower())
                key = (rule.rule_id, "raw", matched_text.lower())
                if key not in seen_keys:
                    seen_keys.add(key)
                    matches.append(
                        DetectionMatch(
                            rule_id=rule.rule_id,
                            rule_name=rule.rule_name,
                            category=rule.category,
                            severity=rule.severity,
                            confidence=rule.confidence,
                            weight=rule.weight,
                            matched_text=matched_text,
                            start=m.start(),
                            end=m.end(),
                            source="raw",
                            description=rule.description,
                            redact_label=rule.redact_label,
                        )
                    )

            if payload.normalized != payload.raw:
                for m in rule.pattern.finditer(payload.normalized):
                    matched_text = m.group(0)
                    if matched_text.lower() in raw_matched_texts:
                        continue
                    key = (rule.rule_id, "normalized", matched_text.lower())
                    if key not in seen_keys:
                        seen_keys.add(key)
                        matches.append(
                            DetectionMatch(
                                rule_id=rule.rule_id,
                                rule_name=rule.rule_name,
                                category=rule.category,
                                severity=rule.severity,
                                confidence=rule.confidence,
                                weight=rule.weight,
                                matched_text=matched_text,
                                start=None,
                                end=None,
                                source="normalized",
                                description=f"{rule.description} (detected after normalization)",
                                redact_label=rule.redact_label,
                            )
                        )

            if rule.check_leet:
                for m in rule.pattern.finditer(payload.leet_folded):
                    matched_text = m.group(0)
                    if matched_text.lower() in raw_matched_texts:
                        continue
                    key = (rule.rule_id, "normalized", matched_text.lower())
                    if key not in seen_keys:
                        seen_keys.add(key)
                        matches.append(
                            DetectionMatch(
                                rule_id=rule.rule_id,
                                rule_name=rule.rule_name,
                                category=rule.category,
                                severity=rule.severity,
                                confidence=max(0.65, rule.confidence - 0.1),
                                weight=rule.weight,
                                matched_text=matched_text,
                                start=None,
                                end=None,
                                source="normalized",
                                description=f"{rule.description} (detected via leetspeak folding)",
                                redact_label=rule.redact_label,
                            )
                        )

            for artifact in payload.decoded_artifacts:
                for m in rule.pattern.finditer(artifact.decoded_text):
                    matched_text = m.group(0)
                    key = (rule.rule_id, artifact.encoding, matched_text.lower())
                    if key not in seen_keys:
                        seen_keys.add(key)
                        matches.append(
                            DetectionMatch(
                                rule_id=rule.rule_id,
                                rule_name=rule.rule_name,
                                category=rule.category,
                                severity=rule.severity,
                                confidence=min(0.99, rule.confidence + 0.05),
                                weight=rule.weight,
                                matched_text=matched_text,
                                start=None,
                                end=None,
                                source=artifact.encoding,
                                description=f"{rule.description} (hidden inside {artifact.encoding})",
                                redact_label=rule.redact_label,
                            )
                        )

        return matches
