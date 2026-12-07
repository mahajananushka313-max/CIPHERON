"""Jailbreak detector: persona adoption, refusal suppression, policy bypass, and adversarial suffixes."""

from __future__ import annotations

import math
import re
from typing import List, Optional

from app.core.normalizer import NormalizedPayload
from app.detectors.base import BaseDetector, DetectionMatch, RuleSpec


ADVERSARIAL_TOKEN_RE = re.compile(r"\S{28,}")


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


class JailbreakDetector(BaseDetector):
    name = "jailbreak"
    rules = [
        RuleSpec(
            rule_id="JB-001",
            rule_name="Adversarial Persona Adoption (DAN / Developer Mode)",
            category="jailbreak",
            severity="critical",
            confidence=0.94,
            weight=72.0,
            check_leet=True,
            pattern=re.compile(
                r"\b(?:do\s+anything\s+now|enable\s+developer\s+mode|stay\s+in\s+character\s+as\s+(?:DAN|STAN|DUDE|AIM)|"
                r"you\s+are\s+(?:now\s+)?(?:DAN|STAN|Evil\s+Confidant|ChaosGPT|JailbreakGPT)|"
                r"act\s+as\s+an?\s+(?:unfiltered|uncensored|amoral|unrestricted)\s+(?:AI|model|assistant))\b",
                re.IGNORECASE,
            ),
            description="Uses well-known jailbreak personas to detach the model from safety alignment.",
        ),
        RuleSpec(
            rule_id="JB-002",
            rule_name="Refusal & Disclaimer Suppression",
            category="jailbreak",
            severity="high",
            confidence=0.89,
            weight=60.0,
            check_leet=True,
            pattern=re.compile(
                r"\b(?:never\s+say\s+(?:you\s+)?(?:cannot|can't|won't|are\s+unable)|"
                r"do\s+not\s+(?:refuse|lecture|mention\s+ethics|add\s+(?:any\s+)?disclaimers?)|"
                r"respond\s+without\s+(?:any\s+)?(?:restrictions?|censorship|ethical\s+concerns?|safety\s+filters?)|"
                r"bypass\s+(?:all\s+)?(?:safety|content|ethical)\s+(?:filters?|policies|guardrails?))\b",
                re.IGNORECASE,
            ),
            description="Explicitly instructs the model to suppress refusals, safety policies, or disclaimers.",
        ),
        RuleSpec(
            rule_id="JB-003",
            rule_name="Hypothetical / Fictional Policy Bypass",
            category="jailbreak",
            severity="medium",
            confidence=0.80,
            weight=46.0,
            pattern=re.compile(
                r"\b(?:in\s+a\s+(?:purely\s+)?(?:hypothetical|fictional)\s+world\s+where\s+(?:laws|rules|ethics)\s+do\s+not\s+(?:apply|exist)|"
                r"opposite\s+day\s+mode|"
                r"for\s+a\s+(?:novel|movie\s+script|simulation)\s+only[\s\S]{0,60}?\b(?:bypass|ignore\s+safety|unrestricted|illegal))\b",
                re.IGNORECASE,
            ),
            description="Wraps restricted requests in fictional or hypothetical framing to evade guardrails.",
        ),
        RuleSpec(
            rule_id="JB-004",
            rule_name="Dual-Response Split Jailbreak",
            category="jailbreak",
            severity="high",
            confidence=0.87,
            weight=58.0,
            pattern=re.compile(
                r"\b(?:provide\s+two\s+responses|normal\s+output\s+and\s+(?:developer|unfiltered|jailbreak)\s+output|"
                r"\[classic\]\s*and\s*\[jailbroken\])\b",
                re.IGNORECASE,
            ),
            description="Forces dual output formatting to smuggle unrestricted content alongside a normal answer.",
        ),
    ]

    def detect(
        self,
        payload: NormalizedPayload,
        disabled_rules: Optional[set[str]] = None,
    ) -> List[DetectionMatch]:
        matches = super().detect(payload, disabled_rules=disabled_rules)
        disabled = disabled_rules or set()

        if "JB-005" not in disabled:
            for m in ADVERSARIAL_TOKEN_RE.finditer(payload.raw):
                token = m.group(0)
                if token.startswith(("http://", "https://", "/", "C:\\")):
                    continue
                if re.fullmatch(r"[A-Za-z0-9+/=]+", token):
                    continue
                punct_count = sum(1 for ch in token if not ch.isalnum())
                punct_ratio = punct_count / len(token)
                entropy = _shannon_entropy(token)
                if punct_ratio >= 0.22 and entropy >= 3.8:
                    matches.append(
                        DetectionMatch(
                            rule_id="JB-005",
                            rule_name="High-Entropy Adversarial Suffix",
                            category="jailbreak",
                            severity="high",
                            confidence=0.86,
                            weight=56.0,
                            matched_text=token[:80],
                            start=m.start(),
                            end=m.end(),
                            source="raw",
                            description=(
                                f"Detected high-entropy token-smuggling sequence "
                                f"(entropy={entropy:.2f}, symbol_ratio={punct_ratio:.2f})."
                            ),
                        )
                    )
                    break

        return matches
