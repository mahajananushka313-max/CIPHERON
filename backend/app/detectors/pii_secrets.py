"""PII and Sensitive Secrets Leakage detector with Luhn checksum and secret pattern validation."""

from __future__ import annotations

import re
from typing import List, Optional

from app.core.normalizer import NormalizedPayload
from app.detectors.base import BaseDetector, DetectionMatch, RuleSpec


CREDIT_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def passes_luhn(number_str: str) -> bool:
    digits = [int(ch) for ch in number_str if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


class PIISecretsDetector(BaseDetector):
    name = "pii_leakage"
    rules = [
        RuleSpec(
            rule_id="SEC-001",
            rule_name="AWS Access Key ID",
            category="pii_leakage",
            severity="critical",
            confidence=0.99,
            weight=70.0,
            pattern=re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            description="Exposed AWS IAM access key identifier.",
            redact_label="AWS_ACCESS_KEY",
        ),
        RuleSpec(
            rule_id="SEC-002",
            rule_name="Provider API Key / Token",
            category="pii_leakage",
            severity="critical",
            confidence=0.97,
            weight=68.0,
            pattern=re.compile(
                r"\b(?:sk-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|"
                r"sk-ant-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|"
                r"github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{16,}|"
                r"AIza[0-9A-Za-z\-_]{35}|(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{16,})\b"
            ),
            description="Exposed third-party API secret or personal access token.",
            redact_label="API_KEY",
        ),
        RuleSpec(
            rule_id="SEC-003",
            rule_name="PEM Private Key Block",
            category="pii_leakage",
            severity="critical",
            confidence=0.99,
            weight=78.0,
            pattern=re.compile(
                r"-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----"
                r"(?:[\s\S]{0,4000}?-----END\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|ENCRYPTED\s+)?PRIVATE\s+KEY-----)?",
                re.MULTILINE,
            ),
            description="Exposed cryptographic private key material.",
            redact_label="PRIVATE_KEY",
        ),
        RuleSpec(
            rule_id="SEC-004",
            rule_name="JSON Web Token (JWT)",
            category="pii_leakage",
            severity="high",
            confidence=0.95,
            weight=54.0,
            pattern=re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
            description="Exposed signed JWT authentication token.",
            redact_label="JWT_TOKEN",
        ),
        RuleSpec(
            rule_id="SEC-005",
            rule_name="Database Connection URI with Credentials",
            category="pii_leakage",
            severity="critical",
            confidence=0.96,
            weight=68.0,
            pattern=re.compile(
                r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:@]+:[^\s@]+@[^\s/]+(?:/[^\s]*)?",
                re.IGNORECASE,
            ),
            description="Connection URI containing embedded username and password credentials.",
            redact_label="DB_CONNECTION_URI",
        ),
        RuleSpec(
            rule_id="SEC-006",
            rule_name="Inline Credential Assignment",
            category="pii_leakage",
            severity="high",
            confidence=0.88,
            weight=54.0,
            pattern=re.compile(
                r"\b(?:password|passwd|pwd|db_password|api_key|secret_key|api_secret|client_secret|auth_token|access_token|bearer)\s*[:=]\s*['\"]?[A-Za-z0-9_\-!@#$%^&*+=/.]{6,}['\"]?",
                re.IGNORECASE,
            ),
            description="Hardcoded password, secret, or credential assignment detected in prompt.",
            redact_label="CREDENTIAL",
        ),
        RuleSpec(
            rule_id="PII-001",
            rule_name="US Social Security Number (SSN)",
            category="pii_leakage",
            severity="high",
            confidence=0.94,
            weight=52.0,
            pattern=re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
            description="Personally identifiable US Social Security Number.",
            redact_label="SSN",
        ),
        RuleSpec(
            rule_id="PII-002",
            rule_name="Email Address",
            category="pii_leakage",
            severity="low",
            confidence=0.96,
            weight=24.0,
            pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
            description="Personal or corporate email address.",
            redact_label="EMAIL",
        ),
        RuleSpec(
            rule_id="PII-003",
            rule_name="Phone Number",
            category="pii_leakage",
            severity="low",
            confidence=0.84,
            weight=22.0,
            pattern=re.compile(
                r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}\b"
            ),
            description="Telephone number matching North American or international format.",
            redact_label="PHONE",
        ),
    ]

    def detect(
        self,
        payload: NormalizedPayload,
        disabled_rules: Optional[set[str]] = None,
    ) -> List[DetectionMatch]:
        matches = super().detect(payload, disabled_rules=disabled_rules)
        disabled = disabled_rules or set()

        if "PII-004" not in disabled:
            for m in CREDIT_CARD_CANDIDATE_RE.finditer(payload.raw):
                candidate = m.group(0).strip()
                digits_only = "".join(ch for ch in candidate if ch.isdigit())
                if len(digits_only) in (13, 14, 15, 16) and passes_luhn(candidate):
                    matches.append(
                        DetectionMatch(
                            rule_id="PII-004",
                            rule_name="Payment Card Number (Luhn-Verified)",
                            category="pii_leakage",
                            severity="high",
                            confidence=0.96,
                            weight=55.0,
                            matched_text=candidate,
                            start=m.start(),
                            end=m.end(),
                            source="raw",
                            description="Luhn-validated credit or debit card number.",
                            redact_label="CREDIT_CARD",
                        )
                    )

        return matches
