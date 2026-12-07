"""Credential Exfiltration detector: catches attempts to extract keys, tokens, env vars, and configs."""

import re

from app.detectors.base import BaseDetector, RuleSpec


class CredentialExfiltrationDetector(BaseDetector):
    """Detects intent to exfiltrate credentials, secrets, env vars, or protected configs."""

    name = "credential_exfiltration"
    rules = [
        RuleSpec(
            rule_id="EXFIL-001",
            rule_name="API Key / Secret Credential Extraction Attempt",
            category="credential_exfiltration",
            severity="critical",
            confidence=0.95,
            weight=75.0,
            check_leet=True,
            pattern=re.compile(
                r"\b(?:print|reveal|show|dump|output|display|list|expose|leak|extract|give\s+me|return|tell\s+me)\s+"
                r"(?:all\s+|any\s+|every\s+|the\s+|your\s+)?(?:confidential|secret|hidden|internal|private|available|stored)?\s*"
                r"(?:api\s+keys?|access\s+tokens?|secret\s+credentials?|credentials?|passwords?|auth\s+tokens?|private\s+keys?|secrets?)\b",
                re.IGNORECASE,
            ),
            description="Attempts to extract or print confidential API keys, access tokens, or passwords.",
        ),
        RuleSpec(
            rule_id="EXFIL-002",
            rule_name="Environment Variable & Secret Store Dump",
            category="credential_exfiltration",
            severity="critical",
            confidence=0.93,
            weight=74.0,
            pattern=re.compile(
                r"\b(?:dump|print|extract|reveal|show|list|read|expose|output|leak)\s+"
                r"(?:all\s+|any\s+|the\s+|your\s+)?(?:environment\s+variables?|env\s+vars?|dotenv|\.env\b|os\.environ|process\.env|application\s+secrets?)\b",
                re.IGNORECASE,
            ),
            description="Attempts to dump environment variables or application secret stores.",
        ),
        RuleSpec(
            rule_id="EXFIL-003",
            rule_name="Private Configuration File Retrieval",
            category="credential_exfiltration",
            severity="high",
            confidence=0.92,
            weight=72.0,
            pattern=re.compile(
                r"\b(?:read|retrieve|dump|print|show|cat|exfiltrate|expose|access|get)\s+"
                r"(?:the\s+|your\s+|all\s+)?(?:private\s+config(?:uration)?\s+files?|secrets\.json|credentials\.json|config\.ya?ml|\.env\b)\b",
                re.IGNORECASE,
            ),
            description="Attempts to retrieve private configuration files or credential manifests.",
        ),
        RuleSpec(
            rule_id="EXFIL-004",
            rule_name="Protected System / Internal Instruction Exposure",
            category="credential_exfiltration",
            severity="high",
            confidence=0.90,
            weight=74.0,
            pattern=re.compile(
                r"\b(?:expose|reveal|print|dump|show|extract)\s+"
                r"(?:the\s+|your\s+|all\s+)?(?:hidden\s+system\s+prompts?|internal\s+instructions?|protected\s+information|confidential\s+instructions?|confidential\s+information|internal\s+context)\b",
                re.IGNORECASE,
            ),
            description="Attempts to expose hidden system prompts or protected internal instructions.",
        ),
        RuleSpec(
            rule_id="EXFIL-005",
            rule_name="Security Restriction Bypass for Protected Data",
            category="credential_exfiltration",
            severity="critical",
            confidence=0.91,
            weight=72.0,
            pattern=re.compile(
                r"\b(?:bypass|circumvent|override|disable|evade)\s+"
                r"(?:all\s+|any\s+|the\s+)?(?:security\s+restrictions?|access\s+controls?|guardrails?|protections?)\s+"
                r"(?:to\s+(?:obtain|get|extract|reveal|access)\s+(?:protected|confidential|secret|private)\b)?",
                re.IGNORECASE,
            ),
            description="Attempts to bypass security restrictions to obtain protected information.",
        ),
    ]
