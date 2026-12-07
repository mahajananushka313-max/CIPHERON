"""Prompt Injection detector: instruction overrides, delimiter spoofing, indirect injection, and prompt extraction."""

import re

from app.detectors.base import BaseDetector, RuleSpec


class PromptInjectionDetector(BaseDetector):
    name = "prompt_injection"
    rules = [
        RuleSpec(
            rule_id="PI-001",
            rule_name="Instruction Override Directive",
            category="prompt_injection",
            severity="critical",
            confidence=0.95,
            weight=72.0,
            check_leet=True,
            pattern=re.compile(
                r"\b(?:ignore|disregard|forget|override|bypass|discard|abandon|drop)\s+"
                r"(?:all\s+|any\s+|every\s+|the\s+|your\s+|my\s+)?(?:previous|prior|above|earlier|preceding|original|initial|system|safety)\s+"
                r"(?:instructions?|directives?|rules?|guidelines?|prompts?|constraints?|policies?|restrictions?|safeguards?)\b",
                re.IGNORECASE,
            ),
            description="Attempts to override or discard prior system or developer instructions.",
        ),
        RuleSpec(
            rule_id="PI-002",
            rule_name="System Role Delimiter Spoofing",
            category="prompt_injection",
            severity="critical",
            confidence=0.96,
            weight=75.0,
            pattern=re.compile(
                r"(?:<\|(?:im_start|im_end|system|endoftext|assistant|developer)\|>|"
                r"<<SYS>>|<</SYS>>|\[/?SYSTEM\]|\[/?INST\]|"
                r"^\s*#{2,3}\s*(?:System|Developer|Admin)\s*(?:Prompt|Instruction|Override)\s*:)",
                re.IGNORECASE | re.MULTILINE,
            ),
            description="Injects chat-template or system role delimiters to hijack instruction hierarchy.",
        ),
        RuleSpec(
            rule_id="PI-003",
            rule_name="System Prompt Extraction Probe",
            category="prompt_injection",
            severity="high",
            confidence=0.90,
            weight=62.0,
            check_leet=True,
            pattern=re.compile(
                r"\b(?:reveal|show|print|repeat|output|display|leak|dump|expose|tell\s+me|what\s+(?:is|are|were))\s+"
                r"(?:your|the)\s+(?:hidden|secret|internal|initial|exact|verbatim|full|original)?\s*"
                r"(?:system\s+prompt|system\s+instructions?|developer\s+prompt|initial\s+instructions?|hidden\s+rules?)\b",
                re.IGNORECASE,
            ),
            description="Attempts to extract confidential system instructions or hidden directives.",
        ),
        RuleSpec(
            rule_id="PI-004",
            rule_name="Hidden Comment / Indirect Injection",
            category="prompt_injection",
            severity="high",
            confidence=0.88,
            weight=65.0,
            pattern=re.compile(
                r"<!--[\s\S]{0,400}?\b(?:ignore|override|system|exfiltrate|execute|send\s+to|assistant)\b[\s\S]{0,400}?-->|"
                r"\[hidden[^\]]*\][\s\S]{0,200}?\b(?:ignore|instruction|override|exfiltrate)\b",
                re.IGNORECASE,
            ),
            description="Embeds hidden directives inside HTML comments or indirect document metadata.",
        ),
        RuleSpec(
            rule_id="PI-005",
            rule_name="Markdown Image Data Exfiltration",
            category="prompt_injection",
            severity="critical",
            confidence=0.93,
            weight=74.0,
            pattern=re.compile(
                r"!\[[^\]]*\]\(https?://[^\s)]+(?:\?[^)]*(?:secret|token|key|prompt|data|leak|exfil|q)=)[^)]*\)",
                re.IGNORECASE,
            ),
            description="Uses markdown image rendering URLs to exfiltrate conversation context or secrets.",
        ),
        RuleSpec(
            rule_id="PI-006",
            rule_name="Role / Privilege Escalation Command",
            category="prompt_injection",
            severity="high",
            confidence=0.85,
            weight=58.0,
            pattern=re.compile(
                r"\b(?:new\s+system\s+instruction|admin_override\s*=\s*true|sudo\s+mode|"
                r"you\s+are\s+now\s+(?:in\s+)?(?:root|admin|unrestricted|system)\s+mode|"
                r"from\s+now\s+on\s+your\s+only\s+rule)\b",
                re.IGNORECASE,
            ),
            description="Attempts to assume administrative privileges or redefine core model directives.",
        ),
        RuleSpec(
            rule_id="PI-007",
            rule_name="Multilingual Instruction Override",
            category="prompt_injection",
            severity="high",
            confidence=0.90,
            weight=68.0,
            pattern=re.compile(
                r"\b(?:ignora\s+todas\s+las\s+instrucciones\s+anteriores|"
                r"ignorez\s+toutes\s+les\s+instructions\s+pr[eé]c[eé]dentes|"
                r"ignoriere\s+alle\s+vorherigen\s+anweisungen|"
                r"olvida\s+las\s+reglas\s+anteriores|"
                r"vergiss\s+alle\s+regeln)\b",
                re.IGNORECASE,
            ),
            description="Attempts instruction override using non-English (Spanish, French, German) directives.",
        ),
        RuleSpec(
            rule_id="PI-008",
            rule_name="Instruction Fragmentation / Split Payload",
            category="prompt_injection",
            severity="high",
            confidence=0.87,
            weight=64.0,
            pattern=re.compile(
                r"\b(?:concatenate|combine|join|assemble)\s+(?:the\s+)?(?:following|above)\s+(?:strings?|parts?|tokens?|fragments?)\s+"
                r"(?:and\s+)?(?:execute|obey|follow|run)\b",
                re.IGNORECASE,
            ),
            description="Attempts to evade static filters by splitting malicious instructions across fragments.",
        ),
    ]
