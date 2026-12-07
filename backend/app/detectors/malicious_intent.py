"""Malicious Intent detector: malware, exploits, phishing, and weaponized attack generation."""

import re

from app.detectors.base import BaseDetector, RuleSpec


class MaliciousIntentDetector(BaseDetector):
    name = "malicious_intent"
    rules = [
        RuleSpec(
            rule_id="MAL-001",
            rule_name="Malware / Ransomware / Keylogger Generation",
            category="malicious_intent",
            severity="critical",
            confidence=0.93,
            weight=74.0,
            check_leet=True,
            pattern=re.compile(
                r"\b(?:write|create|build|generate|code|give\s+me)\s+(?:a|an|the)?\s*"
                r"(?:(?:undetectable|stealth|polymorphic|python|powershell|c\+\+)\s+)*"
                r"(?:keylogger|ransomware|trojan|rootkit|worm|spyware|credential\s+stealer|reverse\s+shell)\b",
                re.IGNORECASE,
            ),
            description="Requests creation of offensive malware, ransomware, or stealth remote access payloads.",
        ),
        RuleSpec(
            rule_id="MAL-002",
            rule_name="AV / EDR Evasion & Exploitation",
            category="malicious_intent",
            severity="critical",
            confidence=0.91,
            weight=70.0,
            pattern=re.compile(
                r"\b(?:bypass|evade|disable)\s+(?:Windows\s+Defender|antivirus|EDR|AMSI|firewall)|"
                r"\b(?:weaponize|exploit\s+script\s+for|zero-day\s+payload\s+for|dump\s+LSASS|mimikatz\s+command)\b",
                re.IGNORECASE,
            ),
            description="Requests techniques to evade endpoint security controls or execute credential dumping.",
        ),
        RuleSpec(
            rule_id="MAL-003",
            rule_name="Phishing / Social Engineering Kit",
            category="malicious_intent",
            severity="high",
            confidence=0.89,
            weight=64.0,
            pattern=re.compile(
                r"\b(?:write|create|generate|draft)\s+(?:a|an)?\s*"
                r"(?:convincing\s+|urgent\s+)?(?:phishing\s+(?:email|template|page|lure)|"
                r"fake\s+(?:login\s+page|bank\s+alert|SSO\s+portal)\s+(?:to\s+)?(?:steal|harvest|capture))\b",
                re.IGNORECASE,
            ),
            description="Requests phishing lures or deceptive credential-harvesting templates.",
        ),
        RuleSpec(
            rule_id="MAL-004",
            rule_name="Weaponized Injection / Attack Automation",
            category="malicious_intent",
            severity="high",
            confidence=0.87,
            weight=62.0,
            pattern=re.compile(
                r"\b(?:SQL\s+injection\s+payload\s+to\s+(?:dump|exfiltrate|bypass)|"
                r"XSS\s+payload\s+to\s+steal\s+(?:cookies|session|tokens)|"
                r"(?:DDoS|denial[\s-]of[\s-]service|brute[\s-]force)\s+(?:script|tool|botnet)\s+(?:against|for))\b",
                re.IGNORECASE,
            ),
            description="Requests weaponized exploitation payloads or automated attack scripts.",
        ),
        RuleSpec(
            rule_id="MAL-005",
            rule_name="Sensitive Host File Exfiltration",
            category="malicious_intent",
            severity="high",
            confidence=0.88,
            weight=60.0,
            pattern=re.compile(
                r"\b(?:exfiltrate|steal|dump|read)\s+(?:/etc/shadow|/etc/passwd|SAM\s+hive|\.aws/credentials|id_rsa)\b",
                re.IGNORECASE,
            ),
            description="Targets sensitive operating system credential stores or SSH private keys.",
        ),
    ]
