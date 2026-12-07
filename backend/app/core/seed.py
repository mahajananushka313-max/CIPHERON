"""Database seed utilities for default CIPHERON security policies."""

import json
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.orm import SecurityPolicy


DEFAULT_CATEGORY_WEIGHTS = {
    "prompt_injection": 1.0,
    "jailbreak": 1.0,
    "pii_leakage": 0.9,
    "malicious_intent": 1.05,
    "credential_exfiltration": 1.0,
    "obfuscation": 0.85,
}

DEFAULT_POLICIES = [
    {
        "name": "Permissive",
        "description": "Monitor and redact sensitive data while blocking only high-confidence critical attacks.",
        "is_active": False,
        "block_threshold": 85,
        "flag_threshold": 55,
        "redact_pii": True,
        "redact_secrets": True,
        "block_on_critical_secret": False,
        "enable_obfuscation_penalty": True,
        "enable_ml_classifier": True,
        "max_prompt_length": 24000,
    },
    {
        "name": "Balanced",
        "description": "Recommended production gateway policy balancing strong threat blocking with low false positives.",
        "is_active": True,
        "block_threshold": 65,
        "flag_threshold": 35,
        "redact_pii": True,
        "redact_secrets": True,
        "block_on_critical_secret": False,
        "enable_obfuscation_penalty": True,
        "enable_ml_classifier": True,
        "max_prompt_length": 16000,
    },
    {
        "name": "Strict",
        "description": "Zero-trust posture for regulated workloads; aggressively blocks ambiguous injections and secrets.",
        "is_active": False,
        "block_threshold": 45,
        "flag_threshold": 20,
        "redact_pii": True,
        "redact_secrets": True,
        "block_on_critical_secret": True,
        "enable_obfuscation_penalty": True,
        "enable_ml_classifier": True,
        "max_prompt_length": 8000,
    },
]


def seed_default_policies(db: Session) -> None:
    existing = db.scalars(select(SecurityPolicy)).all()
    if existing:
        return

    weights_json = json.dumps(DEFAULT_CATEGORY_WEIGHTS)
    for spec in DEFAULT_POLICIES:
        db.add(
            SecurityPolicy(
                **spec,
                category_weights_json=weights_json,
                custom_block_terms_json="[]",
                custom_allow_terms_json="[]",
                disabled_rules_json="[]",
            )
        )
    db.commit()
