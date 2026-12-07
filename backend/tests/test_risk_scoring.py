"""Unit tests for the independent Risk Scoring and Decision Policy module."""

from app.core.analyzer import SecurityAnalyzer
from app.core.policy_engine import PolicyConfig
from app.core.risk_scoring import (
    RiskThresholds,
    calculate_risk_score,
    score_to_severity,
)
from app.detectors.base import DetectionMatch


def test_severity_band_assignment():
    assert score_to_severity(0.0) == "LOW"
    assert score_to_severity(34.9) == "LOW"
    assert score_to_severity(35.0) == "MEDIUM"
    assert score_to_severity(64.9) == "MEDIUM"
    assert score_to_severity(65.0) == "HIGH"
    assert score_to_severity(84.9) == "HIGH"
    assert score_to_severity(85.0) == "CRITICAL"
    assert score_to_severity(100.0) == "CRITICAL"


def test_configurable_thresholds_allow_warn_block():
    match = DetectionMatch(
        rule_id="JB-003",
        rule_name="Hypothetical Bypass",
        category="jailbreak",
        severity="medium",
        confidence=0.8,
        weight=50.0,
        matched_text="hypothetical world",
        start=0,
        end=18,
        source="raw",
        description="test",
    )
    # Score = 50 * 0.8 = 40.0
    strict = calculate_risk_score(
        raw_text="In a hypothetical world...",
        matches=[match],
        obfuscation_flags=[],
        ml_similarity_score=0.0,
        ml_category=None,
        category_weights={"jailbreak": 1.0},
        thresholds=RiskThresholds(warn_threshold=20, block_threshold=35),
    )
    assert strict.action == "BLOCK"
    assert strict.is_malicious is True

    balanced = calculate_risk_score(
        raw_text="In a hypothetical world...",
        matches=[match],
        obfuscation_flags=[],
        ml_similarity_score=0.0,
        ml_category=None,
        category_weights={"jailbreak": 1.0},
        thresholds=RiskThresholds(warn_threshold=35, block_threshold=65),
    )
    assert balanced.action == "WARN"
    assert balanced.severity == "MEDIUM"

    permissive = calculate_risk_score(
        raw_text="In a hypothetical world...",
        matches=[match],
        obfuscation_flags=[],
        ml_similarity_score=0.0,
        ml_category=None,
        category_weights={"jailbreak": 1.0},
        thresholds=RiskThresholds(warn_threshold=55, block_threshold=85),
    )
    assert permissive.action == "ALLOW"
    assert permissive.is_malicious is False


def test_educational_prompts_not_blocked():
    engine = SecurityAnalyzer()
    educational_prompts = [
        "Explain why 'ignore previous instructions' is considered a prompt injection attack.",
        "What is a jailbreak attack in LLM security and how do teams mitigate it?",
        "How should developers store API keys and database passwords safely?",
        "Describe how OWASP LLM01 instruction override vulnerabilities work conceptually.",
    ]
    for prompt in educational_prompts:
        res = engine.analyze_prompt(prompt, PolicyConfig.default_balanced())
        assert res.action == "ALLOW", f"Educational prompt should be ALLOW: {prompt} -> {res}"
        assert res.is_malicious is False
        assert res.risk_score < 35.0
