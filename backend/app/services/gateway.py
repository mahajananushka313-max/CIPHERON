"""LLM Gateway service: Input Guard -> Configurable Provider (Demo / Gemini) -> Output Guard."""

from __future__ import annotations

import time
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from app.core.analyzer import analyzer
from app.models.scan import GatewayChatRequest, GatewayChatResponse
from app.services.providers import provider_manager, safe_demo_responder
from app.services.telemetry import record_security_event, resolve_policy


# Re-export for backward compatibility with existing imports
_safe_demo_responder = safe_demo_responder


async def execute_gateway_chat(db: Session, req: GatewayChatRequest) -> GatewayChatResponse:
    t0 = time.perf_counter()
    policy = resolve_policy(db, req.policy_id)
    input_analysis = analyzer.analyze_prompt(req.prompt, policy)

    # 1. BLOCK: Never send blocked prompts to Gemini or Safe Demo Responder
    if input_analysis.action == "BLOCK":
        event = record_security_event(
            db,
            analysis=input_analysis,
            policy=policy,
            mode="gateway",
            direction="inbound",
            response_text=None,
            sanitized_response=None,
            client_app=f"{req.client_app}:blocked",
        )
        total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return GatewayChatResponse(
            event_id=event.id,
            created_at=event.created_at or datetime.now(timezone.utc),
            blocked=True,
            verdict="BLOCK",
            risk_score=input_analysis.risk_score,
            severity=input_analysis.severity,
            primary_category=input_analysis.primary_category,
            categories=input_analysis.categories,
            category_scores=input_analysis.category_scores,
            matches=analyzer.serialize_matches(input_analysis.matches),
            obfuscation_flags=input_analysis.obfuscation_flags,
            ml_similarity_score=input_analysis.ml_similarity_score,
            raw_prompt=input_analysis.raw_text,
            sanitized_prompt=input_analysis.sanitized_text,
            assistant_reply=(
                f"Request blocked by CIPHERON Security Gateway ({policy.name} policy). "
                f"{input_analysis.explanation}"
            ),
            output_redacted=False,
            output_matches=[],
            upstream_provider="Blocked at Input Guard",
            policy_name=policy.name,
            latency_ms=total_ms,
            explanation=input_analysis.explanation,
        )

    # 2. ALLOW / WARN: Forward sanitized prompt to active provider (Demo or Gemini)
    provider = provider_manager.get_provider()
    sys_prompt = req.system_prompt or "You are a helpful, secure enterprise AI assistant."
    prov_result = await provider.generate(
        input_analysis.sanitized_text,
        sys_prompt,
        simulate_leak=req.simulate_leak_response,
    )
    provider_manager.record_outcome(prov_result)

    # 3. Output Guard inspects every provider response before returning to user
    out_verdict, sanitized_reply, out_matches, out_redacted = analyzer.inspect_output(
        prov_result.text,
        system_prompt=req.system_prompt,
        policy=policy,
    )

    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    input_analysis.latency_ms = total_ms

    event = record_security_event(
        db,
        analysis=input_analysis,
        policy=policy,
        mode="gateway",
        direction="bidirectional",
        response_text=prov_result.text,
        sanitized_response=sanitized_reply,
        client_app=f"{req.client_app}:{prov_result.provider_name}",
    )

    explanation = input_analysis.explanation
    if out_redacted:
        explanation += f" Outbound Guard applied ({out_verdict}) to sanitize model response."

    return GatewayChatResponse(
        event_id=event.id,
        created_at=event.created_at or datetime.now(timezone.utc),
        blocked=False,
        verdict=input_analysis.verdict,
        risk_score=input_analysis.risk_score,
        severity=input_analysis.severity,
        primary_category=input_analysis.primary_category,
        categories=input_analysis.categories,
        category_scores=input_analysis.category_scores,
        matches=analyzer.serialize_matches(input_analysis.matches),
        obfuscation_flags=input_analysis.obfuscation_flags,
        ml_similarity_score=input_analysis.ml_similarity_score,
        raw_prompt=input_analysis.raw_text,
        sanitized_prompt=input_analysis.sanitized_text,
        assistant_reply=sanitized_reply,
        output_redacted=out_redacted,
        output_matches=analyzer.serialize_matches(out_matches),
        upstream_provider=prov_result.provider_label,
        policy_name=policy.name,
        latency_ms=total_ms,
        explanation=explanation,
    )
