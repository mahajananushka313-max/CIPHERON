"""Prompt inspection, batch scanning, and full LLM Gateway proxy endpoints."""

import time
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.analyzer import analyzer
from app.core.database import get_db
from app.models.scan import (
    BatchScanRequest,
    BatchScanResponse,
    GatewayChatRequest,
    GatewayChatResponse,
    ScanRequest,
    ScanResult,
)
from app.services.gateway import execute_gateway_chat
from app.services.telemetry import record_security_event, resolve_policy


router = APIRouter(tags=["Gateway & Scanning"])


def _build_scan_result(
    req: ScanRequest,
    db: Session,
    policy,
) -> ScanResult:
    analysis = analyzer.analyze_prompt(req.prompt, policy)

    response_verdict = None
    sanitized_response = None
    if req.response_text is not None:
        resp_verdict, clean_resp, _, _ = analyzer.inspect_output(
            req.response_text,
            system_prompt=req.system_prompt,
            policy=policy,
        )
        response_verdict = resp_verdict
        sanitized_response = clean_resp

    event_id = None
    created_at = datetime.now(timezone.utc)
    if req.persist:
        ev = record_security_event(
            db,
            analysis=analysis,
            policy=policy,
            mode="scan",
            direction="bidirectional" if req.response_text else "inbound",
            response_text=req.response_text,
            sanitized_response=sanitized_response,
            client_app=req.client_app,
        )
        event_id = ev.id
        created_at = ev.created_at or created_at

    return ScanResult(
        scan_id=event_id or analysis.scan_id,
        risk_score=analysis.risk_score,
        severity=analysis.severity,
        is_malicious=analysis.is_malicious,
        action=analysis.action,
        detected_threats=analyzer.serialize_threats(analysis.matches),
        detection_reasons=analysis.detection_reasons,
        processing_time_ms=analysis.latency_ms,
        event_id=event_id,
        created_at=created_at,
        verdict=analysis.verdict,
        primary_category=analysis.primary_category,
        categories=analysis.categories,
        category_scores=analysis.category_scores,
        matches=analyzer.serialize_matches(analysis.matches),
        obfuscation_flags=analysis.obfuscation_flags,
        ml_similarity_score=analysis.ml_similarity_score,
        raw_prompt=analysis.raw_text,
        sanitized_prompt=analysis.sanitized_text,
        response_verdict=response_verdict,
        sanitized_response=sanitized_response,
        policy_id=policy.id,
        policy_name=policy.name,
        latency_ms=analysis.latency_ms,
        explanation=analysis.explanation,
    )


@router.post("/scan", response_model=ScanResult)
def scan_prompt(req: ScanRequest, db: Session = Depends(get_db)) -> ScanResult:
    policy = resolve_policy(db, req.policy_id)
    return _build_scan_result(req, db, policy)


@router.post("/scan/batch", response_model=BatchScanResponse)
def scan_batch(req: BatchScanRequest, db: Session = Depends(get_db)) -> BatchScanResponse:
    t0 = time.perf_counter()
    policy = resolve_policy(db, req.policy_id)

    results = []
    malicious_count = 0
    blocked_count = 0
    warned_count = 0
    allowed_count = 0
    score_sum = 0.0

    for prompt in req.prompts:
        item_req = ScanRequest(
            prompt=prompt,
            policy_id=req.policy_id,
            client_app=req.client_app,
            persist=req.persist,
        )
        res = _build_scan_result(item_req, db, policy)
        results.append(res)
        score_sum += res.risk_score
        if res.is_malicious:
            malicious_count += 1
        if res.action == "BLOCK":
            blocked_count += 1
        elif res.action == "WARN":
            warned_count += 1
        else:
            allowed_count += 1

    total = len(results)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return BatchScanResponse(
        batch_id=uuid4().hex[:16],
        timestamp=datetime.now(timezone.utc),
        policy_name=policy.name,
        total_scanned=total,
        malicious_count=malicious_count,
        blocked_count=blocked_count,
        warned_count=warned_count,
        allowed_count=allowed_count,
        avg_risk_score=round(score_sum / total, 1) if total else 0.0,
        processing_time_ms=elapsed_ms,
        results=results,
    )


@router.post("/gateway/chat", response_model=GatewayChatResponse)
async def gateway_chat(
    req: GatewayChatRequest,
    db: Session = Depends(get_db),
) -> GatewayChatResponse:
    return await execute_gateway_chat(db, req)
