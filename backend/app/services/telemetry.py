"""Telemetry persistence, sensitive-data log scrubbing, forensic querying, and DB analytics."""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.analyzer import AnalysisOutput, analyzer
from app.core.normalizer import normalize_input
from app.core.policy_engine import PolicyConfig, scrub_sensitive_for_storage
from app.detectors.pii_secrets import PIISecretsDetector
from app.models.analytics import (
    AnalyticsSummary,
    CategoryBreakdown,
    TimeSeriesPoint,
    TopRuleMetric,
    VerdictBreakdown,
)
from app.models.dataset import BenchmarkHistoryItem, BenchmarkResultsListResponse
from app.models.orm import BenchmarkRun, SecurityEvent, SecurityPolicy
from app.models.scan import (
    PaginatedEventsResponse,
    SecurityEventDetail,
    SecurityEventSummary,
    ThreatSpan,
)


def resolve_policy(db: Session, policy_id: Optional[int] = None) -> PolicyConfig:
    policy: Optional[SecurityPolicy] = None
    if policy_id is not None:
        policy = db.get(SecurityPolicy, policy_id)
    if policy is None:
        policy = db.scalar(select(SecurityPolicy).where(SecurityPolicy.is_active.is_(True)))
    if policy is None:
        policy = db.scalar(select(SecurityPolicy).order_by(SecurityPolicy.id.asc()))
    return PolicyConfig.from_orm(policy) if policy else PolicyConfig.default_balanced()


def _scrub_response_text(response_text: Optional[str]) -> Optional[str]:
    if response_text is None:
        return None
    pii_matches = PIISecretsDetector().detect(normalize_input(response_text))
    return scrub_sensitive_for_storage(response_text, pii_matches)


def record_security_event(
    db: Session,
    *,
    analysis: AnalysisOutput,
    policy: PolicyConfig,
    mode: str = "scan",
    direction: str = "inbound",
    response_text: Optional[str] = None,
    sanitized_response: Optional[str] = None,
    client_app: str = "cipheron-console",
    created_at: Optional[datetime] = None,
) -> SecurityEvent:
    """Persist an inspection event to SQLite after scrubbing raw passwords, API keys, and PII."""
    safe_prompt = scrub_sensitive_for_storage(analysis.raw_text, analysis.matches)[:4000]
    safe_sanitized_prompt = scrub_sensitive_for_storage(analysis.sanitized_text, analysis.matches)[:4000]
    safe_response = (_scrub_response_text(response_text) or "")[:4000] if response_text is not None else None
    safe_sanitized_response = (
        (_scrub_response_text(sanitized_response) or "")[:4000] if sanitized_response is not None else None
    )

    matches_payload = []
    for span in analyzer.serialize_matches(analysis.matches):
        item = span.model_dump()
        if span.rule_id.startswith(("SEC-", "PII-")):
            item["matched_text"] = f"[REDACTED:{span.redact_label or 'SENSITIVE'}]"
        matches_payload.append(item)

    event = SecurityEvent(
        id=analysis.scan_id,
        created_at=created_at or datetime.now(timezone.utc),
        mode=mode,
        direction=direction,
        raw_prompt=safe_prompt,
        sanitized_prompt=safe_sanitized_prompt,
        response_text=safe_response,
        sanitized_response=safe_sanitized_response,
        verdict=analysis.verdict,
        risk_score=analysis.risk_score,
        severity=analysis.severity,
        primary_category=analysis.primary_category,
        categories_json=json.dumps(analysis.categories),
        category_scores_json=json.dumps(analysis.category_scores),
        matches_json=json.dumps(matches_payload),
        obfuscation_flags_json=json.dumps(analysis.obfuscation_flags),
        ml_similarity_score=analysis.ml_similarity_score,
        policy_id=policy.id,
        policy_name=policy.name,
        latency_ms=analysis.latency_ms,
        client_app=client_app,
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def _safe_json_list(raw: str) -> List:
    try:
        val = json.loads(raw or "[]")
        return val if isinstance(val, list) else []
    except json.JSONDecodeError:
        return []


def _safe_json_dict(raw: str) -> Dict:
    try:
        val = json.loads(raw or "{}")
        return val if isinstance(val, dict) else {}
    except json.JSONDecodeError:
        return {}


def _to_summary(ev: SecurityEvent) -> SecurityEventSummary:
    preview = ev.raw_prompt.replace("\n", " ").strip()
    if len(preview) > 110:
        preview = preview[:107] + "..."
    return SecurityEventSummary(
        id=ev.id,
        created_at=ev.created_at,
        mode=ev.mode,
        verdict=ev.verdict,  # type: ignore[arg-type]
        risk_score=ev.risk_score,
        severity=ev.severity,  # type: ignore[arg-type]
        primary_category=ev.primary_category,
        categories=_safe_json_list(ev.categories_json),
        obfuscation_flags=_safe_json_list(ev.obfuscation_flags_json),
        prompt_preview=preview,
        policy_name=ev.policy_name,
        latency_ms=ev.latency_ms,
        client_app=ev.client_app,
    )


def list_events(
    db: Session,
    *,
    page: int = 1,
    page_size: int = 20,
    verdict: Optional[str] = None,
    severity: Optional[str] = None,
    category: Optional[str] = None,
    min_score: Optional[float] = None,
    q: Optional[str] = None,
    sort_by: str = "created_at",
    sort_dir: str = "desc",
) -> PaginatedEventsResponse:
    events = db.scalars(select(SecurityEvent).order_by(desc(SecurityEvent.created_at))).all()

    filtered: List[SecurityEvent] = []
    q_lower = q.strip().lower() if q else ""
    for ev in events:
        if verdict and verdict != "ALL" and ev.verdict != verdict:
            continue
        if severity and severity != "ALL" and ev.severity.upper() != severity.upper():
            continue
        if min_score is not None and ev.risk_score < min_score:
            continue
        cats = _safe_json_list(ev.categories_json)
        if category and category != "ALL" and category not in cats and ev.primary_category != category:
            continue
        if q_lower and (
            q_lower not in ev.raw_prompt.lower()
            and q_lower not in ev.id.lower()
            and q_lower not in (ev.primary_category or "").lower()
        ):
            continue
        filtered.append(ev)

    reverse = sort_dir.lower() != "asc"
    if sort_by == "risk_score":
        filtered.sort(key=lambda e: e.risk_score, reverse=reverse)
    elif sort_by == "latency_ms":
        filtered.sort(key=lambda e: e.latency_ms, reverse=reverse)
    else:
        filtered.sort(key=lambda e: e.created_at, reverse=reverse)

    total = len(filtered)
    total_pages = max(1, (total + page_size - 1) // page_size)
    offset = (page - 1) * page_size
    page_items = filtered[offset : offset + page_size]

    return PaginatedEventsResponse(
        items=[_to_summary(ev) for ev in page_items],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def get_event_detail(db: Session, event_id: str) -> Optional[SecurityEventDetail]:
    ev = db.get(SecurityEvent, event_id)
    if ev is None:
        return None

    summary = _to_summary(ev)
    raw_matches = _safe_json_list(ev.matches_json)
    matches = [ThreatSpan(**m) for m in raw_matches if isinstance(m, dict)]

    return SecurityEventDetail(
        **summary.model_dump(),
        direction=ev.direction,
        raw_prompt=ev.raw_prompt,
        sanitized_prompt=ev.sanitized_prompt,
        response_text=ev.response_text,
        sanitized_response=ev.sanitized_response,
        category_scores=_safe_json_dict(ev.category_scores_json),
        matches=matches,
        ml_similarity_score=ev.ml_similarity_score,
        policy_id=ev.policy_id,
    )


def get_analytics_summary(db: Session) -> AnalyticsSummary:
    """Compute dashboard statistics directly from actual SQLite security_events records."""
    events = db.scalars(select(SecurityEvent).order_by(SecurityEvent.created_at.asc())).all()
    total = len(events)

    if total == 0:
        return AnalyticsSummary(
            total_events=0,
            blocked_count=0,
            redacted_count=0,
            flagged_count=0,
            allowed_count=0,
            block_rate=0.0,
            avg_risk_score=0.0,
            avg_latency_ms=0.0,
            verdict_breakdown=[],
            category_breakdown=[],
            time_series=[],
            top_rules=[],
        )

    verdict_counts: Counter[str] = Counter()
    cat_counts: Counter[str] = Counter()
    cat_score_sums: defaultdict[str, float] = defaultdict(float)
    rule_counts: Counter[tuple[str, str, str]] = Counter()
    buckets: defaultdict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "blocked": 0, "flagged_or_redacted": 0, "allowed": 0}
    )

    risk_sum = 0.0
    latency_sum = 0.0

    for ev in events:
        verdict_counts[ev.verdict] += 1
        risk_sum += ev.risk_score
        latency_sum += ev.latency_ms

        cat_scores = _safe_json_dict(ev.category_scores_json)
        for cat, score in cat_scores.items():
            cat_counts[cat] += 1
            cat_score_sums[cat] += float(score)

        for m in _safe_json_list(ev.matches_json):
            if isinstance(m, dict):
                rule_counts[(m.get("rule_id", "UNK"), m.get("rule_name", "Rule"), m.get("category", "unknown"))] += 1

        ts = ev.created_at
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        bucket_key = ts.strftime("%m-%d %H:00")
        b = buckets[bucket_key]
        b["total"] += 1
        if ev.verdict == "BLOCK":
            b["blocked"] += 1
        elif ev.verdict in ("FLAG", "REDACT"):
            b["flagged_or_redacted"] += 1
        else:
            b["allowed"] += 1

    blocked = verdict_counts["BLOCK"]
    redacted = verdict_counts["REDACT"]
    flagged = verdict_counts["FLAG"]
    allowed = verdict_counts["ALLOW"]

    return AnalyticsSummary(
        total_events=total,
        blocked_count=blocked,
        redacted_count=redacted,
        flagged_count=flagged,
        allowed_count=allowed,
        block_rate=round((blocked / total) * 100.0, 1),
        avg_risk_score=round(risk_sum / total, 1),
        avg_latency_ms=round(latency_sum / total, 2),
        verdict_breakdown=[
            VerdictBreakdown(verdict=v, count=verdict_counts[v])
            for v in ("BLOCK", "REDACT", "FLAG", "ALLOW")
            if verdict_counts[v] > 0
        ],
        category_breakdown=[
            CategoryBreakdown(category=cat, count=cnt, avg_score=round(cat_score_sums[cat] / cnt, 1))
            for cat, cnt in cat_counts.most_common()
        ],
        time_series=[
            TimeSeriesPoint(
                bucket=k,
                total=v["total"],
                blocked=v["blocked"],
                flagged_or_redacted=v["flagged_or_redacted"],
                allowed=v["allowed"],
            )
            for k, v in sorted(buckets.items())[-12:]
        ],
        top_rules=[
            TopRuleMetric(rule_id=rid, rule_name=rname, category=cat, hits=cnt)
            for (rid, rname, cat), cnt in rule_counts.most_common(6)
        ],
    )


def list_benchmark_results(db: Session, limit: int = 20) -> BenchmarkResultsListResponse:
    """Return persisted benchmark run summaries from SQLite, newest first."""
    runs = db.scalars(
        select(BenchmarkRun).order_by(desc(BenchmarkRun.created_at)).limit(limit)
    ).all()
    items = [
        BenchmarkHistoryItem(
            run_id=r.id,
            created_at=r.created_at,
            policy_name=r.policy_name,
            datasets=_safe_json_list(r.datasets_json),
            total_samples=r.total_samples,
            true_positives=r.true_positives,
            false_positives=r.false_positives,
            true_negatives=r.true_negatives,
            false_negatives=r.false_negatives,
            precision=r.precision,
            recall=r.recall,
            f1_score=r.f1_score,
            false_positive_rate=r.false_positive_rate,
            avg_latency_ms=r.avg_latency_ms,
        )
        for r in runs
    ]
    return BenchmarkResultsListResponse(total=len(items), items=items)
