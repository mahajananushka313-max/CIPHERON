"""Schemas for dashboard telemetry and time-series analytics."""

from typing import List
from pydantic import BaseModel


class VerdictBreakdown(BaseModel):
    verdict: str
    count: int


class CategoryBreakdown(BaseModel):
    category: str
    count: int
    avg_score: float


class TimeSeriesPoint(BaseModel):
    bucket: str
    total: int
    blocked: int
    flagged_or_redacted: int
    allowed: int


class TopRuleMetric(BaseModel):
    rule_id: str
    rule_name: str
    category: str
    hits: int


class AnalyticsSummary(BaseModel):
    total_events: int
    blocked_count: int
    redacted_count: int
    flagged_count: int
    allowed_count: int
    block_rate: float
    avg_risk_score: float
    avg_latency_ms: float
    verdict_breakdown: List[VerdictBreakdown]
    category_breakdown: List[CategoryBreakdown]
    time_series: List[TimeSeriesPoint]
    top_rules: List[TopRuleMetric]
