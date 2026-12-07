"""Dashboard statistics and analytics aggregation endpoints."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.analytics import AnalyticsSummary
from app.services.telemetry import get_analytics_summary


router = APIRouter(tags=["Analytics & Dashboard"])


@router.get("/dashboard/stats", response_model=AnalyticsSummary)
def dashboard_stats(db: Session = Depends(get_db)) -> AnalyticsSummary:
    """Return real-time dashboard metrics computed from persisted SQLite scan records."""
    return get_analytics_summary(db)


@router.get("/analytics/summary", response_model=AnalyticsSummary)
def analytics_summary(db: Session = Depends(get_db)) -> AnalyticsSummary:
    """Alias endpoint returning aggregated KPIs, threat distribution, and time-series metrics."""
    return get_analytics_summary(db)
