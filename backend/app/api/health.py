"""Health and readiness probe endpoint."""

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.analyzer import analyzer
from app.core.config import get_settings
from app.core.database import get_db
from app.services.telemetry import resolve_policy


router = APIRouter(tags=["Health"])


@router.get("/health")
def health_check(db: Session = Depends(get_db)) -> dict:
    db.execute(text("SELECT 1"))
    policy = resolve_policy(db)
    settings = get_settings()
    return {
        "status": "healthy",
        "service": "CIPHERON Security Gateway",
        "version": "1.0.0",
        "database": "connected",
        "active_policy": policy.name,
        "rules_loaded": len(analyzer.list_rules(policy.disabled_rules)),
        "upstream_llm_configured": settings.upstream_configured,
    }
