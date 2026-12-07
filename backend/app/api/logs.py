"""Security telemetry event logs and forensic detail endpoints."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.orm import SecurityEvent
from app.models.scan import PaginatedEventsResponse, SecurityEventDetail
from app.services.telemetry import get_event_detail, list_events


router = APIRouter(prefix="/logs", tags=["Forensic Logs"])


@router.get("", response_model=PaginatedEventsResponse)
def get_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=15, ge=1, le=100),
    verdict: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    min_score: Optional[float] = Query(default=None, ge=0.0, le=100.0),
    q: Optional[str] = Query(default=None),
    sort_by: str = Query(default="created_at"),
    sort_dir: str = Query(default="desc"),
    db: Session = Depends(get_db),
) -> PaginatedEventsResponse:
    return list_events(
        db,
        page=page,
        page_size=page_size,
        verdict=verdict,
        severity=severity,
        category=category,
        min_score=min_score,
        q=q,
        sort_by=sort_by,
        sort_dir=sort_dir,
    )


@router.get("/{event_id}", response_model=SecurityEventDetail)
def get_log_detail(event_id: str, db: Session = Depends(get_db)) -> SecurityEventDetail:
    detail = get_event_detail(db, event_id)
    if detail is None:
        raise HTTPException(status_code=404, detail=f"Security event '{event_id}' not found.")
    return detail


@router.delete("/{event_id}")
def delete_log(event_id: str, db: Session = Depends(get_db)) -> dict:
    ev = db.get(SecurityEvent, event_id)
    if ev is None:
        raise HTTPException(status_code=404, detail=f"Security event '{event_id}' not found.")
    db.delete(ev)
    db.commit()
    return {"deleted": True, "event_id": event_id}


@router.delete("")
def clear_logs(db: Session = Depends(get_db)) -> dict:
    result = db.execute(delete(SecurityEvent))
    db.commit()
    return {"deleted_count": result.rowcount or 0}
