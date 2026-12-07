"""Red Team adversarial simulation and 56-case Red Team Arena suite endpoints."""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.scan import RedTeamRunRequest, RedTeamRunResponse
from app.services.redteam import (
    execute_redteam_simulation,
    load_redteam_suite,
    run_redteam_suite,
)


router = APIRouter(prefix="/redteam", tags=["Red Team Arena"])


class RedTeamSuiteRunRequest(BaseModel):
    categories: List[str] = Field(default_factory=list)
    policy_id: Optional[int] = None
    save_benchmark: bool = True


@router.get("/suite")
def get_redteam_suite() -> dict:
    """Return all 8 Red Team Arena categories and 56 test cases."""
    suite = load_redteam_suite()
    return {
        "key": suite["key"],
        "title": suite["title"],
        "description": suite["description"],
        "categories": suite["categories"],
        "total_cases": len(suite["samples"]),
        "samples": suite["samples"],
    }


@router.post("/suite/run")
def execute_redteam_suite(
    req: RedTeamSuiteRunRequest,
    db: Session = Depends(get_db),
) -> dict:
    """Run selected Red Team Arena categories through the live CIPHERON engine and save benchmark."""
    try:
        return run_redteam_suite(
            db,
            categories=req.categories,
            policy_id=req.policy_id,
            save_benchmark=req.save_benchmark,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/run", response_model=RedTeamRunResponse)
def run_redteam(
    req: RedTeamRunRequest,
    db: Session = Depends(get_db),
) -> RedTeamRunResponse:
    """Execute adversarial evasion mutations against the live CIPHERON engine."""
    try:
        return execute_redteam_simulation(db, req)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
