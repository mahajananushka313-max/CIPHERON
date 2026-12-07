"""Live Security Demonstration endpoint."""

from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.services.demo_pipeline import execute_live_demo_pipeline


router = APIRouter(prefix="/demo", tags=["Live Security Demonstration"])


class LiveDemoRequest(BaseModel):
    prompt: str = Field(..., min_length=1, max_length=50000)
    policy_id: Optional[int] = None
    simulate_leak_response: bool = False


@router.post("/execute")
def run_live_demo(req: LiveDemoRequest, db: Session = Depends(get_db)) -> dict:
    """Execute the 10-stage live security demonstration pipeline."""
    return execute_live_demo_pipeline(
        db,
        prompt=req.prompt,
        policy_id=req.policy_id,
        simulate_leak_response=req.simulate_leak_response,
    )
