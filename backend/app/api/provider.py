"""LLM provider status and mode switching endpoints."""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.services.providers import provider_manager


router = APIRouter(prefix="/provider", tags=["LLM Provider"])


class ProviderSwitchRequest(BaseModel):
    provider: str = Field(..., pattern="^(demo|gemini)$")


@router.get("")
def get_provider_status() -> dict:
    """Return active LLM provider, configuration status, and last call metrics (never exposes API keys)."""
    return provider_manager.get_status()


@router.put("")
def update_provider(req: ProviderSwitchRequest) -> dict:
    """Switch active LLM provider between 'demo' and 'gemini'."""
    try:
        provider_manager.set_active_name(req.provider)
        return provider_manager.get_status()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
