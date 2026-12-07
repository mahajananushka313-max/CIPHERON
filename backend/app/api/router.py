"""Central API v1 router aggregator."""

from fastapi import APIRouter

from app.api import analytics, datasets, demo, health, logs, policies, provider, redteam, scan


api_router = APIRouter(prefix="/api/v1")
api_router.include_router(health.router)
api_router.include_router(scan.router)
api_router.include_router(logs.router)
api_router.include_router(analytics.router)
api_router.include_router(policies.router)
api_router.include_router(datasets.router)
api_router.include_router(redteam.router)
api_router.include_router(demo.router)
api_router.include_router(provider.router)
