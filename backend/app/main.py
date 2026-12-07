"""FastAPI application entrypoint, lifespan management, CORS, rate/size guards, and error handlers."""

from contextlib import asynccontextmanager
import logging

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.router import api_router
from app.core.config import get_settings
from app.core.database import SessionLocal, init_db
from app.core.rate_limiter import RequestGuardMiddleware
from app.core.seed import seed_default_policies


logger = logging.getLogger("cipheron")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    with SessionLocal() as db:
        seed_default_policies(db)
    yield


def create_app() -> FastAPI:
    settings = get_settings()

    app = FastAPI(
        title=settings.cipheron_app_name,
        description=(
            "Intelligent LLM Security Gateway protecting AI applications from prompt injection, "
            "jailbreaks, PII/secret leakage, and malicious prompts."
        ),
        version="1.0.0",
        lifespan=lifespan,
    )

    # Request size & rate limit middleware runs inside CORS so error responses still carry CORS headers
    app.add_middleware(RequestGuardMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cipheron_cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Authorization", "X-API-Key"],
    )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        labels = {
            400: "Bad Request",
            404: "Not Found",
            409: "Conflict",
            413: "Payload Too Large",
            422: "Validation Error",
            429: "Too Many Requests",
        }
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": labels.get(exc.status_code, "HTTP Error"),
                "detail": exc.detail,
                "status_code": exc.status_code,
            },
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        sanitized_errors = [
            {
                "loc": err.get("loc"),
                "msg": err.get("msg"),
                "type": err.get("type"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={
                "error": "Validation Error",
                "detail": sanitized_errors,
                "status_code": 422,
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        # Never log request bodies, passwords, API keys, or PII on unhandled exceptions
        logger.error("Unhandled exception type=%s", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={
                "error": "Internal Server Error",
                "detail": "An unexpected error occurred while processing the security request.",
                "status_code": 500,
            },
        )

    app.include_router(api_router)
    return app


app = create_app()
