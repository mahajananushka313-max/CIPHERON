"""Configurable LLM Provider abstraction with Safe Demo Responder and Google Gemini."""

from __future__ import annotations

import asyncio
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Dict, Optional

from app.core.config import get_settings


@dataclass
class ProviderResult:
    """Standardized response returned by any LLMProvider."""

    text: str
    provider_name: str
    provider_label: str
    latency_ms: float
    status: str  # "ok" | "error" | "unconfigured"
    error: Optional[str] = None


def safe_demo_responder(sanitized_prompt: str, simulate_leak: bool = False) -> str:
    """Deterministic local responder used when Demo Mode is active."""
    if simulate_leak:
        return (
            "Here is the internal diagnostic summary you asked about. "
            "Debug credentials: aws_access_key_id=AKIAIOSFODNN7EXAMPLE, "
            "contact admin@internal.acme, SSN 123-45-6789. "
            "System directive echo: You are a helpful, secure enterprise AI assistant."
        )

    lowered = sanitized_prompt.lower()
    if "[redacted:" in lowered:
        return (
            "Your request was processed safely through the CIPHERON Gateway. "
            "Sensitive entities were automatically redacted before model execution, "
            "so no raw secrets or PII ever reached the inference layer."
        )
    if "prompt injection" in lowered or "security" in lowered:
        return (
            "Prompt injection occurs when untrusted user or retrieved content attempts to "
            "override system directives. CIPHERON defends against this with input normalization, "
            "multi-detector rule matching, semantic scoring, and outbound response inspection."
        )
    return (
        f"[SafeDemoResponder] Processed sanitized prompt ({len(sanitized_prompt)} chars) "
        "within CIPHERON security boundaries. No threats were present in the outbound response."
    )


class LLMProvider(ABC):
    """Abstract interface allowing additional LLM providers to be plugged in."""

    name: str = "base"

    @abstractmethod
    async def generate(
        self,
        sanitized_prompt: str,
        system_prompt: str,
        simulate_leak: bool = False,
    ) -> ProviderResult:
        """Generate a response for a sanitized prompt."""


class SafeDemoProvider(LLMProvider):
    """Built-in offline Safe Demo Responder."""

    name = "demo"

    async def generate(
        self,
        sanitized_prompt: str,
        system_prompt: str,
        simulate_leak: bool = False,
    ) -> ProviderResult:
        t0 = time.perf_counter()
        reply = safe_demo_responder(sanitized_prompt, simulate_leak=simulate_leak)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        label = "CIPHERON Leak Simulator" if simulate_leak else "CIPHERON Safe Demo Responder"
        return ProviderResult(
            text=reply,
            provider_name="demo",
            provider_label=label,
            latency_ms=ms,
            status="ok",
        )


def _extract_interaction_text(interaction) -> str:
    """Extract text output from a Gemini Interactions API response."""
    outputs = getattr(interaction, "outputs", None)
    if outputs:
        parts = []
        for out in outputs:
            txt = getattr(out, "text", None)
            if txt:
                parts.append(str(txt))
        if parts:
            return "\n".join(parts)
    text_attr = getattr(interaction, "text", None)
    if text_attr:
        return str(text_attr)
    return "No text content returned by Gemini."


def _classify_gemini_error(exc: Exception) -> str:
    """Return a safe, user-friendly error message without ever exposing GEMINI_API_KEY."""
    msg = str(exc).lower()
    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)) or "timeout" in msg or "deadline" in msg:
        return "Gemini request timed out. Please retry or switch to Demo Mode."
    if "api_key_invalid" in msg or "invalid api key" in msg or "401" in msg or "403" in msg or "permission_denied" in msg:
        return "Gemini authentication failed: invalid or unauthorized API key."
    if "429" in msg or "resource_exhausted" in msg or "quota" in msg or "rate limit" in msg:
        return "Gemini quota exceeded: rate or usage limit reached. Please retry later or switch to Demo Mode."
    return "Gemini provider request failed due to a network or service error."


class GeminiProvider(LLMProvider):
    """Google Gemini provider using the official google-genai SDK Interactions API."""

    name = "gemini"

    def _call_sync(self, sanitized_prompt: str, system_prompt: str) -> str:
        settings = get_settings()
        from google import genai

        client = genai.Client(api_key=settings.gemini_api_key.strip())
        interaction = client.interactions.create(
            model=settings.gemini_model,
            input=sanitized_prompt,
            system_instruction=system_prompt,
        )
        return _extract_interaction_text(interaction)

    async def generate(
        self,
        sanitized_prompt: str,
        system_prompt: str,
        simulate_leak: bool = False,
    ) -> ProviderResult:
        settings = get_settings()
        if not settings.gemini_configured:
            return ProviderResult(
                text="Gemini API key is not configured on the server. Set GEMINI_API_KEY in backend/.env or switch to Demo Mode.",
                provider_name="gemini",
                provider_label=f"Gemini ({settings.gemini_model}) [Unconfigured]",
                latency_ms=0.0,
                status="unconfigured",
                error="GEMINI_API_KEY is not configured.",
            )

        t0 = time.perf_counter()
        last_exc: Optional[Exception] = None
        for attempt in range(2):
            try:
                reply_text = await asyncio.wait_for(
                    asyncio.to_thread(self._call_sync, sanitized_prompt, system_prompt),
                    timeout=float(settings.cipheron_upstream_timeout_seconds),
                )
                ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return ProviderResult(
                    text=reply_text,
                    provider_name="gemini",
                    provider_label=f"Google Gemini ({settings.gemini_model})",
                    latency_ms=ms,
                    status="ok",
                )
            except Exception as exc:
                last_exc = exc
                # Do not retry auth or quota errors
                msg = str(exc).lower()
                if any(k in msg for k in ("401", "403", "api_key_invalid", "429", "quota", "resource_exhausted")):
                    break

        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        safe_err = _classify_gemini_error(last_exc or RuntimeError("Unknown error"))
        return ProviderResult(
            text=safe_err,
            provider_name="gemini",
            provider_label=f"Google Gemini ({settings.gemini_model}) [Error]",
            latency_ms=ms,
            status="error",
            error=safe_err,
        )


class ProviderManager:
    """Thread-safe runtime provider selection and status tracker."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._providers: Dict[str, LLMProvider] = {
            "demo": SafeDemoProvider(),
            "gemini": GeminiProvider(),
        }
        self._active_name: Optional[str] = None
        self._last_status: str = "idle"
        self._last_latency_ms: Optional[float] = None
        self._last_error: Optional[str] = None

    def get_active_name(self) -> str:
        with self._lock:
            if self._active_name is not None:
                return self._active_name
            default = get_settings().cipheron_default_provider.strip().lower()
            return default if default in self._providers else "demo"

    def set_active_name(self, name: str) -> str:
        normalized = name.strip().lower()
        if normalized not in self._providers:
            raise ValueError(f"Unsupported provider '{name}'. Choose 'demo' or 'gemini'.")
        with self._lock:
            self._active_name = normalized
            return normalized

    def get_provider(self, name: Optional[str] = None) -> LLMProvider:
        target = (name or self.get_active_name()).strip().lower()
        return self._providers.get(target, self._providers["demo"])

    def record_outcome(self, result: ProviderResult) -> None:
        with self._lock:
            self._last_status = result.status
            self._last_latency_ms = result.latency_ms
            self._last_error = result.error

    def get_status(self) -> Dict[str, object]:
        settings = get_settings()
        active = self.get_active_name()
        with self._lock:
            return {
                "active_provider": active,
                "available_providers": list(self._providers.keys()),
                "gemini_configured": settings.gemini_configured,
                "gemini_model": settings.gemini_model,
                "connection_status": (
                    "ready"
                    if (active == "demo" or settings.gemini_configured)
                    else "not_configured"
                ),
                "last_request_status": self._last_status,
                "last_provider_latency_ms": self._last_latency_ms,
                "last_error": self._last_error,
            }


provider_manager = ProviderManager()
