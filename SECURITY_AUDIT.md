# CIPHERON — Security Audit Report

**Target:** CIPHERON LLM Security Gateway (`backend/` + `frontend/`)  
**Audit Date:** 2026-12-07  
**Scope:** Full-stack codebase, API routes, detection engine, middleware, configuration, SQLite persistence, and Render deployment posture.

---

## Executive Summary

CIPHERON implements a multi-layered Input Guard, configurable LLM Provider layer (`SafeDemoProvider` and `GeminiProvider`), Output Guard, and SQLite audit logging. The audit identified **5 confirmed vulnerabilities/hardening gaps** and **2 potential operational risks**, all of which are addressed in this remediation cycle.

---

## Discovered Findings

### 1. Missing HTTP Security Headers on API Responses (Confirmed — Medium)
- **Affected File & Function:** `backend/app/core/rate_limiter.py` (`RequestGuardMiddleware.dispatch`)
- **Description:** API responses did not attach standard defensive HTTP headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`).
- **Reproduction:** Send `GET /api/v1/health` and inspect response headers.
- **Remediation:** Inject `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy: geolocation=(), microphone=(), camera=()`, and `Cache-Control: no-store` in `RequestGuardMiddleware`.

### 2. Overly Permissive CORS Methods & Headers (Confirmed — Medium)
- **Affected File & Function:** `backend/app/main.py` (`create_app`)
- **Description:** `CORSMiddleware` configured `allow_methods=["*"]` and `allow_headers=["*"]`.
- **Reproduction:** Inspect `create_app()` middleware configuration.
- **Remediation:** Restrict `allow_methods` to `["GET", "POST", "PUT", "DELETE", "OPTIONS"]` and `allow_headers` to `["Content-Type", "Authorization", "X-API-Key"]`.

### 3. Indirect Prompt Injection & Multilingual / Split-Instruction Gaps (Confirmed — High)
- **Affected File & Function:** `backend/app/detectors/prompt_injection.py`, `backend/app/core/analyzer.py` (`SecurityAnalyzer.analyze_prompt`)
- **Description:** No dedicated untrusted-context boundary (`retrieved_context` / `document_text`) existed to isolate external documents from user/system instructions, and multilingual override phrases (e.g., Spanish/French/German) were not covered.
- **Reproduction:** Submit indirect instructions inside a retrieved document block or non-English override phrasing.
- **Remediation:** Add `retrieved_context` support on `ScanRequest` / `GatewayChatRequest` scanned as untrusted data, plus `PI-007` (Multilingual Instruction Override) and `PI-008` (Instruction Fragmentation / Split Payload).

### 4. Output Guard Missing Malicious-Content Check & Gemini Timeout/Retry Hardening (Confirmed — High)
- **Affected File & Function:** `backend/app/core/analyzer.py` (`inspect_output`), `backend/app/services/providers.py` (`GeminiProvider.generate`)
- **Description:** `inspect_output` checked PII/secrets and system-prompt leakage but did not run `MaliciousIntentDetector` on outbound model responses. `GeminiProvider.generate` lacked explicit `asyncio.wait_for` timeout enforcement and transient retry handling.
- **Reproduction:** Return a malicious keylogger script from a mocked LLM response; `inspect_output` previously returned `ALLOW`.
- **Remediation:** Integrate `MaliciousIntentDetector` into `inspect_output` (blocking unsafe outbound payloads) and wrap `GeminiProvider._call_sync` with `asyncio.wait_for` timeout + safe 1-retry transient handling.

### 5. Unbounded Prompt Storage in SQLite & Non-Persistent Provider Mode (Confirmed — Low)
- **Affected File & Function:** `backend/app/services/telemetry.py` (`record_security_event`)
- **Description:** `record_security_event` stored full scrubbed prompts up to 50,000 chars.
- **Remediation:** Cap stored `raw_prompt` / `sanitized_prompt` / `response_text` in SQLite at a safe forensic window (4,000 chars) after scrubbing all PII/secrets.

### 6. In-Memory Rate Limiter Scope (Potential Risk — Low)
- **Affected File & Function:** `backend/app/core/rate_limiter.py` (`SlidingWindowRateLimiter`)
- **Description:** Rate-limit state is stored in-memory per Python worker process and resets on restart.
- **Remediation:** Acceptable for single-worker Render deployments; document Redis-backed rate limiting for multi-instance horizontal scaling.

### 7. Optional `CIPHERON_API_KEY` Authentication in Local Dev (Potential Risk — Medium)
- **Affected File & Function:** `backend/app/core/rate_limiter.py` (`RequestGuardMiddleware.dispatch`)
- **Description:** When `CIPHERON_API_KEY` is empty, endpoints allow unauthenticated access for local demo convenience.
- **Remediation:** Document setting `CIPHERON_API_KEY` in Render environment variables for production deployments.
