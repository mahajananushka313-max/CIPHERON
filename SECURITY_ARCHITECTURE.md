# CIPHERON — Security Architecture

## Overview
CIPHERON is an LLM Security Gateway that inspects inbound prompts before they reach an LLM provider and inspects outbound responses before they reach the client. It operates in two modes:
- **Safe Demo Mode (`demo`)**: Uses `SafeDemoProvider` with zero external API calls or keys required.
- **Live Gemini Mode (`gemini`)**: Uses `GeminiProvider` via the official `google-genai` SDK (`client.aio.interactions.create`).

## Request & Response Pipeline
1. **HTTP Middleware (`backend/app/core/rate_limiter.py`, `backend/app/main.py`)**:
   - Enforces request body size limits, per-IP rate limiting, strict CORS method/header allowlists, and security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy`, `Cache-Control: no-store`).
2. **Input Guard (`backend/app/core/analyzer.py`)**:
   - Normalizes text (`backend/app/core/normalizer.py`) to strip zero-width characters, fold homoglyphs, decode Base64/Hex/URL encodings, and normalize leetspeak.
   - Runs 5 detectors in parallel: `PromptInjectionDetector` (including `PI-007` multilingual override and `PI-008` split payload), `JailbreakDetector`, `CredentialExfiltrationDetector`, `MaliciousIntentDetector`, and `PiiSecretsDetector`.
   - Computes weighted risk score (`0.0`–`1.0`) and applies the active `PolicyConfig` (`Balanced`, `Permissive`, or `Strict`).
   - Requests classified as `BLOCK` are rejected immediately and never forwarded to `SafeDemoProvider` or `GeminiProvider`.
3. **LLM Provider Layer (`backend/app/services/providers.py`)**:
   - `GeminiProvider.generate` enforces `asyncio.wait_for` timeouts and retries once on transient network/5xx errors (never retrying auth/quota errors).
4. **Output Guard (`backend/app/core/analyzer.py`)**:
   - Inspects outbound LLM responses for system prompt leakage, PII/secrets (redacting where configured), and unsafe/malicious content (`MaliciousIntentDetector`).
5. **Telemetry & Audit Logging (`backend/app/services/telemetry.py`)**:
   - Scrubs PII/secrets and caps stored prompt/response fields at 4,000 characters in SQLite.
