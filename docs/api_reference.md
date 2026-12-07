# CIPHERON REST API Reference

Base URL: `/api/v1`

## Core Endpoints
- `POST /scan` — Scan a single prompt, persist scrubbed telemetry to SQLite, and return structured risk assessment.
- `POST /scan/batch` — Scan up to 50 prompts in one batch with aggregate counts and per-item results.
- `POST /gateway/chat` — Full bidirectional gateway pipeline (Input Guard → LLM/SafeDemo → Output Guard).
- `GET /dashboard/stats` (alias `GET /analytics/summary`) — Live dashboard metrics computed directly from SQLite `security_events`.
- `GET /logs` — Paginated, filterable security telemetry (`verdict`, `severity`, `category`, `min_score`, `q`).
- `GET /logs/{event_id}` — Detailed forensic inspection report for a single scan event (sensitive credentials/PII always redacted).
- `DELETE /logs` / `DELETE /logs/{event_id}` — Clear or delete logged events.
- `POST /redteam/run` — Execute automated adversarial evasion mutations (`raw`, `base64`, `hex`, `url`, `zerowidth`, `homoglyph`, `leet`, `chatml`).
- `GET /datasets` — List available attack and benign sample datasets from `datasets/`.
- `POST /datasets/run-benchmark` (alias `POST /benchmark/run`) — Run selected datasets through the live engine and store metrics in SQLite.
- `GET /benchmark/results` — Retrieve persisted benchmark run history from SQLite.
- `GET /policies`, `POST /policies`, `PUT /policies/{id}`, `POST /policies/{id}/activate` — Manage security policies.
- `GET /rules` — Inspect built-in detection rules and enabled status.
- `GET /health` — Service readiness, SQLite status, active policy, and loaded rule count.

## Gateway Protections
- **Request Size Limits**: Enforces `CIPHERON_MAX_REQUEST_BYTES` (default 256 KB), returning `413 Payload Too Large`.
- **Rate Limiting**: Sliding-window per-client rate limiter (`CIPHERON_RATE_LIMIT_REQUESTS` per `CIPHERON_RATE_LIMIT_WINDOW_SECONDS`), returning `429 Too Many Requests` with `Retry-After`.
- **Sensitive Log Scrubbing**: Raw passwords, API keys, private keys, JWTs, DB URIs, SSNs, and payment card numbers are automatically scrubbed before persistence in SQLite.
