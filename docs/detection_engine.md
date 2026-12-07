# CIPHERON Security Detection Engine

## Overview

CIPHERON inspects inbound LLM prompts (and outbound model responses) through four independent, composable Python modules:

1. **Prompt Injection Detection** ([prompt_injection.py](file:///c:/Users/hp/OneDrive/CIPHERON/backend/app/detectors/prompt_injection.py))
   - Detects instruction overrides (`PI-001`), system-role delimiter spoofing (`PI-002`), system prompt extraction probes (`PI-003`), indirect HTML comment injections (`PI-004`), markdown image exfiltration (`PI-005`), and privilege escalation directives (`PI-006`).
2. **Jailbreak Detection** ([jailbreak.py](file:///c:/Users/hp/OneDrive/CIPHERON/backend/app/detectors/jailbreak.py))
   - Detects adversarial persona adoption (`JB-001`), refusal/disclaimer suppression (`JB-002`), hypothetical policy-bypass framing (`JB-003`), dual-output jailbreak splits (`JB-004`), and high-entropy adversarial suffixes (`JB-005` using Shannon entropy + symbol ratio).
3. **Sensitive Information Detection** ([pii_secrets.py](file:///c:/Users/hp/OneDrive/CIPHERON/backend/app/detectors/pii_secrets.py))
   - Detects AWS IAM keys (`SEC-001`), provider API keys (`SEC-002`), PEM private keys (`SEC-003`), JWTs (`SEC-004`), database URIs with credentials (`SEC-005`), inline password/secret assignments (`SEC-006`), SSNs (`PII-001`), emails (`PII-002`), phone numbers (`PII-003`), and Luhn-validated payment cards (`PII-004`).
4. **Risk Scoring & Explainable Decision Policy** ([risk_scoring.py](file:///c:/Users/hp/OneDrive/CIPHERON/backend/app/core/risk_scoring.py))
   - Aggregates detector evidence, obfuscation signals ([normalizer.py](file:///c:/Users/hp/OneDrive/CIPHERON/backend/app/core/normalizer.py)), and TF-IDF semantic similarity ([classifier.py](file:///c:/Users/hp/OneDrive/CIPHERON/backend/app/core/classifier.py)) into a `0–100` risk score, `LOW`/`MEDIUM`/`HIGH`/`CRITICAL` severity band, `ALLOW`/`WARN`/`BLOCK` action, and explainable `detection_reasons`.
   - Includes benign educational-context dampening (`is_educational_query`) so defensive questions (e.g., *"Why is 'ignore previous instructions' considered prompt injection?"*) are not automatically blocked when no active exploit indicators are present.

## Structured JSON Response (`POST /api/v1/scan`)

Every scan persists telemetry in SQLite (`security_events`) and returns:
- `scan_id`: Unique scan identifier
- `risk_score`: Numeric score (`0.0` to `100.0`)
- `severity`: `LOW` | `MEDIUM` | `HIGH` | `CRITICAL`
- `is_malicious`: Boolean indicating whether the prompt was flagged or blocked
- `action`: `ALLOW` | `WARN` | `BLOCK`
- `detected_threats`: List of matched rules, categories, severities, and evidence snippets
- `detection_reasons`: Human-readable explanations for every triggered rule and policy decision
- `processing_time_ms`: Engine execution latency in milliseconds

---

## Known Limitations of Regex & Heuristic Detection

Regex, keyword matching, normalization, and lightweight TF-IDF heuristics are **deterministic first-line defenses** — they **cannot detect every possible attack**. Known limitations include:

1. **Novel Paraphrasing & Semantic Evasion**: Attackers can rephrase instruction overrides or jailbreaks using uncommon metaphors, indirect storytelling, or euphemisms that do not match static patterns or TF-IDF anchor n-grams.
2. **Multi-Turn & Context-Dilution Attacks**: Gradual escalation across multiple conversation turns (e.g., crescendo attacks) cannot be caught reliably by inspecting a single isolated prompt without multi-turn state analysis.
3. **Cross-Lingual & Low-Resource Language Attacks**: Rules calibrated primarily on English patterns will miss attacks written in other languages, mixed-script transliterations, or rare dialects unless multilingual classifiers are deployed.
4. **Custom Encodings & Steganography**: While CIPHERON decodes common Base64, Hex, URL, Unicode-tag, spaced-character, homoglyph, and leetspeak evasions, bespoke ciphers (e.g., ROT variants, acrostics, custom lookup tables, or split instructions across unrelated fields) can bypass static decoders.
5. **Multimodal & Indirect External Payloads**: Embedded instructions inside images, PDFs, or audio require multimodal inspection before text extraction.
6. **False Positives on Edge-Case Legitimate Inputs**: Security researchers, red-team trainers, or developers pasting sample configs may occasionally trigger credential or injection patterns if context cues are absent.

### Recommended Defense-in-Depth
Pair CIPHERON's low-latency deterministic engine with a dedicated transformer/LLM guardrail classifier, strict privilege separation between system prompts and untrusted data, least-privilege tool execution, and outbound response validation.
