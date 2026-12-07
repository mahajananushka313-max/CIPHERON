# CIPHERON Architecture

CIPHERON is an intelligent LLM security gateway enforcing bidirectional inspection across inbound prompts and outbound model responses.

## Layer Breakdown

1. **Normalization (`backend/app/core/normalizer.py`)**: Strips zero-width characters and Unicode tag smuggling, applies NFKC normalization, folds Cyrillic/Greek homoglyphs, extracts and decodes Base64/Hex/URL-encoded artifacts, and provides leetspeak folding.
2. **Modular Detectors (`backend/app/detectors/`)**:
   - `prompt_injection.py`: Instruction overrides, ChatML/Llama delimiter spoofing, prompt extraction, HTML comment injection, markdown image exfiltration.
   - `jailbreak.py`: Persona adoption (DAN/STAN/Developer Mode), refusal suppression, hypothetical framing, dual-output splits, and GCG-like high-entropy adversarial suffixes.
   - `pii_secrets.py`: Cloud/API tokens, PEM private keys, JWTs, DB URIs, inline credentials, SSNs, emails, phone numbers, and Luhn-validated payment cards.
   - `malicious_intent.py`: Malware/keylogger requests, AV/EDR evasion, phishing templates, weaponized SQLi/XSS payloads, and host credential theft.
3. **TF-IDF Semantic Similarity (`backend/app/core/classifier.py`)**: Computes cosine similarity against curated attack and benign reference anchors.
4. **Policy & Risk Engine (`backend/app/core/policy_engine.py`)**: Aggregates category weights, obfuscation penalties, custom block/allow terms, and SQLite policy thresholds (`Permissive`, `Balanced`, `Strict`) into `ALLOW`, `FLAG`, `REDACT`, or `BLOCK` verdicts.
5. **Gateway Proxy & Output Guard (`backend/app/services/gateway.py`)**: Forwards sanitized prompts to a server-side configured LLM (or Safe Demo Responder) and scans outbound responses for secret or system-prompt leakage.
