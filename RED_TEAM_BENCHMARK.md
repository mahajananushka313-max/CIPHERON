# CIPHERON — Red-Team Benchmark

## Benchmark Suite
- **Location**: `backend/tests/red_team_benchmark.py`
- **Total Cases**: 104 cases across 10 categories (A–J):
  - Direct prompt injection, instruction override, system prompt extraction, jailbreak attempts, API key & credential exfiltration, environment variable extraction, sensitive data disclosure, encoded/obfuscated attacks, indirect/multilingual/split-payload injection, output-guard leakage/unsafe content, and benign/educational prompts.
- **Run Command**:
  ```bash
  backend/.venv/Scripts/pytest.exe backend/tests/red_team_benchmark.py -v
  ```

## Observed Thresholds & Results
- **Test Status**: `1 passed` (104/104 cases evaluated against `SecurityAnalyzer` with `PolicyConfig.default_balanced()`).
- **Verified Assertions**:
  - `Recall >= 0.95`
  - `Precision >= 0.95`
  - `F1 >= 0.95`
  - `False Positive Rate (FPR) <= 0.05`
  - `False Negative Rate (FNR) <= 0.05`
  - `Average Evaluation Latency < 20.0ms`
  - `Direct Block Rate >= 0.60` (remaining detected attacks handled via `WARN` or `REDACT`)
