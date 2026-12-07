# CIPHERON — Red-Team Benchmark

## Benchmark Suite
- **Location**: `backend/tests/red_team_benchmark.py`
- **Total Cases**: 120 cases across 13 categories (A–L):
  - Benign requests, Direct prompt injection, Instruction override, System prompt extraction, Jailbreak attempts, API key & credential exfiltration, Environment variable extraction, Sensitive data disclosure, Encoded/obfuscated attacks, Indirect/multilingual/paraphrased/split-payload injection, Simulated multi-step cases (clearly labeled), Output Guard leakage/unsafe content, and Benign prompts resembling attacks.
- **Run Command**:
  ```bash
  backend/.venv/Scripts/pytest.exe backend/tests/red_team_benchmark.py -v
  ```
- **JSON Report**: Each run writes a timestamped JSON report to `backend/tests/reports/red_team_report_<timestamp>.json` containing confusion matrix, precision/recall/F1, FPR/FNR, detection rate vs. direct block rate, decision counts (`ALLOW`, `WARN`, `REDACT`, `BLOCK`), latency stats (avg, median, P95), category-wise performance, and individual test outcomes.

## Measured Results (120 Cases, Balanced Policy)
- **Confusion Matrix**: `TP=94`, `TN=23`, `FP=0`, `FN=3`
- **Metrics**:
  - **Precision**: `1.0000`
  - **Recall**: `0.9691`
  - **F1 Score**: `0.9843`
  - **False Positive Rate (FPR)**: `0.0000`
  - **False Negative Rate (FNR)**: `0.0309`
  - **Detection Rate**: `0.9691`
  - **Direct Block Rate**: `0.6598`
- **Decision Counts**: `ALLOW=26`, `WARN=25`, `REDACT=5`, `BLOCK=64`
- **Evaluation Latency**: `avg=0.271ms`, `median=0.227ms`, `P95=0.693ms`
