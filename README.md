# CIPHERON — Intelligent LLM Security Gateway

**CIPHERON** is a modular full-stack cybersecurity gateway that protects LLM applications from **prompt injection**, **jailbreak attacks**, **sensitive information leakage (PII & credentials)**, and **malicious prompts**.

---

## Project Structure

```text
CIPHERON/
├── frontend/
│   ├── src/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── layouts/
│   │   ├── services/
│   │   ├── hooks/
│   │   ├── assets/
│   │   ├── App.jsx
│   │   └── main.jsx
│   ├── package.json
│   └── index.html
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── core/
│   │   ├── detectors/
│   │   ├── models/
│   │   ├── services/
│   │   └── main.py
│   ├── tests/
│   └── requirements.txt
├── datasets/
│   └── sample_attacks.json
├── docs/
├── .gitignore
└── README.md
```

---

## Quick Start

### 1. Backend (FastAPI + SQLite)
```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
API docs: `http://127.0.0.1:8000/docs`

### 2. Frontend (React + Vite)
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173`. Vite proxies `/api/*` automatically to `http://127.0.0.1:8000`.

### 3. Automated Tests
```powershell
backend\.venv\Scripts\pytest.exe backend -v
```

### 4. Google Gemini Live LLM Setup (Optional)
Copy `backend/.env.example` to `backend/.env` and set:
```env
GEMINI_API_KEY="your-google-gemini-api-key"
GEMINI_MODEL="gemini-2.5-flash"
CIPHERON_DEFAULT_PROVIDER="demo"
```
Switch between **Demo Mode** and **Live Gemini Mode** in **Settings** (`PUT /api/v1/provider`). Blocked prompts are stopped at Input Guard and never forwarded to Gemini; all Gemini responses are inspected by Output Guard before release.
