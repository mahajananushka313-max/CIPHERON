# CIPHERON — Deployment Guide

## Local Development

### Backend (FastAPI)
```bash
cd backend
.venv\Scripts\activate
uvicorn app.main:app --reload --port 8000
```

### Frontend (React + Vite)
```bash
cd frontend
npm install
npm run dev
```

## Render Deployment
- **Live URL**: `https://cipheron-2.onrender.com`
- **Environment Variables**:
  - `CIPHERON_API_KEY`: API key for protected endpoints.
  - `CIPHERON_PROVIDER`: `demo` (default) or `gemini`.
  - `GEMINI_API_KEY`: Required only when `CIPHERON_PROVIDER=gemini`.
  - `GEMINI_MODEL`: e.g., `gemini-2.5-flash`.
  - `CIPHERON_CORS_ORIGINS`: Comma-separated allowed frontend origins.
- **Build & Start**:
  - Backend: `pip install -r backend/requirements.txt` and `uvicorn app.main:app --host 0.0.0.0 --port $PORT`
  - Frontend: `npm --prefix frontend install && npm --prefix frontend run build`
