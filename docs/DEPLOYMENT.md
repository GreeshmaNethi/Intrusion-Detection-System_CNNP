# NetSentinel AI — Deployment Guide

## Option A: Local Docker Compose (PostgreSQL + FastAPI + Nginx)

1. Create a `.env` file in the root `netsentinel-ai/` directory:
   ```env
   POSTGRES_DB=netsentinel_ai
   POSTGRES_USER=postgres
   POSTGRES_PASSWORD=ChooseAStrongPassword123
   JWT_SECRET_KEY=ReplaceWith64CharacterRandomSecretString
   CORS_ORIGINS=http://localhost:8080,http://localhost:5173
   ```
2. Build and start all services:
   ```bash
   docker compose up --build -d
   ```
3. Verify:
   - Frontend: `http://localhost:8080`
   - Backend Health: `http://localhost:8000/api/health`

---

## Option B: Cloud Deployment (Frontend Host + Backend Host + Managed PostgreSQL)

### 1. Managed PostgreSQL (Neon / Supabase / Render PostgreSQL)
- Create a new PostgreSQL database and copy its connection URI (`postgresql+psycopg2://USER:PASSWORD@HOST:5432/DB_NAME?sslmode=require`).

### 2. Backend Hosting (Render / Railway / Fly.io)
- Root directory: `backend/`
- Build command: `pip install -r requirements.txt`
- Start command:
  ```bash
  alembic upgrade head && gunicorn -k uvicorn.workers.UvicornWorker -w 2 -b 0.0.0.0:$PORT --forwarded-allow-ips="*" app.main:app
  ```
- Required environment variables:
  - `ENVIRONMENT=production`
  - `DATABASE_URL=<your-managed-postgres-url>`
  - `ALLOW_SQLITE_FALLBACK=false`
  - `JWT_SECRET_KEY=<generate 48+ random bytes>`
  - `CORS_ORIGINS=https://<your-frontend-domain>`
  - `SEED_DEMO_DATA=true` (optional for initial demo population)

### 3. Frontend Hosting (Vercel / Netlify / Cloudflare Pages)
- Root directory: `frontend/`
- Build command: `npm run build`
- Output directory: `dist`
- Environment variable:
  - `VITE_API_URL=https://<your-backend-api-domain>`
- Ensure SPA fallback rewrites all routes to `/index.html`.
