# NetSentinel AI

**AI-Driven Intrusion Detection and Automated Threat Mitigation in Software-Defined Networks (SDN)**

A full-stack cybersecurity web application featuring a **Neon Tropics + Aurora** warm light interface built with **React + Vite + Tailwind CSS + Recharts**, a **Python FastAPI** backend, **PostgreSQL + SQLAlchemy + Alembic** migrations, **Scikit-learn** ML pipelines, **PDF/CSV reporting**, and a **Cisco Packet Tracer ACL integration guide**.

---

## Architecture & Modules

- **Authentication & User Scoping:** `bcrypt` password hashing, JWT Bearer auth, user profile & password management, per-user isolation on saved topologies, datasets, prediction history, alerts, mitigation records, and reports.
- **ML Model Lab & Dataset Studio:** Streaming `.csv` upload (up to 100 MB, stored outside public web roots), CIC-IDS2017 flexible column mapping, duplicate/missing/infinite cleaning, leak-free `sklearn.pipeline.Pipeline` training (`Random Forest` default, `Decision Tree`, `Logistic Regression`), multiclass confusion matrices, per-class classification reports, and SHA-256 verified model persistence.
- **AI Threat Detection:** Single-flow analyzer, batch CSV scoring, prediction history with analyst verification (`Verified Attack` vs `False Positive`), and automatic alert generation.
- **Threat Intelligence & Alerts Centre:** 8 interactive Recharts analytics views with date/IP/severity/category filters, configurable severity rules, investigation notes, and CSV export.
- **Mitigation Centre & Cisco Packet Tracer Guide:** Generates Cisco IOS extended ACLs using the actual IP from the selected alert, requires operator confirmation of router interface and direction, provides copy/download `.txt` + rollback steps, and never touches live devices automatically.
- **Network Topology:** Simulated/visual network designer supporting routers, switches, PCs, servers, search/filtering, and creating/cloning/saving multiple topologies.
- **Reports:** Filtered snapshot reports exportable as both **PDF** (`fpdf2`) and **CSV**.

## Documentation & Sample Data

- Architecture Overview: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- REST API Reference: [`docs/API_REFERENCE.md`](docs/API_REFERENCE.md)
- Cloud & Docker Deployment Guide: [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md)
- Cisco Packet Tracer Guide: [`docs/PACKET_TRACER_GUIDE.md`](docs/PACKET_TRACER_GUIDE.md)
- Demonstration CSV Dataset: [`sample_data/DEMO_CICIDS2017_SAMPLE.csv`](sample_data/DEMO_CICIDS2017_SAMPLE.csv) *(clearly labelled synthetic CIC-IDS2017-style sample data)*

## Automated Tests

```powershell
# Backend (Pytest)
python -m pytest --rootdir=backend -p no:cacheprovider backend/tests -v

# Frontend (Vitest)
npm --prefix frontend test
```

---

## Local Development Setup

### 1. Backend (FastAPI + PostgreSQL + Alembic)

1. Create a PostgreSQL database:
   ```sql
   CREATE DATABASE netsentinel_ai;
   ```
2. Copy the environment template and configure credentials:
   ```powershell
   cd C:\Users\Greeshma\.gemini\antigravity\scratch\netsentinel-ai\backend
   copy .env.example .env
   ```
   Edit `backend/.env` with your PostgreSQL password and a strong `JWT_SECRET_KEY`.
3. Install dependencies and run Alembic database migrations:
   ```powershell
   pip install -r requirements.txt
   alembic upgrade head
   ```
4. Start the FastAPI server:
   ```powershell
   python -m uvicorn app.main:app --reload --port 8000
   ```
   Health check: `http://127.0.0.1:8000/api/health`

### 2. Frontend (React + Vite)

```powershell
cd C:\Users\Greeshma\.gemini\antigravity\scratch\netsentinel-ai\frontend
npm install
npm run dev
```
Open `http://localhost:5173` (Default demo account: `analyst@netsentinel.ai` / `NetSentinel@2026`).

---

## Docker Compose Deployment (Local / Self-Hosted)

Create a `.env` file alongside `docker-compose.yml` with your `POSTGRES_PASSWORD` and `JWT_SECRET_KEY`, then run:

```bash
docker compose up --build -d
```

- Frontend (Nginx): `http://localhost:8080`
- Backend API: `http://localhost:8000/api/health`

---

## Online Cloud Deployment Guide

### 1. Managed PostgreSQL (Neon / Supabase / Render / RDS)
- Provision a PostgreSQL instance and copy its connection string (with `?sslmode=require`).

### 2. Backend Host (Render / Railway / Fly.io)
- Build context: `backend/` (uses `backend/Dockerfile` or start command `alembic upgrade head && gunicorn -k uvicorn.workers.UvicornWorker -w 2 -b 0.0.0.0:$PORT app.main:app`).
- Set environment variables:
  - `ENVIRONMENT=production`
  - `DATABASE_URL=postgresql+psycopg2://...`
  - `ALLOW_SQLITE_FALLBACK=false`
  - `JWT_SECRET_KEY=<64-char random secret>`
  - `CORS_ORIGINS=https://your-frontend.vercel.app`

### 3. Frontend Host (Vercel / Netlify / Cloudflare Pages)
- Root directory: `frontend/`
- Build command: `npm run build` | Output directory: `dist`
- Set `VITE_API_URL=https://your-backend-api.onrender.com`
