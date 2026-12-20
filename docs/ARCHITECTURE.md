# NetSentinel AI — System Architecture

## Overview

NetSentinel AI is a decoupled, full-stack cybersecurity platform designed for Software-Defined Network (SDN) intrusion detection research and Cisco Packet Tracer demonstration.

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    React + Vite Frontend (SPA / Nginx)                  │
│   Theme: Neon Tropics + Aurora (Warm Ivory Light Default + Dark Mode)   │
│   Pages: Dashboard, Topology, Traffic, AI Detection, Threat Intel,      │
│          Alerts, Mitigation, Packet Tracer Guide, ML Lab, Reports,      │
│          Settings, Login/Register                                       │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ HTTPS / REST JSON (Axios + JWT Bearer)
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                     FastAPI Application Server                          │
│   Middleware: SecurityHeadersMiddleware, RateLimitMiddleware, CORS      │
│   Routers: /api/auth, /api/dashboard, /api/topology, /api/traffic,      │
│            /api/datasets, /api/ml-lab, /api/detection,                  │
│            /api/intelligence, /api/alerts, /api/mitigation,             │
│            /api/reports, /api/settings, /api/health                     │
├───────────────────────────────────┬─────────────────────────────────────┤
│     Scikit-learn ML Pipeline      │     Services & Generators           │
│ • ColumnTransformer + Pipeline    │ • Streamed CSV profiler & cleaner   │
│ • Imputer, OneHotEncoder, Scaler  │ • Configurable severity engine      │
│ • RandomForest / DecisionTree /   │ • Cisco IOS extended ACL generator  │
│   LogisticRegression              │ • PDF report builder (fpdf2)        │
│ • Private ml_artifacts/ (.joblib) │ • Private uploaded_datasets/ (.csv) │
└───────────────────┬───────────────┴─────────────────────────────────────┘
                    │ SQLAlchemy 2.x + Alembic Migrations
                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                    PostgreSQL 16 (Managed / Docker)                     │
│  Tables: users, network_topologies, network_devices, network_links,     │
│          traffic_records, datasets, ml_model_runs, prediction_batches,  │
│          prediction_records, security_alerts, mitigation_actions,       │
│          mitigation_rules, threat_intel_indicators, generated_reports,  │
│          system_settings                                                │
└─────────────────────────────────────────────────────────────────────────┘
```

## Separation of Concerns & Security Boundaries

1. **Leak-Free ML Pipeline:** `train_test_split(..., stratify=y)` executes *before* fitting `SimpleImputer`, `OneHotEncoder`, and `StandardScaler`. Target & identifier columns are automatically excluded. The entire `Pipeline` is saved with a SHA-256 checksum inside `backend/ml_artifacts/` and verified before reload.
2. **Private Storage:** Uploaded CSVs live in `backend/uploaded_datasets/` (not mounted as a static web route), uploaded in 1 MB chunks with `.csv` validation and a configurable size limit (`MAX_UPLOAD_MB=100`).
3. **User Isolation:** Private datasets, saved topologies, predictions, alerts, mitigation actions, reports, and user settings store `owner_id` and enforce ownership checks (`403 Forbidden` across users).
4. **Safe Mitigation Separation:** NetSentinel AI never pushes commands directly to live routers or switches. OpenFlow policies are simulated, and Cisco IOS ACLs require explicit operator confirmation and manual testing in Cisco Packet Tracer.
