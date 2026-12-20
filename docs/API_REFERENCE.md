# NetSentinel AI — REST API Reference

All endpoints except `/api/health`, `/api/auth/register`, and `/api/auth/login` require `Authorization: Bearer <JWT>`.

| Domain | Method & Path | Purpose |
|---|---|---|
| System | `GET /api/health` | Database connectivity & environment health check |
| Auth | `POST /api/auth/register` | Register a new analyst account |
| Auth | `POST /api/auth/login` | Authenticate & receive JWT access token |
| Auth | `GET /api/auth/me` | Return current authenticated user profile |
| Auth | `PUT /api/auth/profile` | Update full name & organization |
| Auth | `PUT /api/auth/password` | Change account password |
| Dashboard | `GET /api/dashboard/summary` | Aggregated KPIs, charts, health & recent alerts |
| Topology | `GET /api/topology` | Load topology with search, type & status filters |
| Topology | `GET/POST /api/topology/topologies` | List, create or clone saved topologies |
| Topology | `PUT/DELETE /api/topology/topologies/{id}` | Rename or delete user topology |
| Topology | `POST/PUT/DELETE /api/topology/devices...` | Add, edit, delete simulated devices |
| Topology | `POST/DELETE /api/topology/links...` | Connect or unlink simulated devices |
| Traffic | `GET /api/traffic` | Filter SDN flow records & protocol statistics |
| Datasets | `GET /api/datasets` | List uploaded & sample datasets |
| Datasets | `POST /api/datasets/upload` | Stream-upload a `.csv` dataset (<= 100 MB) |
| Datasets | `POST /api/datasets/generate-sample` | Generate sample CIC-IDS2017-style CSV |
| Datasets | `GET /api/datasets/{id}` | Profile missing/inf/duplicate stats & preview rows |
| Datasets | `PUT /api/datasets/{id}/configure` | Save target column, features & attack label map |
| Datasets | `POST /api/datasets/{id}/clean` | Clean duplicates, `±Inf`, and missing values |
| ML Lab | `GET /api/ml-lab/models` | List trained models, reports & active pipeline |
| ML Lab | `POST /api/ml-lab/train` | Train RF / Decision Tree / Logistic Regression |
| ML Lab | `POST /api/ml-lab/models/{id}/activate` | Verify checksum & activate saved model |
| Detection | `POST /api/detection/analyze` | Classify single flow, save history & auto-alert |
| Detection | `POST /api/detection/predict-csv` | Batch score uploaded CSV & auto-alert |
| Detection | `GET /api/detection/history` | List prediction batches & records |
| Detection | `PATCH /api/detection/history/{id}/verify` | Triage prediction (`verified_attack` / `false_positive`) |
| Intel | `GET /api/intelligence/analytics` | Filtered attack, IP, protocol, port & trend charts |
| Intel | `GET/POST/PATCH/DELETE /api/intelligence...` | Manage threat IOC watchlist |
| Alerts | `GET /api/alerts` | Search & filter alerts + severity counters |
| Alerts | `GET/PATCH /api/alerts/{id}` | View alert details, status & investigation notes |
| Alerts | `GET/PUT /api/alerts/severity-rules` | Read/update configurable severity mapping rules |
| Alerts | `GET /api/alerts/export/csv` | Download filtered alerts as CSV |
| Mitigation | `POST /api/mitigation/acl/generate` | Generate Cisco IOS ACL from actual alert IP |
| Mitigation | `GET /api/mitigation/acl/history` | List ACL generation & verification history |
| Mitigation | `PATCH /api/mitigation/acl/{id}/status` | Record manual application & test outcome |
| Mitigation | `GET /api/mitigation/acl/{id}/download` | Download `.txt` ACL, rollback & test guide |
| Reports | `GET/POST /api/reports...` | List or generate filtered report snapshots |
| Reports | `GET /api/reports/{id}/pdf` | Download report as formatted PDF |
| Reports | `GET /api/reports/export/live-pdf` | Export live filtered audit PDF |
| Reports | `GET /api/reports/export/traffic-csv` | Export traffic records as CSV |
| Settings | `GET /api/settings` | Fetch user-scoped settings & app metadata |
| Settings | `PUT /api/settings/{section}` | Save `controller`, `automation`, `notifications`, `model_config`, `dataset_config` |
