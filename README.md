# TRINETRA – Unified AI Fusion for Predictive Cyber Threat Intelligence

TRINETRA is a Final Year Engineering academic prototype that combines Cyber Threat Intelligence (CTI), Open Source Intelligence (OSINT), Indicator of Compromise (IOC) extraction, machine learning anomaly detection, threat correlation, and explainable risk scoring in one unified platform.

> **Ethical & Academic Prototype Scope:**  
> - **Mode A (External Website Intelligence):** Uses only passive, publicly available, and authorized intelligence sources. No active scanning, probing, or exploitation is performed against external websites.  
> - **Mode B (Own Demo Website Analysis):** Uses controlled telemetry and sample data strictly against an authorized demo target owned by the project team.

---

## Technology Stack

- **Frontend *(Active)*:** React, Vite, Tailwind CSS, React Router, Axios, Recharts, React Flow (`@xyflow/react`), jsPDF, Lucide React
- **Backend *(Active)*:** Node.js (ES Modules), Express.js, Mongoose, JWT (`jsonwebtoken`), `bcrypt`, `axios`, `express-rate-limit`, Helmet, CORS, dotenv
- **Database *(Active)*:** MongoDB Atlas (`trinetra` database)
- **AI / ML Service *(Active – Modules 9–11 NLP, Anomaly Detection & Classification)*:** Python 3.12, FastAPI, Uvicorn, Pydantic, spaCy (`en_core_web_sm`), Scikit-learn (`IsolationForest`, `RandomForestClassifier`, `LogisticRegression`, `StandardScaler`), Pandas, NumPy, Joblib
- **Deployment Targets:** Vercel (Frontend), Cloud Node/Python Hosting, MongoDB Atlas, GitHub

---

## Current Project Structure

```text
TRINETRA/
├── README.md
├── ai-service/
│   ├── .dockerignore
│   ├── .env.example
│   ├── .gitignore
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── tests/
│   │   └── test_api.py
│   ├── data/
│   │   └── network_flows_sample.csv
│   ├── models/
│   │   ├── anomaly_metadata.json
│   │   ├── anomaly_pipeline.joblib
│   │   ├── classifier_metadata.json
│   │   └── threat_classifier.joblib
│   ├── training/
│   │   ├── __init__.py
│   │   ├── prepare_dataset.py
│   │   ├── train_anomaly.py
│   │   └── train_classifier.py
│   └── app/
│       ├── __init__.py
│       ├── main.py
│       ├── schemas.py
│       ├── routers/
│       │   ├── anomaly.py
│       │   ├── classifier.py
│       │   └── nlp.py
│       └── services/
│           ├── anomaly_detector.py
│           ├── nlp_processor.py
│           └── threat_classifier.py
├── backend/
│   ├── .dockerignore
│   ├── .env.example
│   ├── .gitignore
│   ├── Dockerfile
│   ├── package.json
│   ├── package-lock.json
│   ├── scripts/
│   │   └── verify-e2e.mjs
│   ├── tests/
│   │   ├── auditHashChain.test.js
│   │   ├── fusionScoring.test.js
│   │   └── iocAndWebsite.test.js
│   └── src/
│       ├── app.js
│       ├── server.js
│       ├── config/
│       │   └── db.js
│       ├── controllers/
│       │   ├── alert.controller.js
│       │   ├── analysis.controller.js
│       │   ├── audit.controller.js
│       │   ├── auth.controller.js
│       │   ├── correlation.controller.js
│       │   ├── dashboard.controller.js
│       │   ├── graph.controller.js
│       │   ├── indicator.controller.js
│       │   ├── intel.controller.js
│       │   ├── network.controller.js
│       │   ├── prediction.controller.js
│       │   ├── report.controller.js
│       │   └── threat.controller.js
│       ├── middleware/
│       │   ├── auth.middleware.js
│       │   ├── error.middleware.js
│       │   ├── security.middleware.js
│       │   └── validate.middleware.js
│       ├── models/
│       │   ├── Alert.model.js
│       │   ├── AuditRecord.model.js
│       │   ├── Campaign.model.js
│       │   ├── Indicator.model.js
│       │   ├── IntelligenceEvent.model.js
│       │   ├── NetworkEvent.model.js
│       │   ├── Prediction.model.js
│       │   ├── Threat.model.js
│       │   ├── ThreatActor.model.js
│       │   ├── User.model.js
│       │   └── index.js
│       ├── routes/
│       │   ├── alert.routes.js
│       │   ├── analysis.routes.js
│       │   ├── audit.routes.js
│       │   ├── auth.routes.js
│       │   ├── correlation.routes.js
│       │   ├── dashboard.routes.js
│       │   ├── graph.routes.js
│       │   ├── health.routes.js
│       │   ├── indicator.routes.js
│       │   ├── intel.routes.js
│       │   ├── network.routes.js
│       │   ├── prediction.routes.js
│       │   ├── report.routes.js
│       │   └── threat.routes.js
│       ├── services/
│       │   ├── connectors/
│       │   │   ├── certAdvisory.connector.js
│       │   │   ├── cisaKev.connector.js
│       │   │   ├── feodoTracker.connector.js
│       │   │   ├── httpClient.js
│       │   │   ├── malwareBazaar.connector.js
│       │   │   ├── mitreAttack.connector.js
│       │   │   ├── nvd.connector.js
│       │   │   └── urlhaus.connector.js
│       │   ├── aiClient.service.js
│       │   ├── alert.service.js
│       │   ├── audit.service.js
│       │   ├── auth.service.js
│       │   ├── correlation.service.js
│       │   ├── dashboard.service.js
│       │   ├── fusion.service.js
│       │   ├── graph.service.js
│       │   ├── indicator.service.js
│       │   ├── intelSync.service.js
│       │   ├── iocExtractor.service.js
│       │   ├── networkAnalysis.service.js
│       │   ├── nlpIntel.service.js
│       │   ├── report.service.js
│       │   ├── threat.service.js
│       │   └── websiteIntel.service.js
│       └── utils/
│           ├── AppError.js
│           ├── apiResponse.js
│           └── jwt.js
├── demo-targets/
│   ├── package.json
│   └── server.mjs
└── frontend/
    ├── .env.example
    ├── .gitignore
    ├── index.html
    ├── package.json
    ├── package-lock.json
    ├── vercel.json
    ├── vite.config.js
    └── src/
        ├── App.jsx
        ├── index.css
        ├── main.jsx
        ├── components/
        │   ├── alerts/
        │   │   └── AlertDetailPanel.jsx
        │   ├── audit/
        │   │   └── AuditIntegrityPanel.jsx
        │   ├── common/
        │   │   ├── ModulePlaceholder.jsx
        │   │   ├── PaginationBar.jsx
        │   │   ├── ProtectedRoute.jsx
        │   │   ├── StatCard.jsx
        │   │   └── StatusStates.jsx
        │   ├── correlation/
        │   │   └── CampaignDetailPanel.jsx
        │   ├── dashboard/
        │   │   ├── RiskDistributionChart.jsx
        │   │   └── ThreatTrendsChart.jsx
        │   ├── graph/
        │   │   └── GraphInspectorDrawer.jsx
        │   ├── intel/
        │   │   └── NlpAnalyzerPanel.jsx
        │   ├── layout/
        │   │   ├── DashboardLayout.jsx
        │   │   ├── Navbar.jsx
        │   │   └── Sidebar.jsx
        │   ├── network/
        │   │   └── ModelMetricsPanel.jsx
        │   └── predictions/
        │       └── FusionDetailPanel.jsx
        ├── context/
        │   └── AuthContext.jsx
        ├── pages/
        │   ├── AlertsPage.jsx
        │   ├── DashboardPage.jsx
        │   ├── IocExplorerPage.jsx
        │   ├── LoginPage.jsx
        │   ├── NetworkAnalysisPage.jsx
        │   ├── PredictionsPage.jsx
        │   ├── RegisterPage.jsx
        │   ├── ReportsPage.jsx
        │   ├── SettingsPage.jsx
        │   ├── ThreatCorrelationPage.jsx
        │   ├── ThreatGraphPage.jsx
        │   ├── ThreatIntelPage.jsx
        │   └── WebsiteIntelPage.jsx
        └── services/
            ├── api.js
            ├── auth.service.js
            └── core.service.js
        └── utils/
            └── reportPdf.js
```

---

## Development Progress Tracker

| Module | Name | Status | Summary |
| :--- | :--- | :--- | :--- |
| **Module 1** | Backend Initialization | **Completed** | Express ES Module server, middleware (`helmet`, `cors`, `dotenv`), `/health` route |
| **Module 2** | MongoDB Atlas Integration | **Completed** | Mongoose Atlas connection (`trinetra` DB), `/health` DB state, 10 schemas verified |
| **Module 3** | Authentication & Authorization | **Completed** | `bcrypt` hashing, `JWT` register/login/me/logout, RBAC (`admin` / `analyst`) |
| **Module 4** | Backend Core API Architecture | **Completed** | Uniform responses, validation, centralized errors, rate limits, core CRUD/report APIs |
| **Module 5** | Frontend Initialization & UI | **Completed** | React + Vite + Tailwind CSS workspace, Axios JWT auth, 13 routed pages |
| **Module 6** | Dashboard & Core Data Integration | **Completed** | Recharts risk distribution & 7d/14d trends, analysis activity, demo-sample toggle, pagination |
| **Module 7** | Threat Intelligence Data Integration | **Completed** | 7 incremental connectors (CISA KEV, NVD, MITRE ATT&CK, Feodo, CERT, URLhaus, MalwareBazaar) |
| **Module 8** | IOC Extraction & Normalization | **Completed** | Rule-based extractor, refanging, validation & deduplication for all 7 IOC types + UI explorer |
| **Module 9** | AI/NLP Intelligence Processing | **Completed** | Python 3.12 FastAPI service, `spaCy` + rules NLP extractor, Node bridge & UI panel |
| **Module 10** | AI-Based Network Anomaly Detection | **Completed** | Isolation Forest + `StandardScaler` on benchmark/Mode B flows, metrics, Node bridge & interactive UI |
| **Module 11** | Threat Classification | **Completed** | Supervised Random Forest vs Logistic Regression comparison, per-class metrics, confusion matrix & UI |
| **Module 12** | Threat Correlation Engine | **Completed** | Entity, multi-source, temporal & behavioral MITRE correlation into explainable Campaigns + UI |
| **Module 13** | AI Fusion, Risk Scoring & Prediction | **Completed** | Multi-signal `0–100` fusion score, factor explanations, auto-alerts & UI |
| **Module 14** | Threat Graph, Alerts & Reports | **Completed** | Interactive React Flow graph, alerts investigation workflow & JSON/PDF reports |
| **Module 15** | Evidence Layer, Testing & Deployment | **Completed** | SHA-256 audit hash-chain ledger + tamper verification, unit/E2E tests, Dockerfiles & Vercel config |

---

## MongoDB Collections (`trinetra` Database)

1. `users` — Analyst/Admin accounts and roles
2. `threats` — Normalized threat intelligence entries
3. `indicators` — Deduplicated IOCs (`ipv4`, `domain`, `url`, `md5`, `sha1`, `sha256`, `cve`)
4. `intelligenceevents` — Mode A/B scans and feed ingestion logs
5. `networkevents` — Dataset/demo telemetry features for AI anomaly detection
6. `threatactors` — Adversary profiles and MITRE ATT&CK references
7. `campaigns` — Coordinated threat campaigns linking actors and IOCs
8. `alerts` — Risk-threshold security alerts and investigation status
9. `predictions` — AI Fusion risk scores, confidence values, and explanations
10. `auditrecords` — Tamper-evident hash-chain metadata for Module 15

---

## Getting Started (Backend)

### 1. Install Dependencies
```powershell
cd backend
npm install
```

### 2. Configure Environment Variables
Copy `.env.example` to `.env` inside `backend/` and fill in your local values (never commit `.env`):
```powershell
Copy-Item .env.example .env
```
Required variables in `backend/.env`:
```env
PORT=5000
NODE_ENV=development
CLIENT_URL=http://localhost:5173
MONGO_URI=mongodb+srv://<username>:<password>@<cluster-url>/trinetra?retryWrites=true&w=majority
JWT_SECRET=<your_long_random_secret_key>
JWT_EXPIRES_IN=1d
# Optional Public TI Keys (Module 7)
NVD_API_KEY=
ABUSECH_AUTH_KEY=
# Python FastAPI AI Microservice (Module 9+)
AI_SERVICE_URL=http://localhost:8000
```

### 3. Run the Backend Server
```powershell
# Development mode (auto-reloads with nodemon)
npm run dev

# Standard start
npm start
```

### 4. Verified API Endpoints
- `GET /health` — Server & MongoDB Atlas status:
  ```json
  {
    "success": true,
    "message": "TRINETRA Backend is running",
    "database": "connected"
  }
  ```
- `POST /api/v1/auth/register` — Public registration (assigns `analyst` role, hashes password with `bcrypt`, returns JWT)
- `POST /api/v1/auth/login` — Email/password verification & JWT issuance
- `GET /api/v1/auth/me` — Protected profile check (`Authorization: Bearer <token>`)
- `POST /api/v1/auth/logout` — Protected logout response for client token clearance
- `GET /api/v1/auth/admin-check` — Protected RBAC check (`admin` role required)
- `GET /api/v1/dashboard/summary?days=7|14` — Live MongoDB counts, severity/risk distributions, daily trends, recent events/alerts/analysis, and demo-sample status *(Protected)*
- `POST /api/v1/dashboard/demo-seed` & `DELETE /api/v1/dashboard/demo-seed` — Load or clear clearly tagged `demo-sample` records in MongoDB *(Protected)*
- `GET /api/v1/threats`, `GET /api/v1/threats/:id`, `POST /api/v1/threats`, `DELETE /api/v1/threats/:id` *(Admin only delete)*
- `GET /api/v1/indicators`, `GET /api/v1/indicators/stats`, `GET /api/v1/indicators/:id`, `POST /api/v1/indicators`, `POST /api/v1/indicators/extract`, `POST /api/v1/indicators/scan-threats` *(IOC validation, refanging, extraction & deduplication)*
- `GET /api/v1/alerts`, `GET /api/v1/alerts/stats`, `GET /api/v1/alerts/:id`, `POST /api/v1/alerts`, `PATCH /api/v1/alerts/:id/status`
- `GET /api/v1/reports/overview`, `GET /api/v1/reports/target/:target`
- `GET /api/v1/graph` — Relationship graph across Actors, Campaigns, Threats, IOCs, Network Flows, Predictions & Alerts *(Protected)*
- `GET /api/v1/intel/sources` & `POST /api/v1/intel/sync/:source` — List & sync public threat feeds (`cisa-kev`, `nvd`, `mitre-attack`, `feodo-tracker`, `cert-advisories`, `urlhaus`, `malware-bazaar`) *(Protected)*
- `POST /api/v1/intel/website/analyze` & `GET /api/v1/intel/website/history` — Mode A passive real-website check (DNS, RDAP, TLS cert, security headers + SSRF guard) & Mode B demo check *(Protected)*
- `GET /api/v1/analysis/ai-health`, `POST /api/v1/analysis/nlp/process`, `POST /api/v1/analysis/nlp/process-threats` — Python FastAPI NLP health & advisory entity extraction *(Protected)*
- `GET /api/v1/network/stats`, `GET /api/v1/network/sample-flows`, `GET /api/v1/network/events`, `POST /api/v1/network/analyze`, `POST /api/v1/network/classify` — Isolation Forest anomaly detection, supervised multi-class threat classification, held-out model metrics & MongoDB `NetworkEvent` persistence *(Protected)*
- `GET /api/v1/correlation/summary`, `POST /api/v1/correlation/run`, `GET /api/v1/correlation/campaigns`, `GET /api/v1/correlation/campaigns/:id` — Entity, multi-source, temporal & behavioral threat correlation engine + explainable campaign evidence *(Protected)*
- `GET /api/v1/predictions/summary`, `POST /api/v1/predictions/fuse`, `POST /api/v1/predictions/fuse-batch`, `GET /api/v1/predictions`, `GET /api/v1/predictions/:id` — Explainable 0–100 AI Fusion risk scoring, confidence tiers & auto-alerts *(Protected)*
- `GET /api/v1/audit`, `GET /api/v1/audit/verify`, `POST /api/v1/audit/anchor` — SHA-256 tamper-evident audit hash-chain ledger, integrity verification & sealing *(Protected)*

---

## Getting Started (AI Service – Python FastAPI)

### 1. Create Virtual Environment & Install Dependencies (Python 3.12)
```powershell
cd ai-service
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m spacy download en_core_web_sm
```

### 2. Prepare Sample Dataset & Train ML Models (Modules 10–11)
```powershell
.\.venv\Scripts\python.exe -m training.prepare_dataset
.\.venv\Scripts\python.exe -m training.train_anomaly
.\.venv\Scripts\python.exe -m training.train_classifier
```
*(Generates `data/network_flows_sample.csv` and saves `anomaly_pipeline.joblib` + `threat_classifier.joblib` with held-out evaluation metadata. Supports external CICIDS2017 / UNSW-NB15 CSV imports via `--input` / `--data`.)*

### 3. Run the FastAPI Server (Port 8000)
```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
```
Verify at **`http://localhost:8000/health`**, **`http://localhost:8000/ai/anomaly/model-info`**, **`http://localhost:8000/ai/classify/model-info`**, or interactive docs at **`http://localhost:8000/docs`**.

---

## Getting Started (Frontend)

### 1. Install Dependencies
```powershell
cd frontend
npm install
```

### 2. Optional Environment Configuration
The frontend defaults to `http://localhost:5000`. To customize it, copy `.env.example` to `.env` inside `frontend/`:
```powershell
Copy-Item .env.example .env
```

### 3. Run the Frontend Server (Keep Backend Running on Port 5000)
```powershell
npm run dev
```
Open **`http://localhost:5173`** in your browser.

---

## Automated Testing (Module 15)

```powershell
# 1. Backend unit tests (IOC refanging, Fusion weights, SHA-256 hash chain)
cd backend
npm test

# 2. Full-stack end-to-end smoke test against MongoDB Atlas (creates & cleans up temporary test records)
npm run test:e2e

# 3. Python FastAPI tests (Health, NLP, Isolation Forest & Threat Classifier)
cd ../ai-service
.\.venv\Scripts\python.exe -m unittest discover -s tests -v

# 4. Frontend production build verification
cd ../frontend
npm run build
```

---

## Cloud Deployment Guide (Module 15)

1. **Database (MongoDB Atlas):** Ensure Network Access permits outbound IPs from your Node backend host (or restrict to host egress IPs) and keep `MONGO_URI` in secret environment variables.
2. **AI Microservice (`ai-service/Dockerfile`):** Deploy to Render, Railway, or Google Cloud Run using `ai-service/Dockerfile`. Set `ALLOWED_ORIGINS` to your deployed backend/frontend URLs.
3. **Node.js Backend (`backend/Dockerfile`):** Deploy using `backend/Dockerfile`. Set `MONGO_URI`, `JWT_SECRET`, `AI_SERVICE_URL` (pointing to your deployed FastAPI URL), and comma-separated `CLIENT_URL` (e.g. `https://trinetra.vercel.app,http://localhost:5173`).
4. **React Frontend (`frontend/vercel.json`):** Import `frontend/` into Vercel (`npm run build`, output `dist`). Set `VITE_API_BASE_URL` to your deployed backend URL. `vercel.json` includes SPA rewrite rules for React Router deep links.

---

## Teacher Demonstration Guide (Mode B Contrast Targets)

Start both authorized demo websites from a 4th terminal alongside the 3 TRINETRA servers:
```powershell
cd demo-targets
npm start
```
- **Low-Vulnerability Hardened Site:** `http://localhost:6001` (*NovaTrust Secure Portal* — `5/5` defensive HTTP headers, suppressed server banners, clean baseline traffic)
- **High-Vulnerability Exposed Site:** `http://localhost:6002` (*LegacyShop Vulnerable Portal* — `0/5` security headers, leaked `Apache/2.4.49` / `PHP/7.4.3-Legacy` banners, simulated `/robots.txt` & `/debug-info` CVE exposures, simulated ML attack telemetry)

Open **Website Intelligence** (`http://localhost:5173/website-intelligence`), switch to **Mode B**, enable **Include Mode B Traffic & CVE Telemetry Demo**, and compare `http://localhost:6001` (`LOW` Risk) vs `http://localhost:6002` (`CRITICAL` Risk + Auto-Alert + Threat Graph + PDF Report + SHA-256 Audit Seal).
