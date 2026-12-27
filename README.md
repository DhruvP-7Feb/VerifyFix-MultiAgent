# VerifyFix — Multi-Agent AI Vulnerability Validator

VerifyFix is an end-to-end multi-agent security auditing and exploit-verification platform. Rather than stopping at static pattern matching, VerifyFix pairs **Google Gemini** agents with a **cyclic LangGraph `StateGraph`**, **ChromaDB CWE threat intelligence**, and **ephemeral, hardened Python & Node.js Docker sandboxes** to verify exploitability, prune false positives, selectively self-heal failed test harnesses, generate unified patch diffs, and export executive `.docx` audit reports — all streamed in real time to a **React + Vite** security workstation backed by **PostgreSQL**.

---

## Architecture & Cyclic Execution Pipeline

The backend orchestrates an 8-node **bounded cyclic LangGraph `StateGraph`** (`VerifyFixGraph` in `backend/agents/graph.py`) with `PostgresSaver` checkpointing (falling back to `InMemorySaver` on SQLite/offline dev) and real-time Server-Sent Events (SSE) streaming via `get_stream_writer()`:

```text
[START]
   │
   ▼
[github_ingest]      ── Fetch diff, full file context, imports & repo file tree
   │
   ▼
[discovery]          ── Agent 1: Per-function / per-route Python & JS CWE scan
   │
   ▼
[rag]                ── Layer 2: Persistent ChromaDB MITRE CWE threat-intel lookup
   │
   ▼
[critic] ◄─────────┐ ── Agent 3: Triage pruner + Python / Node.js harness generator
   │               │
   ▼               │ (HARNESS_ERROR & retry_count < 5; selective failed keys only)
[sandbox] ─► [retry] ── Ephemeral hardened Docker container (Python 3.11 / Node.js 20)
   │                    with tiered, allowlist-scoped dependency stubbing
   │
   ├──► (VULNERABILITY_CONFIRMED / SECURE / INCONCLUSIVE / max retries)
   ▼
[remediation]        ── Agent 4: Root-cause analysis, patch diff & defense-in-depth
   │
   ▼
[complete] ──► [END] ── Finalize state, persist to PostgreSQL & enable .docx export
```

### Core Capabilities

- **Local JWT Auth & Encrypted GitHub PATs (`backend/routes/auth.py`, `services/auth_service.py`)**:
  - Register / sign in / dev-flagged demo login issuing short-lived **HS256 JWT** access tokens and **rotating, revocable SHA-256-hashed refresh tokens** in `HttpOnly` cookies (also supports `Authorization: Bearer`).
  - Users can link a **GitHub Personal Access Token**, encrypted at rest with **Fernet** in `user_integrations` and never returned raw or written to scan records/checkpoints.
  - Per-user scan ownership enforced across all `/api/scan/*`, `/api/github/*`, and `/api/report/download` routes.
  - Scan token priority: **one-off PAT (memory only) → user's encrypted linked PAT → unauthenticated/demo fallback**.
- **Cyclic LangGraph Engine (`backend/agents/graph.py`, `checkpointer.py`, `state.py`)**:
  - Real LangGraph `StateGraph` with `operator.add` log reducer and `PostgresSaver` checkpointing.
  - **Selective retries (`pending_retry_keys`)**: only fixtures that hit `HARNESS_ERROR` are regenerated and re-executed — passing fixtures are preserved untouched.
  - `github_token` is passed strictly via `RunnableConfig["configurable"]` and stripped before state/checkpoint persistence.
- **Multi-Runtime Sandboxes (`backend/sandbox/runner.py`, `py.Dockerfile`, `js.Dockerfile`)**:
  - Separate, non-root hardened Docker images: `verifyfix-sandbox-py:latest` (Python 3.11) and `verifyfix-sandbox-js:latest` (Node.js 20 LTS).
  - Each fixture runs inside a brand-new ephemeral `--rm` container (`--network none`, `--memory 256m`, `--cpus 0.5`, `--pids-limit 64`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `/app` mounted read-only, writable `--tmpfs /tmp`) that destroys itself immediately on exit or timeout.
  - Central language registry in `backend/services/language.py` (Python, JavaScript, and Bash).
- **Tiered Dependency Stubbing & Transparency (`auto_mock.py`, `auto_mock_js.cjs`)**:
  - **Tier 1**: Pre-installed real frameworks inside the sandbox images.
  - **Tier 2**: Error-driven, allowlist-scoped stubbing (`VERIFYFIX_MOCK_ALLOWLIST`) for missing non-security packages discovered during retry cycles — security-critical libraries (`jwt`, `cryptography`, `bcrypt`, `sqlalchemy`, `flask`, `express`, `pg`, `mongoose`, etc.) are **never** silently mocked, and `__eq__`/`__bool__` hazards are fixed.
  - **Tier 3**: Honest `INCONCLUSIVE` verdicts when execution isn't possible.
  - Every mocked dependency is recorded in `mocked_modules` and disclosed in both the UI and `.docx` audit reports.
- **Persistent Threat Intelligence RAG (`backend/rag/chroma_service.py`, `cwe_fetcher.py`)**:
  - Persistent ChromaDB vector store with **separate collections** (`threat_intelligence_gemini` 3072-dim vs `threat_intelligence_local` 384-dim) so Gemini and local embeddings never collide or wipe each other on restart.
- **PostgreSQL Persistence (`backend/db/`, `backend/alembic/`)**:
  - Normalized SQLAlchemy 2.x schema (`users`, `user_integrations`, `refresh_tokens`, `scans`, `scan_files`, `findings`, `scan_events`) with Alembic migrations and persisted SSE replay (`Last-Event-ID`).
- **React + Vite Security Workstation (`frontend/`)**:
  - Plain JavaScript (`.js`/`.jsx`) React 19 + Vite 7 app with Tailwind CSS v4 and `@xyflow/react`.
  - Obsidian dark workspace featuring a collapsible **Recent Audits** history rail, horizontal cyclic LangGraph visualizer, filterable/searchable execution log, IDE-style code context viewer with repo tree and line highlights, colorized unified patch diff viewer, and silent-refresh `.docx` export.

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend API** | Python 3.11+, Flask 3, Flask-CORS, Gunicorn, Server-Sent Events (SSE) |
| **Orchestration & AI** | LangGraph (`StateGraph` + `PostgresSaver`), Google Gemini (`google-generativeai`), ChromaDB, BeautifulSoup4 |
| **Database** | PostgreSQL 16, SQLAlchemy 2.x, `psycopg` v3, Alembic |
| **Auth & Security** | PyJWT (HS256), Werkzeug password hashing, `cryptography` (Fernet) |
| **Sandbox Execution** | Docker (`verifyfix-sandbox-py`, `verifyfix-sandbox-js`), `auto_mock.py`, `auto_mock_js.cjs` |
| **Reporting** | `python-docx` |
| **Frontend** | React 19, Vite 7 (JavaScript `.jsx`), Tailwind CSS v4, `@xyflow/react`, `lucide-react` |
| **Testing & Lint** | Pytest, Flake8, ESLint |

---

## Repository Structure

```text
VerifyFix-main/
├── docker-compose.yml              # Local PostgreSQL 16 service (default port 5433)
├── .github/workflows/ci.yml        # CI pipeline
├── backend/
│   ├── app.py                      # Flask API, ScanRegistry, SSE stream & optional SPA serving
│   ├── config.py                   # Environment configuration loader
│   ├── requirements.txt            # Python dependencies
│   ├── .env.example                # Example environment variables
│   ├── alembic.ini                 # Alembic config
│   ├── alembic/versions/           # 0001_initial_schema, 0002_add_auth_tables
│   ├── db/
│   │   ├── engine.py               # SQLAlchemy 2.x engine & session helper
│   │   ├── models.py               # ORM models (User, Scan, Finding, ScanEvent, ...)
│   │   └── repositories/           # scan_repo.py, user_repo.py
│   ├── routes/
│   │   └── auth.py                 # JWT auth & encrypted GitHub PAT blueprint
│   ├── agents/
│   │   ├── graph.py                # Cyclic LangGraph StateGraph (VerifyFixGraph)
│   │   ├── checkpointer.py         # PostgresSaver / InMemorySaver factory
│   │   ├── nodes.py                # Node handlers & selective retry logic
│   │   ├── state.py                # VerifyFixState schema & strip_secrets()
│   │   ├── discovery.py            # Agent 1: Python & JS vulnerability scanner
│   │   ├── critic.py               # Agent 3: Triage pruner & harness generator
│   │   └── remediation.py          # Agent 4: Root-cause & unified diff analyst
│   ├── rag/
│   │   ├── chroma_service.py       # Dual-collection persistent ChromaDB service
│   │   └── cwe_fetcher.py          # MITRE CWE scraper
│   ├── sandbox/
│   │   ├── py.Dockerfile           # Non-root Python 3.11 sandbox image
│   │   ├── js.Dockerfile           # Non-root Node.js 20 sandbox image
│   │   ├── build_images.sh         # Linux/macOS build script
│   │   ├── build_images.bat        # Windows build script
│   │   ├── auto_mock.py            # Hardened allowlist-scoped Python auto-mocker
│   │   ├── auto_mock_js.cjs        # Targeted allowlist-scoped Node.js stub hook
│   │   └── runner.py               # Ephemeral hardened Docker / subprocess runner
│   ├── services/
│   │   ├── auth_service.py         # JWT, refresh tokens, Fernet & cookies
│   │   ├── language.py             # Central language & runtime registry
│   │   ├── github_context.py       # GitHub API diff, full-file & import loader
│   │   ├── context_builder.py      # Context builder re-exports
│   │   └── report_generator.py     # .docx executive report generator
│   └── tests/                      # 113 unit & integration tests (isolated SQLite via conftest.py)
└── frontend/
    ├── index.html                  # Vite entry HTML
    ├── vite.config.js              # Vite config (port 3000 + /api proxy to Flask)
    ├── eslint.config.js            # Flat ESLint config
    ├── package.json                # React 19 + Vite 7 + Tailwind v4 + React Flow
    └── src/
        ├── main.jsx / App.jsx      # App entry
        ├── index.css               # Obsidian design system & React Flow styling
        ├── lib/api.js / utils.js   # apiFetch (cookies + silent refresh) & cn()
        ├── hooks/                  # useAuth.js, useScanStream.js
        ├── pages/Dashboard.jsx     # Main workspace with history rail & KPI strip
        └── components/             # auth/, code/, dag/, findings/, terminal/
```

---

## Getting Started

### Prerequisites

- **Python 3.11+**
- **Node.js 20+** and **npm**
- **Docker Desktop** *(for PostgreSQL and isolated sandbox containers)*
- **Google Gemini API Key** (`GEMINI_API_KEY`)
- **GitHub Personal Access Token** *(optional — link once in the UI under Settings, or supply per scan)*

### 1. Start PostgreSQL

From the project root (`VerifyFix-main`):

```powershell
docker compose up -d postgres
```

> Defaults to host port **`5433`** (mapped to container port `5432`) to avoid conflicts with any local Windows PostgreSQL installation.

### 2. Backend Setup & Migrations

```powershell
cd backend
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Copy `backend/.env.example` to `backend/.env` and fill in your values:

```env
PORT=5000
FLASK_DEBUG=True
FLASK_SECRET_KEY=change-this-secret-key
GEMINI_API_KEY=your_gemini_api_key_here
CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000

DATABASE_URL=postgresql+psycopg://verifyfix:verifyfix@localhost:5433/verifyfix
ALLOW_DB_FALLBACK=false

JWT_SECRET_KEY=change-this-to-a-long-random-jwt-secret
JWT_ACCESS_EXPIRES_MINUTES=30
JWT_REFRESH_EXPIRES_DAYS=7
# Generate with: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
TOKEN_ENCRYPTION_KEY=your_fernet_key_here
ALLOW_DEMO_AUTH=true
COOKIE_SECURE=false
COOKIE_SAMESITE=Lax

ALLOW_UNSAFE_HOST_SANDBOX=true
```

Apply database migrations:

```powershell
.\venv\Scripts\python.exe -m alembic upgrade head
```

### 3. Build the Sandbox Docker Images

```powershell
cd backend\sandbox
.\build_images.bat
```

*(macOS/Linux: `chmod +x build_images.sh && ./build_images.sh`)*

This builds `verifyfix-sandbox-py:latest` and `verifyfix-sandbox-js:latest`. Images are built once; disposable containers are automatically created and destroyed (`--rm`) for every vulnerability harness.

### 4. Frontend Setup & Running

```powershell
cd frontend
npm install
npm run build
```

You have two ways to run VerifyFix:

- **Single-server mode (Flask serves built React app):**
  ```powershell
  cd backend
  .\venv\Scripts\python.exe app.py
  # Open http://localhost:5000
  ```
- **Development mode (Vite hot-reload + `/api` proxy):**
  ```powershell
  # Terminal 1
  cd backend
  .\venv\Scripts\python.exe app.py

  # Terminal 2
  cd frontend
  npm run dev
  # Open http://localhost:3000
  ```

---

## API Reference

### System & Graph
| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/health` or `/api/health` | Public | Service health check |
| `GET` | `/api/info` | Public | Service metadata, DB dialect & checkpointer mode |
| `GET` | `/api/graph/topology` | Public | Compiled cyclic LangGraph nodes & edges |

### Authentication & GitHub Integration
| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/api/auth/register` | Public | Create local account & set `HttpOnly` JWT cookies |
| `POST` | `/api/auth/login` | Public | Sign in & issue rotating refresh + JWT cookies |
| `POST` | `/api/auth/demo-login` | Public* | Dev demo login (*gated by `ALLOW_DEMO_AUTH`) |
| `POST` | `/api/auth/refresh` | Cookie | Rotate refresh token & reissue access cookie |
| `POST` | `/api/auth/logout` | Public | Revoke refresh token & clear auth cookies |
| `GET` | `/api/auth/me` | JWT | Current user profile & masked GitHub integration |
| `GET/POST` | `/api/auth/session` | Optional | Backward-compatible session check |
| `POST` | `/api/integrations/github/pat` | JWT | Fernet-encrypt & link a GitHub PAT |
| `DELETE` | `/api/integrations/github/pat` | JWT | Remove linked GitHub PAT |

### Scans, Reports & GitHub Data
| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/api/scan/start` | JWT | Launch cyclic LangGraph audit (`repo_url`, `branch_name`, optional `token`, `demo`) |
| `GET` | `/api/scan/stream?scan_id=<ID>` | JWT | Live SSE stream with `Last-Event-ID` replay |
| `GET` | `/api/scan/status?scan_id=<ID>` | JWT | Progress snapshot & counts |
| `GET` | `/api/scan/result?scan_id=<ID>` | JWT | Full persisted result, verdicts, proofs & remediations |
| `GET` | `/api/scan/list` | JWT | List authenticated user's recent scans |
| `GET` | `/api/report/download?scan_id=<ID>` | JWT | Download generated `.docx` audit report |
| `POST` | `/api/github/repos` | JWT | List user or demo GitHub repositories |
| `POST` | `/api/github/branches` | JWT | List branches for a repository |
| `POST` | `/api/github/diff` | JWT | Fetch sample/target repository diff |

---

## Testing & Linting

Backend (uses an isolated temporary SQLite DB automatically via `backend/tests/conftest.py`):

```powershell
cd backend
.\venv\Scripts\python.exe -m pytest tests/ -v
.\venv\Scripts\python.exe -m flake8 . --exclude=venv,__pycache__,.pytest_cache,chroma_data --count --select=E9,F63,F7,F82 --show-source --statistics
```

Frontend:

```powershell
cd frontend
npm run lint
npm run build
```

---

## Planned Next Steps

- **GitHub OAuth 2.0** login issuing VerifyFix JWTs (plugs directly into the existing `users.github_id` / `user_integrations` schema).
- Migrate from deprecated `google-generativeai` to the new `google-genai` SDK.
- Update `.github/workflows/ci.yml` to reflect the React + Vite frontend scripts.
