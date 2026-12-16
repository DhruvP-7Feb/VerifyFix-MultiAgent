# VerifyFix — Multi-Agent AI Vulnerability Validator

VerifyFix is an end-to-end multi-agent security auditing and exploit-verification platform. Instead of stopping at static pattern matching, VerifyFix pairs **Google Gemini** agents with **ChromaDB CWE threat intelligence** and an **isolated multi-runtime Docker/subprocess sandbox** to actively prove whether candidate vulnerabilities are exploitable, automatically prune false positives, self-heal broken test harnesses, generate targeted patches, and export executive `.docx` audit reports—all streamed in real time to a **Next.js + React Flow** Security Operations Center (SOC) dashboard.

---

## Architecture & Execution Pipeline

The backend orchestrates an 8-stage Directed Acyclic Graph (`VerifyFixDAG` in `backend/agents/graph.py`) that streams live `node_update`, `log`, and `state_delta` events over Server-Sent Events (SSE):

```text
[Start]
   │
   ▼
[node_github_ingest]      ── Fetch repo diff, full file context, dependency manifests & file tree
   │
   ▼
[node_discovery]          ── Agent 1: Exhaustive per-function / per-route CWE candidate scan
   │
   ▼
[node_rag]                ── Layer 2: ChromaDB MITRE CWE retrieval & threat-intel enrichment
   │
   ▼
[node_critic] ◄─────────┐ ── Agent 3: Triage pruner + standalone exploit fixture generator
   │                    │
   ▼                    │ (HARNESS_ERROR & retry_count < 5)
[node_sandbox] ─────────┘ ── Isolated Python / Node.js / Bash execution (Docker or subprocess)
   │
   ├──► (VULNERABILITY_CONFIRMED / SECURE)
   ▼
[node_remediation]        ── Agent 4: Root-cause analysis, targeted patch diff & defense-in-depth
   │
   ▼
[node_complete]           ── Finalize scan state, persist results & enable .docx report export
```

### Core Components

- **GitHub Context Ingestion (`backend/services/github_context.py`, `context_builder.py`)**: Pulls repository diffs, full source files, dependency manifests, and directory trees via the GitHub API (with built-in `verifyfix-demo/vulnerable-flask-auth` demo mode when no repository URL is provided).
- **Agent 1 — Discovery Scanner (`backend/agents/discovery.py`)**: Performs per-function, per-method, and per-route taint tracing from untrusted entry points to sensitive sinks across injection, path traversal, deserialization, SSRF, auth/RBAC, ReDoS/resource exhaustion, and XSS, tagging findings with specific leaf MITRE CWE IDs.
- **Layer 2 — RAG Threat Intelligence (`backend/rag/chroma_service.py`, `cwe_fetcher.py`)**: Persistent ChromaDB vector store (`threat_intelligence`) populated with MITRE CWE advisories and remediation patterns using Gemini embeddings (falling back to local sentence-transformers when `GEMINI_API_KEY` is absent).
- **Agent 3 — Critic Triage & Fixture Generator (`backend/agents/critic.py`)**: Prunes findings already neutralized by framework-level mitigations and generates standalone validation harnesses that dynamically load target files without source inlining.
- **Multi-Runtime Sandbox Runner (`backend/sandbox/runner.py`, `Dockerfile`, `auto_mock.py`)**: Executes generated `.py` (Python 3.11), `.js` (Node.js 20 LTS), and `.sh` (Bash) proof-of-concept scripts in a network-isolated container (`verifyfix-sandbox:latest`, with automatic fallback to language-specific Docker images or a credential-stripped restricted subprocess). Returns `VULNERABILITY_CONFIRMED`, `SECURE`, or `HARNESS_ERROR` (triggering up to 5 self-healing retries back to the Critic Agent).
- **Agent 4 — Senior Remediation Analyst (`backend/agents/remediation.py`)**: Produces root-cause explanations, concrete unified patch diffs, and defense-in-depth recommendations for confirmed findings.
- **Reporting & Persistence (`backend/services/report_generator.py`, `mongodb.py`)**: Generates downloadable Microsoft Word (`.docx`) audit reports via `python-docx` and persists scan state in MongoDB with automatic in-memory fallback.
- **Real-Time SOC Dashboard (`frontend/`)**: Interactive Next.js dashboard featuring a live React Flow DAG visualizer, streaming terminal logs, code context viewer, and confirmed findings/remediation drawer.

---

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend API & Engine** | Python 3.11, Flask, Flask-CORS, Gunicorn, Server-Sent Events (SSE) |
| **AI & RAG** | Google Gemini (`google-generativeai`), LangGraph / LangChain Core, ChromaDB, BeautifulSoup4 |
| **Sandbox Execution** | Docker (`verifyfix-sandbox:latest` with Python 3.11, Node.js 20 LTS, Bash, `auto_mock`), restricted subprocess fallback |
| **Persistence & Reporting** | MongoDB (`pymongo` with in-memory fallback), `python-docx` |
| **Frontend Dashboard** | Next.js 16, React 19, TypeScript 5, Tailwind CSS v4, `@xyflow/react` (React Flow), `lucide-react` |
| **CI / Quality** | GitHub Actions, Pytest, Flake8, ESLint |

---

## Repository Structure

```text
VerifyFix-MultiAgent/
├── .github/workflows/ci.yml        # CI pipeline (backend flake8/pytest + frontend lint/build)
├── backend/
│   ├── app.py                      # Flask API server, ScanRegistry & SSE streaming endpoints
│   ├── config.py                   # Environment configuration loader
│   ├── requirements.txt            # Python dependencies
│   ├── .env.example                # Example environment variables
│   ├── agents/
│   │   ├── graph.py                # 8-stage VerifyFixDAG executor & retry loop
│   │   ├── nodes.py                # Node implementations & SSE event emitters
│   │   ├── state.py                # VerifyFixState definition & initializer
│   │   ├── discovery.py            # Agent 1: Candidate Discovery Scanner
│   │   ├── critic.py               # Agent 3: Triage Pruner & Fixture Generator
│   │   └── remediation.py          # Agent 4: Senior Remediation Analyst
│   ├── rag/
│   │   ├── chroma_service.py       # Persistent ChromaDB vector store & embeddings
│   │   └── cwe_fetcher.py          # MITRE CWE knowledge fetcher
│   ├── sandbox/
│   │   ├── Dockerfile              # Unified Python 3.11 + Node.js 20 + Bash sandbox image
│   │   ├── build_image.sh          # Linux/macOS Docker image build script
│   │   ├── build_image.bat         # Windows Docker image build script
│   │   ├── auto_mock.py            # Automatic third-party dependency virtualization
│   │   └── runner.py               # Dual-mode Docker / restricted subprocess runner
│   ├── services/
│   │   ├── github_context.py       # GitHub API repo/branch/diff/full-file context loader
│   │   ├── context_builder.py      # Prompt context formatting & repo context builder
│   │   ├── mongodb.py              # MongoDB persistence with in-memory fallback
│   │   └── report_generator.py     # .docx executive vulnerability report generator
│   └── tests/                      # Unit & integration tests (API, DAG, Phase 4, RAG, Report)
└── frontend/
    ├── package.json                # Next.js 16 + React Flow + Tailwind CSS v4
    └── src/
        ├── app/dashboard/page.tsx  # Main SOC dashboard UI
        ├── hooks/useScanStream.ts  # SSE scan state & metrics hook
        └── components/
            ├── dag/                # React Flow DAG visualizer & custom nodes
            ├── terminal/           # Live streaming execution terminal
            ├── code/               # Ingested repository & diff context viewer
            └── findings/           # Confirmed vulnerabilities & patch diff drawer
```

---

## Getting Started

### Prerequisites

- **Python 3.11+**
- **Node.js 20+** and **npm**
- **Google Gemini API Key** (`GEMINI_API_KEY`)
- **Docker** *(optional, recommended for isolated container execution; falls back to restricted subprocesses if unavailable)*
- **MongoDB** *(optional; automatically falls back to in-memory storage if unavailable)*
- **GitHub Personal Access Token** *(optional, for private repositories or higher GitHub API rate limits)*

### 1. Backend Setup

```bash
cd backend
python -m venv venv

# Activate virtual environment:
# Windows (PowerShell):
.\venv\Scripts\Activate.ps1
# macOS / Linux:
source venv/bin/activate

pip install -r requirements.txt
```

Create `backend/.env` from `backend/.env.example`:

```env
PORT=5000
FLASK_DEBUG=True
FLASK_SECRET_KEY=change-this-secret-key
GEMINI_API_KEY=your_gemini_api_key_here
GITHUB_TOKEN=your_github_token_here
CORS_ORIGINS=http://localhost:3000,http://127.0.0.1:3000
MONGO_URI=mongodb://localhost:27017
MONGO_DB_NAME=verifyfix
```

Start the Flask backend:

```bash
python app.py
```

The API server runs on `http://localhost:5000`.

### 2. Build the Sandbox Docker Image *(Optional)*

To enable container-isolated exploit validation (`verifyfix-sandbox:latest`):

```bash
# macOS / Linux
cd backend/sandbox
chmod +x build_image.sh
./build_image.sh
```

```powershell
# Windows
cd backend\sandbox
.\build_image.bat
```

### 3. Frontend Setup

In a new terminal:

```bash
cd frontend
npm install
npm run dev
```

Open **`http://localhost:3000`** (which redirects to `/dashboard`). Enter any GitHub repository URL and branch—or leave it blank / enable demo mode to run a scan against the built-in `verifyfix-demo/vulnerable-flask-auth` target.

---

## API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/health` or `/api/health` | Service health check |
| `POST` | `/api/scan/start` | Start a new scan (`repo_url`, optional `branch_name`, `token`, `demo`) |
| `GET` | `/api/scan/stream?scan_id=<ID>` | Subscribe to real-time Server-Sent Events (`node_update`, `log`, `state_delta`, `stream_end`) |
| `GET` | `/api/scan/status?scan_id=<ID>` | Retrieve current scan progress snapshot and counts |
| `GET` | `/api/scan/result?scan_id=<ID>` | Fetch full completed scan results, verdicts, and remediations |
| `GET` | `/api/scan/list` | List all registered scans |
| `GET` | `/api/report/download?scan_id=<ID>` | Download the generated `.docx` audit report for a completed scan |
| `GET/POST` | `/api/auth/session` | Validate GitHub token/session |
| `GET/POST` | `/api/github/repos` | List accessible GitHub repositories |
| `POST` | `/api/github/branches` | List branches for a repository |
| `POST` | `/api/github/diff` | Fetch sample or target repository diff |

---

## Testing & CI

Run backend tests and linting:

```bash
cd backend
pytest tests/ -v
flake8 . --count --select=E9,F63,F7,F82 --show-source --statistics
```

Run frontend linting and production build:

```bash
cd frontend
npm run lint
npm run build
```

All checks run automatically on pushes and pull requests to `main` / `master` via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
