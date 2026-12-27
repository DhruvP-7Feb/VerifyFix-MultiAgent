import logging
import json
import os
import threading
import uuid
from datetime import datetime, timezone

from flask import Flask, jsonify, request, Response, stream_with_context, send_file, send_from_directory, g
from flask_cors import CORS
import requests as http_requests

from config import config
from agents.state import create_initial_state, strip_secrets, VerifyFixState
from agents.graph import VerifyFixGraph, get_graph_topology
from agents.checkpointer import get_checkpointer_mode
from db.engine import init_db, is_fallback, get_dialect
from db.repositories import scan_repo, user_repo
from routes.auth import auth_bp
from services.auth_service import get_current_user, require_auth

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("verifyfix-backend")


# ---------------------------------------------------------------------------
# Thread-safe Scan Registry
# ---------------------------------------------------------------------------

class ScanRegistry:
    """
    Thread-safe registry of active scans backed by PostgreSQL persistence.

    Active scans live in memory for low-latency SSE streaming, while all state
    snapshots (with secrets stripped) and SSE events are persisted so scan
    history, results, reports, and event replay survive server restarts.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._scans: dict = {}        # scan_id -> state dict
        self._events: dict = {}       # scan_id -> list of SSE event dicts
        self._completed: dict = {}    # scan_id -> bool

    def register(self, scan_id: str, state: VerifyFixState):
        with self._lock:
            self._scans[scan_id] = state
            self._events[scan_id] = []
            self._completed[scan_id] = False
            scan_repo.save_scan(scan_id, strip_secrets(dict(state)))

    def get_state(self, scan_id: str):
        with self._lock:
            state = self._scans.get(scan_id)
            if state is not None:
                return state
        return scan_repo.get_scan_state(scan_id)

    def update_state(self, scan_id: str, state: VerifyFixState):
        with self._lock:
            self._scans[scan_id] = state
            scan_repo.save_scan(scan_id, strip_secrets(dict(state)))

    def push_event(self, scan_id: str, event: dict):
        with self._lock:
            events = self._events.setdefault(scan_id, [])
            seq = len(events)
            events.append(event)
        scan_repo.push_scan_event(scan_id, event, seq)

    def get_events(self, scan_id: str, from_index: int = 0):
        with self._lock:
            if scan_id in self._events:
                return self._events[scan_id][from_index:]
        return scan_repo.get_scan_events(scan_id, from_seq=from_index)

    def mark_completed(self, scan_id: str):
        with self._lock:
            self._completed[scan_id] = True
            state = self._scans.get(scan_id, {})
            scan_repo.mark_scan_completed(scan_id, strip_secrets(dict(state)))

    def is_completed(self, scan_id: str) -> bool:
        with self._lock:
            if scan_id in self._completed:
                return self._completed[scan_id]
        persisted = scan_repo.is_scan_completed(scan_id)
        return bool(persisted) if persisted is not None else False

    def exists(self, scan_id: str) -> bool:
        with self._lock:
            if scan_id in self._scans:
                return True
        return scan_repo.is_scan_completed(scan_id) is not None

    def get_owner(self, scan_id: str):
        with self._lock:
            state = self._scans.get(scan_id)
            if state is not None:
                return state.get("user_id")
        return scan_repo.get_scan_owner(scan_id)

    def list_scans(self, user_id=None):
        scans = scan_repo.list_scans(user_id=user_id)
        with self._lock:
            for sid, s in self._scans.items():
                if user_id is not None and s.get("user_id") != user_id:
                    continue
                scans[sid] = {
                    "execution_step": s.get("execution_step", "UNKNOWN"),
                    "completed": self._completed.get(sid, False),
                    "repo": f"{s.get('repo_owner', '?')}/{s.get('repo_name', '?')}",
                    "branch": s.get("branch_name"),
                    "started_at": s.get("started_at"),
                    "completed_at": s.get("completed_at"),
                    "user_id": s.get("user_id"),
                }
        return scans


# Global scan registry
scan_registry = ScanRegistry()


def create_app():
    app = Flask(__name__)
    app.config.from_object(config)

    # Initialize PostgreSQL (falls back to in-memory only when ALLOW_DB_FALLBACK=true)
    init_db(
        config.DATABASE_URL,
        allow_fallback=config.ALLOW_DB_FALLBACK,
        create_tables=config.DEBUG,
    )

    # Enable Cross-Origin Resource Sharing with explicit origins for credentialed requests
    CORS(app, resources={r"/*": {"origins": config.CORS_ORIGINS}}, supports_credentials=True)

    # Register local JWT authentication & GitHub PAT integration routes
    app.register_blueprint(auth_bp)

    def _owns_scan(scan_id: str) -> bool:
        """Verify the authenticated user owns the target scan."""
        owner_id = scan_registry.get_owner(scan_id)
        return owner_id == g.current_user["id"]

    # -----------------------------------------------------------------------
    # Root, Optional Built React+Vite SPA & Health
    # -----------------------------------------------------------------------

    frontend_dist = os.path.abspath(
        os.path.join(os.path.dirname(__file__), "..", "frontend", "dist")
    )

    def _service_info():
        db_label = get_dialect() if not is_fallback() else "In-Memory (PostgreSQL unavailable)"
        return jsonify({
            "service": "VerifyFix AI Vulnerability Validator Engine",
            "version": "2.3.0-phaseC",
            "status": "online",
            "phase": "Phase C — Cyclic LangGraph StateGraph & Selective Retries",
            "graph_engine": "LangGraph cyclic StateGraph",
            "checkpointer": get_checkpointer_mode(),
            "llm_provider": "Google Gemini 3.1 Flash-Lite",
            "database": db_label,
            "endpoints": {
                "health": "/health",
                "api_info": "/api/info",
                "graph_topology": "/api/graph/topology",
                "auth_register": "POST /api/auth/register",
                "auth_login": "POST /api/auth/login",
                "auth_demo_login": "POST /api/auth/demo-login",
                "auth_refresh": "POST /api/auth/refresh",
                "auth_logout": "POST /api/auth/logout",
                "auth_me": "GET /api/auth/me",
                "github_pat_link": "POST /api/integrations/github/pat",
                "scan_start": "POST /api/scan/start",
                "scan_stream": "GET /api/scan/stream?scan_id=<ID>",
                "scan_status": "GET /api/scan/status?scan_id=<ID>",
                "scan_list": "GET /api/scan/list",
            },
        }), 200

    @app.route("/api/info", methods=["GET"])
    def api_info():
        return _service_info()

    @app.route("/", methods=["GET"])
    def root():
        index_html = os.path.join(frontend_dist, "index.html")
        if not app.config.get("TESTING") and os.path.isfile(index_html):
            return send_from_directory(frontend_dist, "index.html")
        return _service_info()

    @app.route("/assets/<path:filename>", methods=["GET"])
    def serve_frontend_assets(filename):
        assets_dir = os.path.join(frontend_dist, "assets")
        if os.path.isdir(assets_dir):
            return send_from_directory(assets_dir, filename)
        return jsonify({"success": False, "error": "Frontend build not found"}), 404

    @app.route("/health", methods=["GET"])
    @app.route("/api/health", methods=["GET"])
    def health():
        return jsonify({
            "status": "healthy",
            "service": "verifyfix-backend",
            "version": "2.3.0-phaseC",
            "graph_engine": "langgraph-cyclic",
            "environment": "development" if config.DEBUG else "production"
        }), 200

    @app.route("/api/graph/topology", methods=["GET"])
    def graph_topology():
        """Return the compiled cyclic LangGraph workflow topology."""
        return jsonify({"success": True, **get_graph_topology()}), 200

    # -----------------------------------------------------------------------
    # Auth & GitHub (Phase 1 endpoints — preserved)
    # -----------------------------------------------------------------------

    @app.route("/api/auth/session", methods=["GET", "POST"])
    def auth_session():
        """
        Backward-compatible session endpoint.
        Returns the authenticated VerifyFix JWT user when signed in; otherwise
        falls back to validating an optional GitHub token or guest demo session.
        """
        jwt_user = get_current_user()
        if jwt_user is not None:
            return jsonify({
                "authenticated": True,
                "user": {
                    "id": jwt_user["id"],
                    "email": jwt_user.get("email"),
                    "login": jwt_user.get("github_login") or jwt_user.get("email") or jwt_user["id"],
                    "name": jwt_user.get("name"),
                    "avatar_url": jwt_user.get("avatar_url"),
                },
                "github": user_repo.get_github_integration_summary(jwt_user["id"]),
            }), 200

        auth_header = request.headers.get("Authorization", "")
        token = ""
        if auth_header.startswith("Bearer "):
            token = auth_header.split(" ", 1)[1]
        elif request.is_json:
            token = request.json.get("token", "")

        if not token and config.GITHUB_TOKEN:
            token = config.GITHUB_TOKEN

        if token:
            # Query GitHub user API
            try:
                headers = {
                    "Authorization": f"token {token}",
                    "Accept": "application/vnd.github.v3+json",
                    "User-Agent": "VerifyFix-App"
                }
                gh_res = http_requests.get("https://api.github.com/user", headers=headers, timeout=5)
                if gh_res.status_code == 200:
                    user_data = gh_res.json()
                    return jsonify({
                        "authenticated": True,
                        "user": {
                            "login": user_data.get("login"),
                            "name": user_data.get("name") or user_data.get("login"),
                            "avatar_url": user_data.get("avatar_url"),
                            "html_url": user_data.get("html_url")
                        }
                    }), 200
            except Exception as e:
                logger.warning(f"GitHub user query failed: {e}")

        # Fallback / Demo session
        return jsonify({
            "authenticated": False,
            "demo_mode": True,
            "user": {
                "login": "developer-guest",
                "name": "VerifyFix Guest Explorer",
                "avatar_url": "https://avatars.githubusercontent.com/u/9919?v=4",
                "html_url": "https://github.com"
            }
        }), 200

    @app.route("/api/github/repos", methods=["POST"])
    @require_auth
    def list_repos():
        """
        Lists repositories available to the user or popular public demonstration repositories.
        Token priority: explicit request token -> signed-in user's encrypted GitHub token.
        """
        data = request.get_json(silent=True) or {}
        token = (data.get("token") or "").strip() or (
            user_repo.get_decrypted_github_token(g.current_user["id"]) or ""
        )
        username = data.get("username")

        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "VerifyFix-App"
        }
        if token:
            headers["Authorization"] = f"token {token}"

        try:
            if token and not username:
                url = "https://api.github.com/user/repos?sort=updated&per_page=30"
            elif username:
                url = f"https://api.github.com/users/{username}/repos?sort=updated&per_page=30"
            else:
                # Return sample vulnerable demo repositories for instant testing
                return jsonify({
                    "success": True,
                    "source": "demo",
                    "repos": [
                        {
                            "id": 101,
                            "name": "vulnerable-flask-auth",
                            "full_name": "verifyfix-demo/vulnerable-flask-auth",
                            "owner": "verifyfix-demo",
                            "description": "Demonstration Flask app containing SQL injection (CWE-89) & command injection",
                            "default_branch": "main",
                            "private": False,
                            "updated_at": "2026-03-01T10:00:00Z"
                        },
                        {
                            "id": 102,
                            "name": "insecure-node-express",
                            "full_name": "verifyfix-demo/insecure-node-express",
                            "owner": "verifyfix-demo",
                            "description": "Express.js target with Prototype Pollution (CWE-1321) & SSRF (CWE-918)",
                            "default_branch": "master",
                            "private": False,
                            "updated_at": "2026-02-28T14:30:00Z"
                        },
                        {
                            "id": 103,
                            "name": "ecommerce-api-fastapi",
                            "full_name": "verifyfix-demo/ecommerce-api-fastapi",
                            "owner": "verifyfix-demo",
                            "description": "FastAPI microservice with Insecure Direct Object References (IDOR / CWE-639)",
                            "default_branch": "main",
                            "private": False,
                            "updated_at": "2026-02-20T08:15:00Z"
                        }
                    ]
                }), 200

            gh_res = http_requests.get(url, headers=headers, timeout=8)
            if gh_res.status_code == 200:
                raw_repos = gh_res.json()
                repos = [
                    {
                        "id": r.get("id"),
                        "name": r.get("name"),
                        "full_name": r.get("full_name"),
                        "owner": r.get("owner", {}).get("login"),
                        "description": r.get("description") or "No description provided",
                        "default_branch": r.get("default_branch", "main"),
                        "private": r.get("private", False),
                        "updated_at": r.get("updated_at")
                    }
                    for r in raw_repos
                ]
                return jsonify({
                    "success": True,
                    "source": "github_api",
                    "repos": repos
                }), 200
            else:
                err_msg = f"GitHub API error: {gh_res.status_code}"
                return jsonify({"success": False, "error": err_msg, "repos": []}), gh_res.status_code
        except Exception as e:
            logger.error(f"Error fetching repos: {e}")
            return jsonify({"success": False, "error": str(e), "repos": []}), 500

    @app.route("/api/github/branches", methods=["POST"])
    @require_auth
    def list_branches():
        data = request.get_json(silent=True) or {}
        owner = data.get("owner")
        repo = data.get("repo")
        token = (data.get("token") or "").strip() or (
            user_repo.get_decrypted_github_token(g.current_user["id"]) or ""
        )

        if not owner or not repo:
            return jsonify({"success": False, "error": "Missing owner or repo parameter"}), 400

        # Handle demo repos
        if owner == "verifyfix-demo":
            return jsonify({
                "success": True,
                "branches": ["main", "feature/auth-patch", "dev", "vulnerability-test"]
            }), 200

        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "VerifyFix-App"
        }
        if token:
            headers["Authorization"] = f"token {token}"

        try:
            url = f"https://api.github.com/repos/{owner}/{repo}/branches"
            gh_res = http_requests.get(url, headers=headers, timeout=8)
            if gh_res.status_code == 200:
                branches = [b["name"] for b in gh_res.json()]
                return jsonify({"success": True, "branches": branches}), 200
            return jsonify({"success": False, "branches": ["main"]}), 200
        except Exception as e:
            return jsonify({"success": False, "error": str(e), "branches": ["main"]}), 200

    @app.route("/api/github/diff", methods=["POST"])
    @require_auth
    def get_diff():
        data = request.get_json(silent=True) or {}
        owner = data.get("owner")
        repo = data.get("repo")
        branch = data.get("branch", "main")

        # Return realistic sample diff if demo repo or fallback
        sample_diff = (
            "diff --git a/routes/auth.py b/routes/auth.py\n"
            "index e69de29..b234567 100644\n"
            "--- a/routes/auth.py\n"
            "+++ b/routes/auth.py\n"
            "@@ -40,9 +40,11 @@ def login_user():\n"
            "     username = request.json.get(\"username\")\n"
            "     password = request.json.get(\"password\")\n"
            "\n"
            "+    # Vulnerable direct SQL concatenation without parameterized queries\n"
            "+    query = f\"SELECT id, username, role FROM users WHERE username='{username}'\"\n"
            "     cursor = db.cursor()\n"
            "-    cursor.execute(\"SELECT id, username FROM users WHERE username=?\", (username,))\n"
            "+    cursor.execute(query)\n"
            "     user = cursor.fetchone()\n"
            "     if user:\n"
            "         return jsonify({\"status\": \"success\", \"user\": user[1]})\n"
            "     return jsonify({\"status\": \"unauthorized\"}), 401\n"
        )
        return jsonify({
            "success": True,
            "owner": owner,
            "repo": repo,
            "branch": branch,
            "diff": sample_diff
        }), 200

    # -----------------------------------------------------------------------
    # Phase 2: Scan API & SSE Streaming Engine
    # -----------------------------------------------------------------------

    @app.route("/api/scan/start", methods=["POST"])
    @require_auth
    def scan_start():
        """
        Register and launch a new vulnerability scan scoped to the signed-in user.

        Token resolution priority (never persisted to DB):
          1. One-off PAT supplied in request body (in memory only)
          2. User's linked encrypted GitHub token from user_integrations
          3. Unauthenticated / demo mode fallback
        """
        data = request.get_json(silent=True) or {}

        repo_url = data.get("repo_url", "").strip()
        demo = data.get("demo", False)
        one_off_pat = (data.get("token") or data.get("github_token") or "").strip()
        if one_off_pat:
            github_token = one_off_pat
        else:
            github_token = user_repo.get_decrypted_github_token(g.current_user["id"]) or ""

        if demo or not repo_url:
            repo_owner = "verifyfix-demo"
            repo_name = "vulnerable-flask-auth"
            branch_name = "main"
        else:
            # Try parsing the URL (e.g., https://github.com/owner/repo)
            import re
            match = re.search(r"github\.com/([^/]+)/([^/]+)", repo_url)
            if match:
                repo_owner = match.group(1)
                repo_name = match.group(2).replace(".git", "")
            else:
                # Fallback if the user just pasted "owner/repo"
                parts = repo_url.replace("https://github.com/", "").replace("http://github.com/", "").strip("/").split("/")
                if len(parts) >= 2:
                    repo_owner = parts[-2]
                    repo_name = parts[-1]
                else:
                    return jsonify({"success": False, "error": "Invalid GitHub repository URL or format."}), 400
            
            branch_name = data.get("branch_name", "").strip() or "main"

        target_diff = data.get("target_diff", "")
        scan_id = str(uuid.uuid4())

        # Create initial state (scoped to authenticated user)
        state = create_initial_state(
            repo_owner=repo_owner,
            repo_name=repo_name,
            branch_name=branch_name,
            github_token=github_token,
            target_diff=target_diff,
            scan_id=scan_id,
            user_id=g.current_user["id"],
        )

        # Register in the scan registry
        scan_registry.register(scan_id, state)

        # Launch cyclic LangGraph execution in a background thread
        def _run_graph():
            try:
                graph = VerifyFixGraph()
                for event in graph.execute(state):
                    scan_registry.push_event(scan_id, event)
                    scan_registry.update_state(scan_id, state)
            except Exception as e:
                logger.error(f"LangGraph execution failed for scan {scan_id}: {e}", exc_info=True)
                scan_registry.push_event(scan_id, {
                    "event": "error",
                    "data": {"message": str(e), "timestamp": datetime.now(timezone.utc).isoformat()},
                })
            finally:
                scan_registry.mark_completed(scan_id)
                scan_registry.update_state(scan_id, state)

        thread = threading.Thread(target=_run_graph, daemon=True)
        thread.start()

        logger.info(f"Scan {scan_id} started for {repo_owner}/{repo_name}@{branch_name}")

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "stream_url": f"/api/scan/stream?scan_id={scan_id}",
            "status_url": f"/api/scan/status?scan_id={scan_id}",
            "message": f"Scan initiated for {repo_owner}/{repo_name}@{branch_name}",
        }), 201

    @app.route("/api/scan/stream", methods=["GET"])
    @require_auth
    def scan_stream():
        """
        Server-Sent Events (SSE) endpoint for real-time scan progress.

        Query params:
            - scan_id (str): The scan identifier returned by /api/scan/start
        """
        scan_id = request.args.get("scan_id", "")

        if not scan_id or not scan_registry.exists(scan_id) or not _owns_scan(scan_id):
            return jsonify({
                "success": False,
                "error": f"Scan '{scan_id}' not found. Start a scan first via POST /api/scan/start",
            }), 404

        last_event_id_raw = request.headers.get("Last-Event-ID") or request.args.get("last_event_id")
        try:
            start_index = int(last_event_id_raw) + 1 if last_event_id_raw is not None else 0
            start_index = max(0, start_index)
        except ValueError:
            start_index = 0

        def _generate():
            event_index = start_index
            heartbeat_counter = 0

            while True:
                # Fetch new events since last check
                new_events = scan_registry.get_events(scan_id, from_index=event_index)

                if new_events:
                    for event in new_events:
                        event_type = event.get("event", "message")
                        event_data = json.dumps(event.get("data", {}))
                        yield f"id: {event_index}\nevent: {event_type}\ndata: {event_data}\n\n"
                        event_index += 1

                    heartbeat_counter = 0
                else:
                    # Send heartbeat comment to keep connection alive
                    heartbeat_counter += 1
                    if heartbeat_counter % 10 == 0:
                        yield f": heartbeat {datetime.now(timezone.utc).isoformat()}\n\n"

                # Check if scan is completed
                if scan_registry.is_completed(scan_id):
                    # Drain any remaining events
                    remaining = scan_registry.get_events(scan_id, from_index=event_index)
                    for event in remaining:
                        event_type = event.get("event", "message")
                        event_data = json.dumps(event.get("data", {}))
                        yield f"id: {event_index}\nevent: {event_type}\ndata: {event_data}\n\n"
                        event_index += 1

                    # Signal end of stream
                    yield f"event: stream_end\ndata: {json.dumps({'scan_id': scan_id, 'message': 'Scan completed'})}\n\n"
                    break

                import time
                time.sleep(0.2)

        return Response(
            stream_with_context(_generate()),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    @app.route("/api/scan/status", methods=["GET"])
    @require_auth
    def scan_status():
        """
        Returns the current state snapshot for a scan owned by the caller.

        Query params:
            - scan_id (str): The scan identifier
        """
        scan_id = request.args.get("scan_id", "")

        if not scan_id or not scan_registry.exists(scan_id) or not _owns_scan(scan_id):
            return jsonify({
                "success": False,
                "error": f"Scan '{scan_id}' not found",
            }), 404

        state = scan_registry.get_state(scan_id)
        completed = scan_registry.is_completed(scan_id)
        candidates = state.get("candidate_vulns", [])
        kept = state.get("pruned_vulns", [])
        pruned_count = max(0, len(candidates) - len(kept)) if candidates else 0

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "completed": completed,
            "state": {
                "execution_step": state.get("execution_step"),
                "started_at": state.get("started_at"),
                "completed_at": state.get("completed_at"),
                "retry_count": state.get("retry_count", 0),
                "candidate_vulns_count": len(candidates),
                "pruned_vulns_count": pruned_count,
                "kept_vulns_count": len(kept),
                "confirmed_count": sum(
                    1 for s in state.get("docker_status", {}).values()
                    if s == "VULNERABILITY_CONFIRMED"
                ),
                "remediations_count": len(state.get("final_remediations", [])),
                "logs": state.get("logs", []),
                "error": state.get("error"),
            },
        }), 200

    @app.route("/api/scan/list", methods=["GET"])
    @require_auth
    def scan_list():
        """Returns a summary of scans owned by the authenticated user."""
        return jsonify({
            "success": True,
            "scans": scan_registry.list_scans(user_id=g.current_user["id"]),
        }), 200

    @app.route("/api/scan/result", methods=["GET"])
    @require_auth
    def scan_result():
        """
        Returns the full final result of a completed scan including
        all remediations, docker verdicts, and execution logs.
        """
        scan_id = request.args.get("scan_id", "")

        if not scan_id or not scan_registry.exists(scan_id) or not _owns_scan(scan_id):
            return jsonify({"success": False, "error": f"Scan '{scan_id}' not found"}), 404

        state = scan_registry.get_state(scan_id)
        completed = scan_registry.is_completed(scan_id)

        if not completed:
            return jsonify({
                "success": False,
                "error": "Scan is still in progress",
                "execution_step": state.get("execution_step"),
            }), 202

        return jsonify({
            "success": True,
            "scan_id": scan_id,
            "repo": f"{state.get('repo_owner')}/{state.get('repo_name')}",
            "branch": state.get("branch_name"),
            "started_at": state.get("started_at"),
            "completed_at": state.get("completed_at"),
            "candidate_vulns": state.get("candidate_vulns", []),
            "pruned_vulns": state.get("pruned_vulns", []),
            "docker_status": state.get("docker_status", {}),
            "fixture_stdout": state.get("fixture_stdout", {}),
            "final_remediations": state.get("final_remediations", []),
            "retry_count": state.get("retry_count", 0),
            "logs": state.get("logs", []),
            "full_files": state.get("full_files", {}),
            "dependency_files": state.get("dependency_files", {}),
            "file_tree": state.get("file_tree", ""),
            "analyzed_context_summary": state.get("analyzed_context_summary", ""),
        }), 200

    @app.route("/api/report/download", methods=["GET"])
    @require_auth
    def download_report():
        """
        Generates and serves a .docx vulnerability report for a completed scan.
        """
        from services.report_generator import generate_docx_report

        scan_id = request.args.get("scan_id", "")

        if not scan_id or not scan_registry.exists(scan_id) or not _owns_scan(scan_id):
            return jsonify({"success": False, "error": f"Scan '{scan_id}' not found"}), 404

        completed = scan_registry.is_completed(scan_id)
        if not completed:
            return jsonify({
                "success": False,
                "error": "Scan is not completed yet"
            }), 400

        state = scan_registry.get_state(scan_id)
        
        try:
            docx_stream = generate_docx_report(state)
            
            return send_file(
                docx_stream,
                mimetype="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                as_attachment=True,
                download_name=f"VerifyFix_Audit_Report_{scan_id}.docx"
            )
        except Exception as e:
            logger.error(f"Failed to generate report for {scan_id}: {e}")
            return jsonify({"success": False, "error": "Internal error generating report"}), 500

    return app


app = create_app()

if __name__ == "__main__":
    logger.info(f"Starting VerifyFix API Engine v2.3.0-phaseC on port {config.PORT}...")
    app.run(host="0.0.0.0", port=config.PORT, debug=config.DEBUG)
