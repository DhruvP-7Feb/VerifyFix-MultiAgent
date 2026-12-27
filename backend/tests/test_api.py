import pytest
import sys
import os
import json
import time

# Add backend directory to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app import create_app  # noqa: E402


@pytest.fixture(scope="module")
def test_app():
    app = create_app()
    app.config["TESTING"] = True
    return app


@pytest.fixture
def client(test_app):
    with test_app.test_client() as client:
        yield client


@pytest.fixture
def auth_client(client):
    """Test client pre-authenticated via /api/auth/demo-login."""
    resp = client.post("/api/auth/demo-login")
    assert resp.status_code == 200
    return client


# ---------------------------------------------------------------------------
# Phase 1 Endpoint Tests
# ---------------------------------------------------------------------------

def test_root_endpoint(client):
    response = client.get("/")
    assert response.status_code == 200
    json_data = response.get_json()
    assert json_data["status"] == "online"
    assert "VerifyFix" in json_data["service"]


def test_health_check(client):
    response = client.get("/health")
    assert response.status_code == 200
    json_data = response.get_json()
    assert json_data["status"] == "healthy"


def test_auth_session_fallback(client):
    response = client.get("/api/auth/session")
    assert response.status_code == 200
    json_data = response.get_json()
    assert "user" in json_data
    assert json_data["user"]["login"] is not None


def test_github_repos_demo_fallback(auth_client, monkeypatch):
    import config
    monkeypatch.setattr(config.config, "GITHUB_TOKEN", None)
    monkeypatch.setattr(config, "GITHUB_TOKEN", None)
    response = auth_client.post("/api/github/repos", json={})
    assert response.status_code == 200
    json_data = response.get_json()
    assert json_data["success"] is True
    assert len(json_data["repos"]) > 0


def test_github_branches(auth_client):
    response = auth_client.post("/api/github/branches", json={"owner": "verifyfix-demo", "repo": "vulnerable-flask-auth"})
    assert response.status_code == 200
    json_data = response.get_json()
    assert json_data["success"] is True
    assert "main" in json_data["branches"]


def test_github_diff(auth_client):
    response = auth_client.post("/api/github/diff", json={"owner": "test", "repo": "test", "branch": "main"})
    assert response.status_code == 200
    json_data = response.get_json()
    assert json_data["success"] is True
    assert "diff" in json_data


def test_github_endpoints_require_auth(client):
    assert client.post("/api/github/repos", json={}).status_code == 401
    assert client.post("/api/github/branches", json={"owner": "a", "repo": "b"}).status_code == 401
    assert client.post("/api/github/diff", json={"owner": "a", "repo": "b"}).status_code == 401


# ---------------------------------------------------------------------------
# Phase 2 Scan API Tests
# ---------------------------------------------------------------------------

def test_scan_start(auth_client):
    """Test that a scan can be started and returns a scan_id."""
    response = auth_client.post("/api/scan/start", json={
        "repo_url": "test-org/test-repo",
        "branch_name": "main",
    })
    assert response.status_code == 201
    json_data = response.get_json()
    assert json_data["success"] is True
    assert "scan_id" in json_data
    assert "stream_url" in json_data
    assert "status_url" in json_data


def test_scan_start_requires_auth(client):
    """Unauthenticated scan start must return 401."""
    response = client.post("/api/scan/start", json={"demo": True})
    assert response.status_code == 401


def test_scan_start_defaults(auth_client):
    """Test that scan start works with demo=True."""
    response = auth_client.post("/api/scan/start", json={"demo": True})
    assert response.status_code == 201
    json_data = response.get_json()
    assert json_data["success"] is True
    assert json_data["scan_id"] is not None


def test_scan_status_not_found(auth_client):
    """Test 404 for non-existent scan."""
    response = auth_client.get("/api/scan/status?scan_id=nonexistent-id")
    assert response.status_code == 404
    json_data = response.get_json()
    assert json_data["success"] is False


def test_scan_status_after_start(auth_client):
    """Test that status endpoint returns valid data after scan is started."""
    # Start a scan
    start_resp = auth_client.post("/api/scan/start", json={
        "repo_url": "test-org/test-repo",
    })
    scan_id = start_resp.get_json()["scan_id"]

    # Wait briefly for the background thread to begin
    time.sleep(0.5)

    # Check status
    status_resp = auth_client.get(f"/api/scan/status?scan_id={scan_id}")
    assert status_resp.status_code == 200
    json_data = status_resp.get_json()
    assert json_data["success"] is True
    assert json_data["scan_id"] == scan_id
    assert "state" in json_data


def test_scan_list(auth_client):
    """Test the scan listing endpoint."""
    # Start a scan
    auth_client.post("/api/scan/start", json={"demo": True})

    # List scans
    response = auth_client.get("/api/scan/list")
    assert response.status_code == 200
    json_data = response.get_json()
    assert json_data["success"] is True
    assert len(json_data["scans"]) >= 1


def test_scan_stream_not_found(auth_client):
    """Test 404 for SSE stream of non-existent scan."""
    response = auth_client.get("/api/scan/stream?scan_id=nonexistent")
    assert response.status_code == 404


def test_scan_result_not_found(auth_client):
    """Test 404 for result of non-existent scan."""
    response = auth_client.get("/api/scan/result?scan_id=nonexistent")
    assert response.status_code == 404


def test_scan_full_lifecycle(auth_client, monkeypatch):
    """Test the complete scan lifecycle: start → wait → status → result."""
    from agents.graph import VerifyFixDAG

    def mock_execute(self, state):
        state["execution_step"] = "COMPLETED"
        state["final_remediations"] = [
            {
                "cwe_id": "CWE-89",
                "title": "SQL Injection",
                "severity": "CRITICAL",
                "file_path": "routes/auth.py",
                "fix_patch": "--- a\n+++ b",
                "explanation": "Use parameterized queries",
            }
        ]
        state["retry_count"] = 0
        yield {"event": "pipeline_start", "data": {"scan_id": state.get("scan_id")}}
        yield {"event": "pipeline_end", "data": {"scan_id": state.get("scan_id")}}

    monkeypatch.setattr(VerifyFixDAG, "execute", mock_execute)

    # Start scan
    start_resp = auth_client.post("/api/scan/start", json={
        "repo_url": "lifecycle-test/vuln-app",
        "branch_name": "main",
    })
    assert start_resp.status_code == 201
    scan_id = start_resp.get_json()["scan_id"]

    # Wait for DAG to complete
    max_wait = 15
    elapsed = 0
    while elapsed < max_wait:
        time.sleep(0.1)
        elapsed += 0.1
        status_resp = auth_client.get(f"/api/scan/status?scan_id={scan_id}")
        data = status_resp.get_json()
        if data.get("completed"):
            break

    # Should be completed now
    assert data["completed"] is True
    assert data["state"]["execution_step"] == "COMPLETED"

    # Fetch full result
    result_resp = auth_client.get(f"/api/scan/result?scan_id={scan_id}")
    assert result_resp.status_code == 200
    result = result_resp.get_json()
    assert result["success"] is True
    assert len(result["final_remediations"]) > 0
    assert result["retry_count"] >= 0
