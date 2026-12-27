"""
Phase A Unit Tests: Baseline Bug Fixes & PostgreSQL/SQLAlchemy Persistence.
"""

import os
import sys
import tempfile
import shutil

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agents.state import create_initial_state, strip_secrets  # noqa: E402
from agents.nodes import (  # noqa: E402
    node_github_ingest,
    node_critic,
    node_sandbox,
    node_remediation,
)
from db.engine import init_db, reset_db, get_session, is_fallback  # noqa: E402
from db.models import Scan, ScanFile, Finding, ScanEvent  # noqa: E402
from db.repositories import scan_repo  # noqa: E402
from sandbox.runner import stage_workspace_files  # noqa: E402


def _drain(gen):
    events = []
    state = None
    try:
        while True:
            events.append(next(gen))
    except StopIteration as stop:
        state = stop.value
    return events, state


class TestBaselineFixes:
    def test_strip_secrets_removes_github_token(self):
        state = create_initial_state("org", "repo", github_token="ghp_super_secret")
        safe = strip_secrets(state)
        assert "github_token" not in safe
        assert state["github_token"] == "ghp_super_secret"

    def test_github_ingest_with_diff_and_token_no_unbound_local(self, monkeypatch):
        monkeypatch.setattr(
            "agents.nodes.build_full_context",
            lambda **kwargs: {
                "full_files": {"app.py": "print('hi')"},
                "dependency_files": {},
                "file_tree": "└── app.py",
                "analyzed_context_summary": "1 file",
            },
        )
        state = create_initial_state(
            repo_owner="acme",
            repo_name="real-repo",
            github_token="ghp_fake",
            target_diff="diff --git a/app.py b/app.py\n+print('hi')\n",
        )
        events, _ = _drain(node_github_ingest(state))
        assert state["execution_step"] == "GITHUB_INGEST"
        assert "app.py" in state["full_files"]
        assert any(e["event"] == "node_update" for e in events)

    def test_critic_emits_true_pruned_and_kept_counts(self, monkeypatch):
        state = create_initial_state("org", "repo")
        state["candidate_vulns"] = [
            {"cwe_id": "CWE-89", "vulnerability_name": "SQL Injection", "file_path": "a.py"},
            {"cwe_id": "CWE-200", "vulnerability_name": "Info Leak", "file_path": "b.py"},
            {"cwe_id": "CWE-79", "vulnerability_name": "XSS", "file_path": "c.py"},
        ]
        monkeypatch.setattr(
            "agents.nodes.run_triage_pruning",
            lambda candidates, *args, **kwargs: [candidates[0]],
        )
        monkeypatch.setattr(
            "agents.nodes.run_fixture_generation",
            lambda *args, **kwargs: "print('[VULNERABILITY_CONFIRMED]')",
        )
        events, _ = _drain(node_critic(state))
        deltas = [e["data"] for e in events if e["event"] == "state_delta"]
        assert deltas[-1]["pruned_vulns_count"] == 2
        assert deltas[-1]["kept_vulns_count"] == 1

    def test_sandbox_saves_stdout_and_remediation_uses_it(self, monkeypatch):
        monkeypatch.setattr(
            "agents.nodes.run_fixture",
            lambda *args, **kwargs: {
                "verdict": "VULNERABILITY_CONFIRMED",
                "stdout": "[VULNERABILITY_CONFIRMED] dumped 5 rows via tautology",
                "stderr": "",
                "exit_code": 0,
                "timed_out": False,
            },
        )
        captured = {}

        def fake_remediation(vuln, rag_context, diff_text, execution_proof, full_files=None):
            captured["proof"] = execution_proof
            return {"cwe_id": vuln["cwe_id"], "execution_proof": execution_proof}

        monkeypatch.setattr("agents.remediation.run_remediation_analysis", fake_remediation)

        state = create_initial_state("org", "repo")
        state["pruned_vulns"] = [
            {"cwe_id": "CWE-89", "vulnerability_name": "SQL Injection", "file_path": "auth.py"}
        ]
        state["generated_fixtures"] = {"CWE-89_sql_injection": "print('poc')"}

        _drain(node_sandbox(state))
        assert "dumped 5 rows" in state["fixture_stdout"]["CWE-89_sql_injection"]

        _drain(node_remediation(state))
        assert captured["proof"] == "[VULNERABILITY_CONFIRMED] dumped 5 rows via tautology"

    def test_stage_workspace_files_blocks_traversal(self):
        tmp = tempfile.mkdtemp(prefix="vf_safe_")
        try:
            count = stage_workspace_files(
                tmp,
                {
                    "safe/app.py": "x = 1",
                    "../evil.py": "boom",
                },
            )
            assert count == 1
            assert os.path.exists(os.path.join(tmp, "safe", "app.py"))
            assert not os.path.exists(os.path.abspath(os.path.join(tmp, "..", "evil.py")))
        finally:
            shutil.rmtree(tmp)

    def test_chroma_service_does_not_wipe_on_reinit(self, monkeypatch):
        from rag.chroma_service import ChromaService
        service = ChromaService()
        called = {"deleted": False}
        orig_delete = service.client.delete_collection

        def spy_delete(*args, **kwargs):
            called["deleted"] = True
            return orig_delete(*args, **kwargs)

        monkeypatch.setattr(service.client, "delete_collection", spy_delete)
        service._initialize()
        assert called["deleted"] is False


class TestSQLAlchemyRepository:
    @pytest.fixture(autouse=True)
    def setup_sqlite(self):
        init_db("sqlite:///:memory:", allow_fallback=False, create_tables=True)
        assert is_fallback() is False
        yield
        reset_db()

    def test_save_and_reconstruct_scan_without_secret(self):
        scan_id = "scan-phase-a-1"
        state = create_initial_state(
            repo_owner="acme",
            repo_name="api",
            branch_name="feature/login",
            github_token="ghp_should_never_persist",
            target_diff="diff --git a/auth.py b/auth.py\n+bad()",
            scan_id=scan_id,
        )
        state["full_files"] = {"auth.py": "def login(): pass"}
        state["dependency_files"] = {"db.py": "def query(): pass"}
        state["candidate_vulns"] = [
            {
                "cwe_id": "CWE-89",
                "vulnerability_name": "SQL Injection",
                "file_path": "auth.py",
                "line_start": 10,
                "line_end": 12,
                "reasoning": "concat",
            },
            {
                "cwe_id": "CWE-200",
                "vulnerability_name": "Info Leak",
                "file_path": "auth.py",
                "line_start": 20,
                "line_end": 22,
                "reasoning": "banner",
            },
        ]
        state["pruned_vulns"] = [state["candidate_vulns"][0]]
        state["docker_status"] = {"CWE-89_sql_injection": "VULNERABILITY_CONFIRMED"}
        state["fixture_stdout"] = {"CWE-89_sql_injection": "[VULNERABILITY_CONFIRMED] real stdout"}
        state["final_remediations"] = [
            {
                "cwe_id": "CWE-89",
                "vulnerability_name": "SQL Injection",
                "severity": "CRITICAL",
                "file_path": "auth.py",
                "line_range": "10-12",
                "root_cause": "SQL concat",
                "execution_proof": "[VULNERABILITY_CONFIRMED] real stdout",
                "patch_diff": "--- a/auth.py\n+++ b/auth.py",
                "defense_in_depth": ["Use ORM"],
            }
        ]
        state["summary"] = {"confirmed_vulnerabilities": 1, "secure_findings": 0}
        state["execution_step"] = "COMPLETED"

        scan_repo.mark_scan_completed(scan_id, state)
        scan_repo.push_scan_event(scan_id, {"event": "log", "data": {"message": "first"}}, seq=0)
        scan_repo.push_scan_event(scan_id, {"event": "log", "data": {"message": "second"}}, seq=1)

        # Ensure secret is never persisted anywhere in the DB rows
        with get_session() as session:
            scan_row = session.get(Scan, scan_id)
            assert scan_row is not None
            assert scan_row.completed is True
            assert "ghp_should_never_persist" not in str(scan_row.logs)
            assert "ghp_should_never_persist" not in str(scan_row.summary)
            assert session.query(ScanFile).filter_by(scan_id=scan_id).count() == 2
            findings = session.query(Finding).filter_by(scan_id=scan_id).all()
            assert len(findings) == 2
            assert session.query(ScanEvent).filter_by(scan_id=scan_id).count() == 2

        rebuilt = scan_repo.get_scan_state(scan_id)
        assert rebuilt is not None
        assert "github_token" not in rebuilt
        assert rebuilt["full_files"] == {"auth.py": "def login(): pass"}
        assert rebuilt["dependency_files"] == {"db.py": "def query(): pass"}
        assert len(rebuilt["candidate_vulns"]) == 2
        assert len(rebuilt["pruned_vulns"]) == 1
        assert rebuilt["fixture_stdout"]["CWE-89_sql_injection"] == "[VULNERABILITY_CONFIRMED] real stdout"
        assert rebuilt["final_remediations"][0]["cwe_id"] == "CWE-89"

        events = scan_repo.get_scan_events(scan_id, from_seq=1)
        assert len(events) == 1
        assert events[0]["data"]["message"] == "second"

        listed = scan_repo.list_scans()
        assert scan_id in listed
        assert listed[scan_id]["completed"] is True

    def test_scan_registry_reads_persisted_scan_after_restart(self):
        # Import app BEFORE populating rows, then re-bind clean in-memory SQLite
        from app import ScanRegistry
        init_db("sqlite:///:memory:", allow_fallback=False, create_tables=True)

        scan_id = "restart-recovery-scan"
        reg1 = ScanRegistry()
        state = create_initial_state("org", "repo", scan_id=scan_id)
        state["execution_step"] = "COMPLETED"
        reg1.register(scan_id, state)
        reg1.push_event(scan_id, {"event": "pipeline_end", "data": {"scan_id": scan_id}})
        reg1.mark_completed(scan_id)

        # Simulate process restart with empty in-memory maps
        reg2 = ScanRegistry()
        assert reg2.exists(scan_id) is True
        assert reg2.is_completed(scan_id) is True
        assert reg2.get_state(scan_id)["repo_name"] == "repo"
        assert reg2.get_events(scan_id)[0]["event"] == "pipeline_end"
        assert scan_id in reg2.list_scans()
