"""
Phase E Unit Tests: Tiered Dependency Stubbing (Python + JavaScript),
Auto-Mock Safety Guards, Transparency Tracking, and Report Disclosure.
"""

import io
import os
import shutil
import subprocess
import sys

import pytest
from docx import Document

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import agents.nodes as agent_nodes  # noqa: E402
from agents.state import create_initial_state  # noqa: E402
from sandbox.auto_mock import (  # noqa: E402
    AutoMockFinder,
    clear_mocked_modules,
    create_hybrid_mock,
    disable_auto_mock,
    get_mocked_modules,
    is_security_sensitive_module,
)
from sandbox.runner import _extract_mocked_marker, _parse_verdict, extract_missing_modules  # noqa: E402
from services.report_generator import generate_docx_report  # noqa: E402


class TestAutoMockSafetyGuards:
    def teardown_method(self):
        clear_mocked_modules()
        disable_auto_mock()

    def test_equality_and_bool_do_not_bypass_security_checks(self):
        MockToken = create_hybrid_mock("FakeToken")
        inst = MockToken()
        # Must NOT evaluate equal to arbitrary secrets/strings
        assert (inst == "expected_secret_signature") is False
        assert (inst != "expected_secret_signature") is True
        assert (inst == inst) is True
        assert (MockToken == "expected") is False
        assert bool(inst) is False
        assert bool(MockToken) is False

    def test_security_sensitive_modules_never_mocked(self):
        for name in ("jwt", "cryptography.fernet", "sqlalchemy", "bcrypt", "flask"):
            assert is_security_sensitive_module(name) is True

        finder = AutoMockFinder(allowlist={"jwt", "boto3"})
        assert finder.find_spec("jwt", None) is None
        assert finder.find_spec("cryptography", None) is None

    def test_allowlist_scopes_mocking_and_records_modules(self):
        clear_mocked_modules()
        finder = AutoMockFinder(allowlist={"boto3"})
        assert finder.find_spec("some_random_pkg", None) is None
        assert finder.find_spec("boto3.s3", None) is not None
        assert get_mocked_modules() == ["boto3"]


class TestMissingModuleExtractionAndMarkers:
    def test_extract_missing_python_modules_filters_security_libs(self):
        stderr = (
            "ModuleNotFoundError: No module named 'boto3.session'\n"
            "ModuleNotFoundError: No module named 'cryptography'\n"
            "ImportError: No module named 'redis'\n"
        )
        assert extract_missing_modules(stderr, language="python") == ["boto3", "redis"]

    def test_extract_missing_js_modules_handles_scopes_and_filters_security(self):
        stderr = (
            "Error: Cannot find module 'lodash/merge'\n"
            "Error: Cannot find module '@acme/logger'\n"
            "Error: Cannot find module 'jsonwebtoken'\n"
            "Error: Cannot find module './local_helper'\n"
        )
        assert extract_missing_modules(stderr, language="javascript") == ["lodash", "@acme/logger"]

    def test_extract_mocked_marker_strips_internal_line(self):
        raw = "[VULNERABILITY_CONFIRMED] exploited\n[VERIFYFIX_MOCKED_MODULES] boto3,redis\n"
        clean, mocked = _extract_mocked_marker(raw)
        assert "[VERIFYFIX_MOCKED_MODULES]" not in clean
        assert "[VULNERABILITY_CONFIRMED]" in clean
        assert mocked == ["boto3", "redis"]

        parsed = _parse_verdict(raw, "", 0, False, language="python")
        assert parsed["verdict"] == "VULNERABILITY_CONFIRMED"
        assert parsed["mocked_modules"] == ["boto3", "redis"]
        assert "[VERIFYFIX_MOCKED_MODULES]" not in parsed["stdout"]


class TestNodeJsAutoMockHook:
    @pytest.mark.skipif(shutil.which("node") is None, reason="node not installed on host")
    def test_js_hook_only_stubs_allowlisted_non_security_packages(self):
        hook = os.path.abspath(
            os.path.join(os.path.dirname(__file__), "..", "sandbox", "auto_mock_js.cjs")
        )
        env = {**os.environ, "VERIFYFIX_MOCK_ALLOWLIST": "fake_analytics_sdk,jsonwebtoken"}

        # 1. Allowlisted non-security package succeeds & reports mocked marker
        script_ok = (
            "const sdk = require('fake_analytics_sdk');"
            "if (sdk === 'secret') process.exit(2);"
            "console.log('ok:' + typeof sdk.track);"
        )
        res_ok = subprocess.run(
            ["node", "--require", hook, "-e", script_ok],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        assert res_ok.returncode == 0
        assert "ok:function" in res_ok.stdout
        assert "[VERIFYFIX_MOCKED_MODULES] fake_analytics_sdk" in res_ok.stdout

        # 2. Security-sensitive package (even if allowlisted!) is NOT mocked
        res_sec = subprocess.run(
            ["node", "--require", hook, "-e", "require('jsonwebtoken');"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        assert res_sec.returncode != 0
        assert "MODULE_NOT_FOUND" in res_sec.stderr


class TestPipelineTransparency:
    def test_sandbox_populates_allowlist_and_remediation_discloses_mocks(self, monkeypatch):
        seen_allowlists = []

        def fake_run(name, code, language=None, workspace_files=None, mock_allowlist=None):
            seen_allowlists.append(list(mock_allowlist or []))
            if not mock_allowlist:
                return {
                    "verdict": "HARNESS_ERROR",
                    "stdout": "",
                    "stderr": "ModuleNotFoundError: No module named 'boto3'",
                    "exit_code": 1,
                    "timed_out": False,
                    "mocked_modules": [],
                    "missing_modules": ["boto3"],
                }
            return {
                "verdict": "VULNERABILITY_CONFIRMED",
                "stdout": "[VULNERABILITY_CONFIRMED] exploited",
                "stderr": "",
                "exit_code": 0,
                "timed_out": False,
                "mocked_modules": ["boto3"],
                "missing_modules": [],
            }

        monkeypatch.setattr(agent_nodes, "run_fixture", fake_run)
        monkeypatch.setattr(
            "agents.remediation.run_remediation_analysis",
            lambda vuln, **kw: {
                "cwe_id": vuln["cwe_id"],
                "vulnerability_name": vuln["vulnerability_name"],
                "severity": "HIGH",
                "file_path": vuln["file_path"],
                "line_range": "1-2",
                "root_cause": "bad",
                "execution_proof": kw["execution_proof"],
                "patch_diff": "--- a\n+++ b",
                "defense_in_depth": ["fix"],
            },
        )

        state = create_initial_state("org", "repo")
        state["pruned_vulns"] = [
            {"cwe_id": "CWE-89", "vulnerability_name": "SQL Injection", "file_path": "app.py"}
        ]
        state["generated_fixtures"] = {"CWE-89_sql_injection": "print('x')"}

        # First pass discovers missing boto3 and queues targeted allowlist
        list(agent_nodes.node_sandbox(state))
        assert state["mock_allowlist"]["CWE-89_sql_injection"] == ["boto3"]

        # Retry pass passes allowlist=["boto3"] and records mocked_modules
        list(agent_nodes.node_sandbox(state))
        assert seen_allowlists == [[], ["boto3"]]
        assert state["mocked_modules"]["CWE-89_sql_injection"] == ["boto3"]

        # Remediation carries mocked_modules forward
        list(agent_nodes.node_remediation(state))
        assert state["final_remediations"][0]["mocked_modules"] == ["boto3"]

        # .docx report discloses mocked dependencies explicitly
        stream = generate_docx_report(state)
        doc = Document(io.BytesIO(stream.getvalue()))
        full_text = "\n".join(p.text for p in doc.paragraphs)
        assert "Mocked Dependencies" in full_text
        assert "boto3" in full_text
