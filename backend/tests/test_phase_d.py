"""
Phase D Unit Tests: Python + JavaScript (Node.js) Multi-Runtime Support.
"""

import os
import shutil
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agents.critic import (  # noqa: E402
    FIXTURE_SYSTEM_PROMPT_JS,
    detect_vuln_language,
    run_fixture_generation,
)
from config import config  # noqa: E402
from sandbox.runner import _parse_verdict, detect_runtime, run_fixture  # noqa: E402
from services.github_context import resolve_js_imports  # noqa: E402
from services.language import detect_language, detect_language_from_path, get_runtime_spec  # noqa: E402


class TestLanguageRegistry:
    def test_detect_extensions(self):
        assert detect_language_from_path("app/auth.py") == "python"
        assert detect_language_from_path("server/routes.js") == "javascript"
        assert detect_language_from_path("server/util.mjs") == "javascript"
        assert detect_language_from_path("scripts/deploy.sh") == "bash"
        assert detect_language_from_path("README.md") is None

    def test_detect_language_code_heuristics(self):
        assert detect_language(code="const express = require('express'); console.log(1);") == "javascript"
        assert detect_language(code="def foo():\n    import os\n    print(1)") == "python"
        assert detect_language(code="#!/bin/bash\necho hi") == "bash"

    def test_runtime_specs(self):
        py_spec = get_runtime_spec("python")
        assert py_spec["fixture_file"] == "fixture.py"
        assert py_spec["docker_images"][0] == "verifyfix-sandbox-py:latest"

        js_spec = get_runtime_spec("javascript")
        assert js_spec["fixture_file"] == "fixture.js"
        assert js_spec["docker_images"][0] == "verifyfix-sandbox-js:latest"


class TestContextResolvers:
    def test_resolve_js_imports_mjs(self):
        repo_files = ["src/app.mjs", "src/utils/hash.mjs", "src/db/index.js"]
        code = "import { h } from './utils/hash';\nimport db from './db';\n"
        deps = resolve_js_imports(code, "src/app.mjs", repo_files)
        assert "src/utils/hash.mjs" in deps
        assert "src/db/index.js" in deps


class TestCriticMultiLanguage:
    def test_detect_vuln_language_py_and_js(self):
        assert detect_vuln_language({"file_path": "routes/login.js"}) == "javascript"
        assert detect_vuln_language({"file_path": "app.py"}) == "python"

    @patch.dict("os.environ", {}, clear=True)
    def test_fallback_js_is_honest_inconclusive(self):
        js_code = run_fixture_generation(
            {"cwe_id": "CWE-1321", "vulnerability_name": "Prototype Pollution", "file_path": "merge.js"},
            {},
            "",
        )
        assert "[INCONCLUSIVE]" in js_code
        assert "[VULNERABILITY_CONFIRMED]" not in js_code

    @patch.dict("os.environ", {"GEMINI_API_KEY": "fake-key"})
    @patch("agents.critic.genai")
    def test_critic_selects_js_prompt(self, mock_genai):
        mock_model = MagicMock()
        mock_genai.GenerativeModel.return_value = mock_model
        mock_model.generate_content.return_value = MagicMock(text="```js\nconsole.log('[SECURE]');\n```")

        code_js = run_fixture_generation(
            {"cwe_id": "CWE-79", "vulnerability_name": "XSS", "file_path": "view.js"},
            {},
            "",
        )
        assert code_js == "console.log('[SECURE]');"
        assert mock_genai.GenerativeModel.call_args[1]["system_instruction"] == FIXTURE_SYSTEM_PROMPT_JS


class TestSandboxMultiRuntime:
    def test_detect_runtime_py_and_js(self):
        assert detect_runtime(file_path="routes/api.js")["language"] == "javascript"
        assert detect_runtime(file_path="routes/api.py")["language"] == "python"

    def test_parse_verdict_inconclusive(self):
        inconc = _parse_verdict(
            stdout="[INCONCLUSIVE] Missing proprietary SDK",
            stderr="",
            exit_code=0,
            timed_out=False,
        )
        assert inconc["verdict"] == "INCONCLUSIVE"

    @patch("sandbox.runner._is_docker_available", return_value=False)
    @patch("sandbox.runner.subprocess.run")
    def test_js_execution_mocked(self, mock_run, mock_docker):
        mock_run.return_value = MagicMock(
            stdout="[VULNERABILITY_CONFIRMED] prototype polluted",
            stderr="",
            returncode=0,
        )
        res = run_fixture("CWE-1321_js", "console.log('[VULNERABILITY_CONFIRMED]')", language="javascript")
        assert res["verdict"] == "VULNERABILITY_CONFIRMED"
        assert mock_run.call_args[0][0][0] == "node"

    @patch("sandbox.runner._is_docker_available", return_value=False)
    def test_disallowed_host_sandbox_returns_inconclusive(self, mock_docker, monkeypatch):
        monkeypatch.setattr(config, "ALLOW_UNSAFE_HOST_SANDBOX", False)
        res = run_fixture("CWE-89_test", "print('hi')", language="python")
        assert res["verdict"] == "INCONCLUSIVE"

    @pytest.mark.skipif(shutil.which("node") is None, reason="node not installed on host")
    def test_real_node_smoke_execution(self):
        with patch("sandbox.runner._is_docker_available", return_value=False):
            res = run_fixture(
                "CWE-1321_real_node",
                "const obj = {}; obj['__proto__']; console.log('[SECURE] smoke ok'); process.exit(0);",
                language="javascript",
            )
            assert res["verdict"] == "SECURE"
