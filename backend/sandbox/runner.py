"""
VerifyFix Sandbox Execution Runner (Python + JavaScript — Phase E)
===================================================================

Dual-mode, multi-runtime execution harness supporting:
  - Python (.py)       -> Python 3.11 + tiered auto_mock (`verifyfix-sandbox-py:latest`)
  - JavaScript (.js)   -> Node.js 20 LTS + targeted auto_mock_js.cjs (`verifyfix-sandbox-js:latest`)
  - Bash (.sh)         -> Bash shell runtime

Phase E Tiered Dependency Strategy:
  1. Pre-installed real frameworks inside the sandbox image.
  2. Targeted, allowlist-scoped stubbing (`mock_allowlist`) ONLY for missing
     non-security dependencies discovered from previous HARNESS_ERROR traces.
  3. Honest `INCONCLUSIVE` verdict when a target cannot be executed honestly.
"""

import logging
import os
import re
import shutil
import subprocess
import tempfile
import uuid
from typing import Any, Dict, List, Optional, Tuple

from config import config
from sandbox.auto_mock import is_security_sensitive_module
from services.language import detect_language, get_runtime_spec

logger = logging.getLogger(__name__)

DOCKER_TIMEOUT_SECONDS = 60
PROCESS_TIMEOUT_SECONDS = 30

PYTHON_FALLBACK_IMAGE = "python:3.11-slim"
NODE_FALLBACK_IMAGE = "node:20-slim"
BASH_FALLBACK_IMAGE = "bash:latest"

MOCK_MARKER_PREFIX = "[VERIFYFIX_MOCKED_MODULES]"

SECURITY_SENSITIVE_JS_PACKAGES = {
    "jsonwebtoken", "jose", "bcrypt", "bcryptjs", "argon2", "crypto", "node:crypto",
    "helmet", "csurf", "csrf", "dompurify", "validator", "escape-html", "sanitize-html",
    "express", "fastify", "koa", "pg", "mysql", "mysql2", "mongoose", "mongodb",
    "sequelize", "prisma", "@prisma/client", "sqlite3", "better-sqlite3", "axios", "node-fetch",
}

SENSITIVE_ENV_VARS = [
    "GEMINI_API_KEY",
    "GITHUB_TOKEN",
    "DATABASE_URL",
    "FLASK_SECRET_KEY",
    "FLASK_DEBUG",
    "SECRET_KEY",
    "JWT_SECRET_KEY",
    "TOKEN_ENCRYPTION_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
]


def detect_runtime(
    language: Optional[str] = None,
    file_path: Optional[str] = None,
    code: Optional[str] = None,
) -> Dict[str, Any]:
    """Detect normalized runtime language and return execution parameters."""
    selected = detect_language(language=language, file_path=file_path, code=code)
    return get_runtime_spec(selected)


def extract_missing_modules(stderr: str, language: str = "python") -> List[str]:
    """
    Parse missing third-party package names from execution stderr, excluding
    security-sensitive libraries so they are never silently stubbed.
    """
    if not stderr:
        return []

    found: List[str] = []
    seen = set()

    if language == "javascript":
        patterns = [
            r"Cannot find module ['\"]([^'\"]+)['\"]",
            r"ERR_MODULE_NOT_FOUND.*Cannot find package ['\"]([^'\"]+)['\"]",
        ]
        for pat in patterns:
            for match in re.finditer(pat, stderr):
                raw = match.group(1).strip()
                if not raw or raw.startswith(".") or raw.startswith("/"):
                    continue
                if raw.startswith("@"):
                    parts = raw.split("/")
                    pkg = f"{parts[0]}/{parts[1]}" if len(parts) >= 2 else raw
                else:
                    pkg = raw.split("/")[0]
                if pkg.lower() in SECURITY_SENSITIVE_JS_PACKAGES:
                    continue
                if pkg not in seen:
                    seen.add(pkg)
                    found.append(pkg)
    else:
        patterns = [
            r"ModuleNotFoundError:\s*No module named ['\"]([^'\"]+)['\"]",
            r"ImportError:\s*No module named ['\"]?([A-Za-z0-9_\.]+)['\"]?",
        ]
        for pat in patterns:
            for match in re.finditer(pat, stderr):
                top = match.group(1).strip().split(".")[0]
                if not top or is_security_sensitive_module(top):
                    continue
                if top not in seen:
                    seen.add(top)
                    found.append(top)

    return found


def _extract_mocked_marker(stdout: str) -> Tuple[str, List[str]]:
    """Strip internal `[VERIFYFIX_MOCKED_MODULES]` marker lines from stdout."""
    if not stdout or MOCK_MARKER_PREFIX not in stdout:
        return stdout, []

    mocked: List[str] = []
    seen = set()
    kept_lines: List[str] = []

    for line in stdout.splitlines():
        if line.strip().startswith(MOCK_MARKER_PREFIX):
            raw = line.strip()[len(MOCK_MARKER_PREFIX):].strip()
            for item in raw.split(","):
                name = item.strip()
                if name and name not in seen:
                    seen.add(name)
                    mocked.append(name)
        else:
            kept_lines.append(line)

    return "\n".join(kept_lines), mocked


def stage_workspace_files(temp_dir: str, workspace_files: Optional[Dict[str, str]] = None) -> int:
    """
    Materializes repository files and runtime stub helpers into the temporary
    sandbox directory so internal cross-file imports resolve naturally.
    """
    staged_count = 0
    norm_temp = os.path.abspath(temp_dir)
    sandbox_dir = os.path.dirname(__file__)

    for helper_name in ("auto_mock.py", "auto_mock_js.cjs"):
        helper_src = os.path.join(sandbox_dir, helper_name)
        if os.path.exists(helper_src):
            try:
                shutil.copy2(helper_src, os.path.join(temp_dir, helper_name))
            except Exception as e:
                logger.warning(f"Could not stage {helper_name}: {e}")

    if workspace_files:
        for rel_path, content in workspace_files.items():
            if not rel_path or content is None:
                continue

            clean_rel = rel_path.lstrip("/\\")
            dest_path = os.path.abspath(os.path.join(temp_dir, clean_rel))

            try:
                is_safe = os.path.commonpath([norm_temp, dest_path]) == norm_temp
            except ValueError:
                is_safe = False
            if not is_safe:
                logger.warning(f"Skipping dangerous path traversal attempt: {rel_path}")
                continue

            os.makedirs(os.path.dirname(dest_path), exist_ok=True)
            try:
                with open(dest_path, "w", encoding="utf-8") as f:
                    f.write(content)
                staged_count += 1
            except Exception as e:
                logger.warning(f"Failed to stage workspace file '{rel_path}': {e}")

    for root, _dirs, files in os.walk(temp_dir):
        if any(f.endswith(".py") for f in files) and root != temp_dir:
            init_file = os.path.join(root, "__init__.py")
            if not os.path.exists(init_file):
                try:
                    with open(init_file, "w", encoding="utf-8") as f:
                        f.write("# auto-generated package marker by verifyfix\n")
                except Exception:
                    pass

    logger.info(f"Staged {staged_count} workspace file(s) into sandbox environment ({temp_dir})")
    return staged_count


def _is_docker_available() -> bool:
    try:
        result = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=5)
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def _is_docker_image_available(image_name: str) -> bool:
    try:
        result = subprocess.run(
            ["docker", "image", "inspect", image_name],
            capture_output=True,
            text=True,
            timeout=4,
        )
        return result.returncode == 0
    except Exception:
        return False


def _select_docker_image(runtime_info: Dict[str, Any]) -> str:
    candidates = runtime_info.get("docker_images") or [PYTHON_FALLBACK_IMAGE]
    for img in candidates:
        if _is_docker_image_available(img):
            return img
    return candidates[-1]


def _parse_verdict(
    stdout: str,
    stderr: str,
    exit_code: int,
    timed_out: bool,
    language: str = "python",
) -> Dict[str, Any]:
    """
    Parse fixture execution output to determine the verdict:
    ``VULNERABILITY_CONFIRMED`` | ``SECURE`` | ``INCONCLUSIVE`` | ``HARNESS_ERROR``.
    """
    clean_stdout, mocked_modules = _extract_mocked_marker(stdout)

    if timed_out:
        return {
            "verdict": "HARNESS_ERROR",
            "stdout": clean_stdout,
            "stderr": (
                f"Fixture timed out after {DOCKER_TIMEOUT_SECONDS}s. The script took too long to execute. "
                f"Consider simplifying the test logic or removing any loops/delays."
            ),
            "exit_code": -1,
            "timed_out": True,
            "mocked_modules": mocked_modules,
            "missing_modules": [],
        }

    if "[VULNERABILITY_CONFIRMED]" in clean_stdout:
        return {
            "verdict": "VULNERABILITY_CONFIRMED",
            "stdout": clean_stdout,
            "stderr": stderr,
            "exit_code": exit_code,
            "timed_out": False,
            "mocked_modules": mocked_modules,
            "missing_modules": [],
        }

    if "[INCONCLUSIVE]" in clean_stdout and exit_code == 0:
        return {
            "verdict": "INCONCLUSIVE",
            "stdout": clean_stdout,
            "stderr": stderr,
            "exit_code": 0,
            "timed_out": False,
            "mocked_modules": mocked_modules,
            "missing_modules": [],
        }

    if "[SECURE]" in clean_stdout and exit_code == 0:
        return {
            "verdict": "SECURE",
            "stdout": clean_stdout,
            "stderr": stderr,
            "exit_code": 0,
            "timed_out": False,
            "mocked_modules": mocked_modules,
            "missing_modules": [],
        }

    missing = extract_missing_modules(stderr, language=language)
    if exit_code != 0:
        return {
            "verdict": "HARNESS_ERROR",
            "stdout": clean_stdout,
            "stderr": stderr,
            "exit_code": exit_code,
            "timed_out": False,
            "mocked_modules": mocked_modules,
            "missing_modules": missing,
        }

    return {
        "verdict": "HARNESS_ERROR",
        "stdout": clean_stdout,
        "stderr": (
            "Script exited successfully but did not print [VULNERABILITY_CONFIRMED], "
            "[SECURE], or [INCONCLUSIVE]. Ensure the script prints a valid verdict marker."
        ),
        "exit_code": 0,
        "timed_out": False,
        "mocked_modules": mocked_modules,
        "missing_modules": missing,
    }


def _run_docker(
    fixture_path: str,
    temp_dir: str,
    runtime_info: Dict[str, Any],
    mock_allowlist: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Execute fixture inside a hardened, network-isolated ephemeral Docker container."""
    docker_image = _select_docker_image(runtime_info)
    docker_temp_dir = temp_dir.replace("\\", "/")
    container_name = f"verifyfix-fixture-{uuid.uuid4().hex[:12]}"

    docker_cmd = list(runtime_info["docker_cmd"])
    if runtime_info["language"] == "javascript" and mock_allowlist:
        docker_cmd = ["node", "--require", "/app/auto_mock_js.cjs", "/app/fixture.js"]

    cmd = [
        "docker", "run",
        "--rm",
        "--name", container_name,
        "--network", "none",
        "--memory", "256m",
        "--cpus", "0.5",
        "--pids-limit", "64",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--tmpfs", "/tmp:rw,size=128m",
        "-v", f"{docker_temp_dir}:/app:ro",
        "-w", "/app",
        "-e", "PYTHONPATH=/app",
        "-e", "NODE_PATH=/app:/usr/lib/node_modules",
    ]
    if mock_allowlist is not None:
        cmd.extend(["-e", f"VERIFYFIX_MOCK_ALLOWLIST={','.join(mock_allowlist)}"])
    cmd.extend([docker_image, *docker_cmd])

    logger.info(f"Running {runtime_info['language']} fixture in Docker ({docker_image})...")
    logger.info(f"Docker command: {' '.join(cmd)}")

    timed_out = False
    stdout = ""
    stderr = ""
    exit_code = -1

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=DOCKER_TIMEOUT_SECONDS)
        stdout = result.stdout
        stderr = result.stderr
        exit_code = result.returncode
    except subprocess.TimeoutExpired as e:
        timed_out = True
        stdout = e.stdout or "" if hasattr(e, "stdout") and e.stdout else ""
        stderr = e.stderr or "" if hasattr(e, "stderr") and e.stderr else ""
        try:
            subprocess.run(["docker", "kill", container_name], capture_output=True, timeout=5)
        except Exception:
            pass

    return _parse_verdict(stdout, stderr, exit_code, timed_out, language=runtime_info["language"])


def _clean_env(fixture_dir: str, mock_allowlist: Optional[List[str]] = None) -> Dict[str, str]:
    sensitive = {v.upper() for v in SENSITIVE_ENV_VARS}
    env = {k: v for k, v in os.environ.items() if k.upper() not in sensitive}
    env["PYTHONPATH"] = f"{fixture_dir}{os.pathsep}{env.get('PYTHONPATH', '')}"
    env["NODE_PATH"] = f"{fixture_dir}{os.pathsep}{env.get('NODE_PATH', '')}"
    if mock_allowlist is not None:
        env["VERIFYFIX_MOCK_ALLOWLIST"] = ",".join(mock_allowlist)
    return env


def _run_process_sandbox(
    fixture_path: str,
    runtime_info: Dict[str, Any],
    mock_allowlist: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Execute fixture in a restricted subprocess (local dev/CI fallback)."""
    if not config.ALLOW_UNSAFE_HOST_SANDBOX:
        return {
            "verdict": "INCONCLUSIVE",
            "stdout": "",
            "stderr": (
                "Docker is unavailable and ALLOW_UNSAFE_HOST_SANDBOX=false. "
                "Start Docker to execute generated harnesses safely."
            ),
            "exit_code": -1,
            "timed_out": False,
            "mocked_modules": [],
            "missing_modules": [],
        }

    logger.info(f"Running {runtime_info['language']} fixture in process sandbox mode (Docker unavailable)...")

    fixture_dir = os.path.dirname(fixture_path)
    clean_env = _clean_env(fixture_dir, mock_allowlist=mock_allowlist)
    exec_cmd = [*runtime_info["local_exec"], fixture_path]
    if runtime_info["language"] == "javascript" and mock_allowlist:
        js_hook = os.path.join(fixture_dir, "auto_mock_js.cjs")
        if os.path.exists(js_hook):
            exec_cmd = [*runtime_info["local_exec"], "--require", js_hook, fixture_path]

    timed_out = False
    stdout = ""
    stderr = ""
    exit_code = -1

    try:
        result = subprocess.run(
            exec_cmd,
            capture_output=True,
            text=True,
            timeout=PROCESS_TIMEOUT_SECONDS,
            env=clean_env,
            cwd=fixture_dir,
        )
        stdout = result.stdout
        stderr = result.stderr
        exit_code = result.returncode
    except FileNotFoundError:
        return {
            "verdict": "HARNESS_ERROR",
            "stdout": "",
            "stderr": (
                f"Runtime executable '{runtime_info['local_exec'][0]}' is not installed on the host. "
                f"Please install it or start Docker to use the containerized sandbox."
            ),
            "exit_code": -1,
            "timed_out": False,
            "mocked_modules": [],
            "missing_modules": [],
        }
    except subprocess.TimeoutExpired as e:
        timed_out = True
        stdout = e.stdout or "" if hasattr(e, "stdout") and e.stdout else ""
        stderr = e.stderr or "" if hasattr(e, "stderr") and e.stderr else ""

    return _parse_verdict(stdout, stderr, exit_code, timed_out, language=runtime_info["language"])


def run_fixture(
    fixture_name: str,
    fixture_code: str,
    language: Optional[str] = None,
    file_path: Optional[str] = None,
    workspace_files: Optional[Dict[str, str]] = None,
    mock_allowlist: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Execute a test fixture in an isolated environment (Docker preferred).
    Supports Python (with allowlist-scoped auto_mock), JavaScript (with
    targeted auto_mock_js.cjs on retries), and Bash.
    """
    temp_dir = None
    try:
        runtime_info = detect_runtime(
            language=language,
            file_path=file_path or fixture_name,
            code=fixture_code,
        )

        temp_dir = tempfile.mkdtemp(prefix=f"verifyfix_{fixture_name}_")
        stage_workspace_files(temp_dir, workspace_files)

        fixture_path = os.path.join(temp_dir, runtime_info["fixture_file"])
        final_code = fixture_code
        if runtime_info["language"] == "python" and "import auto_mock" not in fixture_code:
            final_code = "import auto_mock  # VerifyFix Auto-Mock & Exception Engine\n" + fixture_code

        with open(fixture_path, "w", encoding="utf-8") as f:
            f.write(final_code)

        logger.info(
            f"Fixture '{fixture_name}' ({runtime_info['language']}) written to "
            f"{fixture_path} ({len(fixture_code)} chars, allowlist={mock_allowlist})"
        )

        if _is_docker_available():
            result = _run_docker(fixture_path, temp_dir, runtime_info, mock_allowlist=mock_allowlist)
        else:
            result = _run_process_sandbox(fixture_path, runtime_info, mock_allowlist=mock_allowlist)

        logger.info(
            f"Fixture '{fixture_name}' result: verdict={result['verdict']}, "
            f"exit_code={result['exit_code']}, mocked={result.get('mocked_modules', [])}"
        )
        return result

    except Exception as e:
        logger.error(f"Unexpected error running fixture '{fixture_name}': {e}")
        return {
            "verdict": "HARNESS_ERROR",
            "stdout": "",
            "stderr": f"Sandbox runner internal error: {str(e)}",
            "exit_code": -1,
            "timed_out": False,
            "mocked_modules": [],
            "missing_modules": [],
        }
    finally:
        if temp_dir and os.path.exists(temp_dir):
            try:
                shutil.rmtree(temp_dir)
            except Exception as e:
                logger.warning(f"Failed to clean up temp dir {temp_dir}: {e}")
