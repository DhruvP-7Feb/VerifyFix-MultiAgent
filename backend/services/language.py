"""
Central Language Registry for VerifyFix.

Single source of truth mapping file extensions and language aliases to
normalized language keys and sandbox runtime specifications.

Currently active: ``python``, ``javascript``, ``bash``.
"""

import os
import sys
from typing import Any, Dict, Optional

EXTENSION_TO_LANGUAGE: Dict[str, str] = {
    # Python
    ".py": "python",
    ".pyw": "python",
    # JavaScript
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    # Shell
    ".sh": "bash",
    ".bash": "bash",
}

LANGUAGE_ALIASES: Dict[str, str] = {
    "py": "python",
    "python": "python",
    "python3": "python",
    "js": "javascript",
    "jsx": "javascript",
    "javascript": "javascript",
    "node": "javascript",
    "nodejs": "javascript",
    "sh": "bash",
    "bash": "bash",
    "shell": "bash",
}

RUNTIME_SPECS: Dict[str, Dict[str, Any]] = {
    "python": {
        "language": "python",
        "label": "Python 3.11",
        "fixture_file": "fixture.py",
        "docker_images": ["verifyfix-sandbox-py:latest", "python:3.11-slim"],
        "docker_cmd": ["python", "/app/fixture.py"],
        "local_exec": [sys.executable],
    },
    "javascript": {
        "language": "javascript",
        "label": "Node.js 20 LTS",
        "fixture_file": "fixture.js",
        "docker_images": ["verifyfix-sandbox-js:latest", "node:20-slim"],
        "docker_cmd": ["node", "/app/fixture.js"],
        "local_exec": ["node"],
    },
    "bash": {
        "language": "bash",
        "label": "Bash",
        "fixture_file": "fixture.sh",
        "docker_images": ["verifyfix-sandbox-py:latest", "bash:latest"],
        "docker_cmd": ["bash", "/app/fixture.sh"],
        "local_exec": ["bash"],
    },
}


def detect_language_from_path(file_path: Optional[str]) -> Optional[str]:
    """Return normalized language name for a file path, or None if unknown."""
    if not file_path:
        return None
    ext = os.path.splitext(file_path)[1].lower()
    return EXTENSION_TO_LANGUAGE.get(ext)


def detect_language(
    language: Optional[str] = None,
    file_path: Optional[str] = None,
    code: Optional[str] = None,
) -> str:
    """Resolve runtime language from explicit override, file extension, or code heuristic."""
    if language:
        normalized = LANGUAGE_ALIASES.get(language.lower().strip())
        if normalized:
            return normalized

    if file_path:
        by_ext = detect_language_from_path(file_path)
        if by_ext:
            return by_ext

    if code:
        stripped = code.lstrip()
        if stripped.startswith("#!/bin/bash") or stripped.startswith("#!/bin/sh"):
            return "bash"
        js_indicators = ("const ", "let ", "require(", "console.log(", "process.exit(", "=>")
        py_indicators = ("def ", "import ", "from ", "print(", "__name__", "sys.exit(")
        if sum(1 for ind in js_indicators if ind in code) > sum(1 for ind in py_indicators if ind in code):
            return "javascript"

    return "python"


def get_runtime_spec(language: str) -> Dict[str, Any]:
    """Return a copy of the runtime spec dict for the given normalized language."""
    key = LANGUAGE_ALIASES.get((language or "").lower().strip(), "python")
    spec = RUNTIME_SPECS[key]
    return {
        **spec,
        "docker_images": list(spec["docker_images"]),
        "docker_cmd": list(spec["docker_cmd"]),
        "local_exec": list(spec["local_exec"]),
    }
