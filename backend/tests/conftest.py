"""
Pytest configuration — isolate tests from any live PostgreSQL instance
configured in ``backend/.env``.

Uses a temporary file-backed SQLite database (instead of ``:memory:`` with
``StaticPool``) so background scan threads spawned by API tests never hit
cross-thread access violations.
"""

import atexit
import os
import sys
import tempfile

# Ensure backend root is importable
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

_tmp_db = tempfile.NamedTemporaryFile(prefix="verifyfix_pytest_", suffix=".db", delete=False)
_tmp_db_path = _tmp_db.name
_tmp_db.close()


def _cleanup_tmp_db() -> None:
    try:
        if os.path.exists(_tmp_db_path):
            os.remove(_tmp_db_path)
    except OSError:
        pass


atexit.register(_cleanup_tmp_db)

os.environ["DATABASE_URL"] = os.environ.get(
    "TEST_DATABASE_URL",
    f"sqlite:///{_tmp_db_path.replace(os.sep, '/')}",
)
os.environ["ALLOW_DB_FALLBACK"] = "false"
os.environ["ALLOW_DEMO_AUTH"] = "true"
os.environ["FLASK_DEBUG"] = "true"
