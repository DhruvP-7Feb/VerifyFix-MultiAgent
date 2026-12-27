"""
LangGraph Checkpointer Factory (Phase C).

Uses ``PostgresSaver`` (via ``psycopg_pool.ConnectionPool``) when connected
to PostgreSQL, falling back cleanly to ``InMemorySaver`` in SQLite tests or
offline dev mode.
"""

import logging
import threading
from typing import Optional, Tuple

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver

from config import config

logger = logging.getLogger("verifyfix.checkpointer")

_lock = threading.RLock()
_saver: Optional[BaseCheckpointSaver] = None
_pool = None
_mode: str = "uninitialized"


def _normalize_pg_uri(url: str) -> str:
    """Convert SQLAlchemy ``postgresql+psycopg://`` URLs to plain libpq URIs."""
    for prefix in ("postgresql+psycopg://", "postgresql+psycopg2://", "postgres://"):
        if url.startswith(prefix):
            return "postgresql://" + url[len(prefix):]
    return url


def get_checkpointer() -> Tuple[BaseCheckpointSaver, str]:
    """Return ``(checkpointer, mode)`` where mode is ``'postgres'`` or ``'memory'``."""
    global _saver, _pool, _mode
    with _lock:
        if _saver is not None:
            return _saver, _mode

        db_url = config.DATABASE_URL or ""
        if db_url.startswith("postgres"):
            try:
                from langgraph.checkpoint.postgres import PostgresSaver
                from psycopg_pool import ConnectionPool

                pg_uri = _normalize_pg_uri(db_url)
                pool = ConnectionPool(
                    conninfo=pg_uri,
                    min_size=1,
                    max_size=5,
                    open=True,
                    kwargs={"autocommit": True, "prepare_threshold": 0},
                    timeout=3,
                )
                saver = PostgresSaver(pool)
                saver.setup()
                _pool = pool
                _saver = saver
                _mode = "postgres"
                logger.info("LangGraph checkpointer initialized with PostgresSaver")
                return _saver, _mode
            except Exception as exc:
                logger.warning(
                    f"PostgresSaver unavailable ({exc}) — falling back to InMemorySaver"
                )

        _saver = InMemorySaver()
        _mode = "memory"
        logger.info("LangGraph checkpointer initialized with InMemorySaver")
        return _saver, _mode


def get_checkpointer_mode() -> str:
    """Return active checkpointer mode without forcing initialization."""
    return _mode


def reset_checkpointer() -> None:
    """Close any open Postgres pool and clear cached checkpointer (used in tests)."""
    global _saver, _pool, _mode
    with _lock:
        if _pool is not None:
            try:
                _pool.close()
            except Exception:
                pass
        _pool = None
        _saver = None
        _mode = "uninitialized"
